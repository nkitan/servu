//! `servu` — NGINX Plus / Angie compatible command line and process supervisor.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use arc_swap::ArcSwap;
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use servu_cache::CacheManager;
use servu_config::{ServuConfig, load_config};
use servu_core::telemetry::TelemetryRegistry;
use servu_core::variables::KeyValStore;
use servu_proxy::{ProxyRuntimeState, spawn_http_listeners};
use servu_security::SecurityManager;
use servu_upstream::{UpstreamManager, spawn_health_checkers};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tracing::{error, info, warn};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_CONF: &str = "/etc/servu/servu.conf";
const HELP: &str = "\
servu version: servu/{V}
Usage: servu [-?hvVtTq] [-s signal] [-c filename] [-p prefix] [-g directives]

Options:
  -?,-h           : this help
  -v              : show version and exit
  -V              : show version and configure options then exit
  -t              : test configuration and exit
  -T              : test configuration, dump it and exit
  -q              : suppress non-error messages during configuration testing
  -s signal       : send signal to a master process: stop, quit, reopen, reload
  -p prefix       : set prefix path (default: /etc/servu/)
  -c filename     : set configuration file (default: /etc/servu/servu.conf)
  -g directives   : set global directives out of configuration file
";

#[derive(Debug, Default)]
struct Cli {
    help: bool,
    version: bool,
    version_verbose: bool,
    test: bool,
    dump: bool,
    quiet: bool,
    signal: Option<String>,
    conf: Option<PathBuf>,
    prefix: Option<PathBuf>,
    globals: Option<String>,
}

fn parse_cli() -> std::result::Result<Cli, String> {
    let mut cli = Cli::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let Some(flags) = arg.strip_prefix('-') else {
            return Err(format!("invalid option: \"{arg}\""));
        };
        for (i, ch) in flags.char_indices() {
            let mut value = |name: char| -> std::result::Result<String, String> {
                let rest = &flags[i + 1..];
                if !rest.is_empty() {
                    return Ok(rest.to_owned());
                }
                args.next()
                    .ok_or_else(|| format!("option \"-{name}\" requires parameter"))
            };
            match ch {
                '?' | 'h' => cli.help = true,
                'v' => cli.version = true,
                'V' => {
                    cli.version = true;
                    cli.version_verbose = true;
                }
                't' => cli.test = true,
                'T' => {
                    cli.test = true;
                    cli.dump = true;
                }
                'q' => cli.quiet = true,
                's' => {
                    let s = value('s')?;
                    if !["stop", "quit", "reopen", "reload"].contains(&s.as_str()) {
                        return Err(format!("invalid option: \"-s {s}\""));
                    }
                    cli.signal = Some(s);
                    break;
                }
                'c' => {
                    cli.conf = Some(PathBuf::from(value('c')?));
                    break;
                }
                'p' => {
                    cli.prefix = Some(PathBuf::from(value('p')?));
                    break;
                }
                'g' => {
                    cli.globals = Some(value('g')?);
                    break;
                }
                other => return Err(format!("invalid option: \"-{other}\"")),
            }
        }
    }
    Ok(cli)
}

fn read_pid(cfg_pid: &Path) -> Result<Pid, String> {
    let raw = fs::read_to_string(cfg_pid)
        .map_err(|e| format!("open() \"{}\" failed ({e})", cfg_pid.display()))?;
    raw.trim()
        .parse::<i32>()
        .map(Pid::from_raw)
        .map_err(|_| format!("invalid PID number in \"{}\"", cfg_pid.display()))
}

fn main() -> ExitCode {
    let cli = match parse_cli() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("servu: {e}");
            return ExitCode::FAILURE;
        }
    };
    if cli.help {
        print!("{}", HELP.replace("{V}", VERSION));
        return ExitCode::SUCCESS;
    }
    if cli.version {
        eprintln!("servu version: servu/{VERSION}");
        if cli.version_verbose {
            eprintln!("built with rustc (pure Rust: tokio, hyper, rustls, quinn)");
            eprintln!(
                "configure arguments: --prefix=/etc/servu --conf-path=/etc/servu/servu.conf --pid-path=/run/servu.pid --error-log-path=/var/log/servu/error.log --http-log-path=/var/log/servu/access.log"
            );
        }
        return ExitCode::SUCCESS;
    }

    let conf = cli
        .conf
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONF));
    let (cfg, ast) = match load_config(&conf, cli.prefix.as_deref(), cli.globals.as_deref()) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("servu: [emerg] {e}");
            eprintln!("servu: configuration file {} test failed", conf.display());
            return ExitCode::FAILURE;
        }
    };

    if cli.test {
        if cli.dump {
            print!("{}", ast.render_dump());
        }
        if !cli.quiet {
            eprintln!(
                "servu: the configuration file {} syntax is ok",
                conf.display()
            );
            eprintln!(
                "servu: configuration file {} test is successful",
                conf.display()
            );
        }
        return ExitCode::SUCCESS;
    }

    if let Some(sig) = cli.signal {
        let signal = match sig.as_str() {
            "stop" => Signal::SIGTERM,
            "quit" => Signal::SIGQUIT,
            "reopen" => Signal::SIGUSR1,
            _ => Signal::SIGHUP,
        };
        return match read_pid(&cfg.global.pid_file).and_then(|pid| {
            kill(pid, signal).map_err(|e| format!("kill({pid}, {signal}) failed ({e})"))
        }) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("servu: [error] {e}");
                ExitCode::FAILURE
            }
        };
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                tracing_subscriber::EnvFilter::new(match cfg.global.error_log_level.as_str() {
                    "debug" => "debug",
                    "info" => "info",
                    "warn" => "warn",
                    "error" | "crit" | "alert" | "emerg" => "error",
                    _ => "info",
                })
            }),
        )
        .init();

    let threads = cfg.global.worker_processes.resolve();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads)
        .enable_all()
        .thread_name("servu-worker")
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("servu: [emerg] cannot start runtime: {e}");
            return ExitCode::FAILURE;
        }
    };

    match runtime.block_on(run(conf, cli.prefix, cli.globals, cfg)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            error!("{e:#}");
            ExitCode::FAILURE
        }
    }
}

fn build_state(
    cfg: Arc<ServuConfig>,
    telemetry: &Arc<TelemetryRegistry>,
    keyvals: &Arc<KeyValStore>,
) -> Arc<ProxyRuntimeState> {
    let upstreams = UpstreamManager::from_configs(&cfg.http.upstreams, &cfg.stream.upstreams);
    let caches = CacheManager::from_configs(&cfg.http.cache_paths, telemetry);
    let security = SecurityManager::from_configs(
        &cfg.http.limit_req_zones,
        &cfg.http.limit_conn_zones,
        &cfg.http.stick_tables,
        telemetry,
    );
    ProxyRuntimeState::build(
        cfg,
        Arc::clone(telemetry),
        upstreams,
        caches,
        security,
        Arc::clone(keyvals),
    )
}

fn start_health_checks(state: &ProxyRuntimeState, rx: watch::Receiver<bool>) {
    let mut clusters = Vec::new();
    for c in state.upstreams.http_clusters.iter() {
        clusters.push((Arc::clone(c.value()), true));
    }
    for c in state.upstreams.stream_clusters.iter() {
        clusters.push((Arc::clone(c.value()), false));
    }
    spawn_health_checkers(clusters, state.config.http.health_matches.clone(), rx);
}

async fn run(
    conf: PathBuf,
    prefix: Option<PathBuf>,
    globals: Option<String>,
    cfg: ServuConfig,
) -> anyhow::Result<()> {
    let cfg = Arc::new(cfg);
    let telemetry = TelemetryRegistry::new();
    let keyvals = KeyValStore::new();

    if let Some(parent) = cfg.global.pid_file.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Err(e) = fs::write(&cfg.global.pid_file, format!("{}\n", std::process::id())) {
        warn!(pid_file = %cfg.global.pid_file.display(), error = %e, "cannot write pid file");
    }

    let state = build_state(Arc::clone(&cfg), &telemetry, &keyvals);
    let swap = Arc::new(ArcSwap::from(Arc::clone(&state)));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    start_health_checks(&state, shutdown_rx.clone());

    let addrs = spawn_http_listeners(Arc::clone(&swap), shutdown_rx.clone())?;
    let stream_addrs = servu_stream::spawn_stream_listeners(
        &cfg.stream.servers,
        Arc::clone(&state.upstreams),
        Arc::clone(&telemetry),
        shutdown_rx.clone(),
    )?;
    info!(http = ?addrs, stream = ?stream_addrs, workers = cfg.global.worker_processes.resolve(), "servu {VERSION} started");

    let mut hup = signal(SignalKind::hangup())?;
    let mut usr1 = signal(SignalKind::user_defined1())?;
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    let mut quit = signal(SignalKind::quit())?;
    let mut health_stop: Option<watch::Sender<bool>> = None;

    loop {
        tokio::select! {
            _ = hup.recv() => {
                info!("SIGHUP: reloading configuration");
                match load_config(&conf, prefix.as_deref(), globals.as_deref()) {
                    Ok((new_cfg, _)) => {
                        let new_state = build_state(Arc::new(new_cfg), &telemetry, &keyvals);
                        if let Some(old) = health_stop.take() { let _ = old.send(true); }
                        let (tx, rx) = watch::channel(false);
                        start_health_checks(&new_state, rx);
                        health_stop = Some(tx);
                        swap.store(new_state);
                        let g = &telemetry.global;
                        g.reload_generation.fetch_add(1, Ordering::Relaxed);
                        g.last_reload_epoch_ms.store(servu_upstream::now_epoch_ms(), Ordering::Relaxed);
                        warn!("reload applied; new/changed `listen` sockets require a restart");
                    }
                    Err(e) => {
                        telemetry.global.config_reload_failures.fetch_add(1, Ordering::Relaxed);
                        error!("reload rejected, keeping previous configuration: {e}");
                    }
                }
            }
            _ = usr1.recv() => {
                info!("SIGUSR1: reopening log files");
                swap.load().reopen_logs();
            }
            _ = quit.recv() => {
                info!("SIGQUIT: graceful shutdown");
                let _ = shutdown_tx.send(true);
                tokio::time::sleep(cfg.global.worker_shutdown_timeout.min(std::time::Duration::from_secs(30))).await;
                break;
            }
            _ = term.recv() => { info!("SIGTERM: fast shutdown"); let _ = shutdown_tx.send(true); break; }
            _ = int.recv() => { info!("SIGINT: fast shutdown"); let _ = shutdown_tx.send(true); break; }
        }
    }

    let _ = fs::remove_file(&cfg.global.pid_file);
    Ok(())
}
