//! `servu` — NGINX Plus / Angie compatible command line, multi-process master/worker
//! supervisor, live listener rebinding, counter-preserving reload, xDS, and ACME runtime.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use arc_swap::ArcSwap;
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use servu_cache::CacheManager;
use servu_config::{ServuConfig, load_config};
use servu_core::telemetry::TelemetryRegistry;
use servu_core::variables::KeyValStore;
use servu_proxy::{
    ProxyRuntimeState, SniCertResolver, spawn_acme_workers, spawn_http_listeners,
    spawn_xds_watchers,
};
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
    let val = raw
        .trim()
        .parse::<i32>()
        .map_err(|_| format!("invalid PID number in \"{}\"", cfg_pid.display()))?;
    if val <= 0 {
        return Err(format!(
            "refusing to signal non-positive PID {val} in \"{}\"",
            cfg_pid.display()
        ));
    }
    Ok(Pid::from_raw(val))
}

fn write_pid_file_atomic(pid_file: &Path) -> std::io::Result<()> {
    if let Some(parent) = pid_file.parent() {
        fs::create_dir_all(parent)?;
    }
    let pid = std::process::id();
    let tmp = pid_file.with_extension(format!("pid.tmp.{pid}"));
    fs::write(&tmp, format!("{pid}\n"))?;
    if let Err(e) = fs::rename(&tmp, pid_file) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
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
            eprintln!(
                "built with rustc (pure Rust TLS via rustls-rustcrypto, tokio, hyper, quinn)"
            );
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

    let is_worker_child = std::env::var_os("SERVU_WORKER_ID").is_some();

    // Multi-process Master/Worker supervisor mode (`master_process on;`)
    if cfg.global.master_process && !is_worker_child {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(r) => r,
            Err(e) => {
                eprintln!("servu: [emerg] master runtime failed: {e}");
                return ExitCode::FAILURE;
            }
        };
        return match rt.block_on(run_master_supervisor(&conf, &cli, cfg)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                error!("{e:#}");
                ExitCode::FAILURE
            }
        };
    }

    let threads = if is_worker_child {
        // Each OS worker process runs a lean multi-thread or 2-thread Tokio pool
        2
    } else {
        cfg.global.worker_processes.resolve()
    };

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

    match runtime.block_on(run_worker(
        conf,
        cli.prefix,
        cli.globals,
        cfg,
        is_worker_child,
    )) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            error!("{e:#}");
            ExitCode::FAILURE
        }
    }
}

/// Master process supervisor: writes PID file, spawns `worker_processes` OS worker children
/// with `SO_REUSEPORT`, respawns crashed workers, and forwards SIGHUP/SIGUSR1/SIGQUIT/SIGTERM.
async fn run_master_supervisor(conf: &Path, cli: &Cli, cfg: ServuConfig) -> anyhow::Result<()> {
    let exe = std::env::current_exe()?;
    let worker_count = cfg.global.worker_processes.resolve().min(64);

    if let Err(e) = write_pid_file_atomic(&cfg.global.pid_file) {
        warn!(pid_file = %cfg.global.pid_file.display(), error = %e, "master cannot write pid file");
    }

    let spawn_one = |id: usize| -> anyhow::Result<Child> {
        let mut cmd = Command::new(&exe);
        cmd.arg("-c").arg(conf);
        if let Some(ref p) = cli.prefix {
            cmd.arg("-p").arg(p);
        }
        if let Some(ref g) = cli.globals {
            cmd.arg("-g").arg(g);
        }
        cmd.env("SERVU_WORKER_ID", id.to_string());
        cmd.env("SERVU_FORCE_REUSEPORT", "1");
        Ok(cmd.spawn()?)
    };

    struct WorkerSlot {
        id: usize,
        child: Child,
        consecutive_crashes: u32,
        next_respawn_at: tokio::time::Instant,
        exited: bool,
    }

    let mut children: Vec<WorkerSlot> = Vec::with_capacity(worker_count);
    let now = tokio::time::Instant::now();
    for id in 0..worker_count {
        children.push(WorkerSlot {
            id,
            child: spawn_one(id)?,
            consecutive_crashes: 0,
            next_respawn_at: now,
            exited: false,
        });
    }
    info!(
        master_pid = std::process::id(),
        workers = worker_count,
        "servu {VERSION} master supervisor started"
    );

    let mut hup = signal(SignalKind::hangup())?;
    let mut usr1 = signal(SignalKind::user_defined1())?;
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    let mut quit = signal(SignalKind::quit())?;
    let mut tick = tokio::time::interval(Duration::from_millis(500));

    let forward_signal = |kids: &[WorkerSlot], sig: Signal| {
        for slot in kids {
            if !slot.exited {
                let _ = kill(Pid::from_raw(slot.child.id() as i32), sig);
            }
        }
    };

    loop {
        tokio::select! {
            _ = tick.tick() => {
                // Respawn any worker process that exited unexpectedly with exponential backoff
                let now = tokio::time::Instant::now();
                for slot in &mut children {
                    if !slot.exited
                        && let Ok(Some(status)) = slot.child.try_wait()
                    {
                        slot.exited = true;
                        slot.consecutive_crashes = slot.consecutive_crashes.saturating_add(1);
                        let backoff_ms = (250_u64 << slot.consecutive_crashes.min(5)).min(10_000);
                        slot.next_respawn_at = now + Duration::from_millis(backoff_ms);
                        warn!(
                            worker_id = slot.id,
                            ?status,
                            backoff_ms,
                            "worker process exited; scheduling respawn"
                        );
                    }
                    if slot.exited && now >= slot.next_respawn_at {
                        match spawn_one(slot.id) {
                            Ok(replacement) => {
                                slot.child = replacement;
                                slot.exited = false;
                            }
                            Err(e) => {
                                error!(worker_id = slot.id, error = %e, "failed to respawn worker");
                                slot.next_respawn_at = now + Duration::from_secs(2);
                            }
                        }
                    }
                }
            }
            _ = hup.recv() => {
                info!("master received SIGHUP: validating and forwarding reload to workers");
                if let Err(e) = load_config(conf, cli.prefix.as_deref(), cli.globals.as_deref()) {
                    error!("master rejected reload config: {e}");
                } else {
                    forward_signal(&children, Signal::SIGHUP);
                }
            }
            _ = usr1.recv() => {
                forward_signal(&children, Signal::SIGUSR1);
            }
            _ = quit.recv() => {
                info!("master received SIGQUIT: graceful worker shutdown");
                forward_signal(&children, Signal::SIGQUIT);
                break;
            }
            _ = term.recv() => {
                info!("master received SIGTERM: fast worker shutdown");
                forward_signal(&children, Signal::SIGTERM);
                break;
            }
            _ = int.recv() => {
                info!("master received SIGINT: fast worker shutdown");
                forward_signal(&children, Signal::SIGINT);
                break;
            }
        }
    }

    // Wait for workers up to `worker_shutdown_timeout`, then escalate to SIGKILL.
    let drain_deadline = tokio::time::Instant::now()
        + cfg
            .global
            .worker_shutdown_timeout
            .max(Duration::from_secs(1));
    loop {
        let mut remaining = 0;
        for slot in &mut children {
            if !slot.exited {
                if let Ok(Some(_)) = slot.child.try_wait() {
                    slot.exited = true;
                } else {
                    remaining += 1;
                }
            }
        }
        if remaining == 0 {
            break;
        }
        if tokio::time::Instant::now() >= drain_deadline {
            warn!(
                remaining,
                "worker shutdown timeout reached; sending SIGKILL"
            );
            for slot in &mut children {
                if !slot.exited {
                    let _ = slot.child.kill();
                    let _ = slot.child.wait();
                    slot.exited = true;
                }
            }
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = fs::remove_file(&cfg.global.pid_file);
    Ok(())
}

fn build_state(
    cfg: Arc<ServuConfig>,
    telemetry: &Arc<TelemetryRegistry>,
    keyvals: &Arc<KeyValStore>,
    prev_upstreams: Option<&UpstreamManager>,
) -> anyhow::Result<Arc<ProxyRuntimeState>> {
    let upstreams = match prev_upstreams {
        Some(prev) => {
            UpstreamManager::reload_from_configs(prev, &cfg.http.upstreams, &cfg.stream.upstreams)
        }
        None => UpstreamManager::from_configs(&cfg.http.upstreams, &cfg.stream.upstreams),
    };
    let caches = CacheManager::from_configs(&cfg.http.cache_paths, telemetry);
    let security = SecurityManager::from_configs(
        &cfg.http.limit_req_zones,
        &cfg.http.limit_conn_zones,
        &cfg.http.stick_tables,
        telemetry,
    );
    let cert_resolver = SniCertResolver::from_http_config(&cfg.http)?;
    Ok(ProxyRuntimeState::build(
        cfg,
        Arc::clone(telemetry),
        upstreams,
        caches,
        security,
        Arc::clone(keyvals),
        cert_resolver,
    ))
}

fn start_background_tasks(state: &ProxyRuntimeState, rx: watch::Receiver<bool>) {
    let mut clusters = Vec::new();
    for c in state.upstreams.http_clusters.iter() {
        clusters.push((Arc::clone(c.value()), true));
    }
    for c in state.upstreams.stream_clusters.iter() {
        clusters.push((Arc::clone(c.value()), false));
    }
    spawn_health_checkers(
        clusters,
        state.config.http.health_matches.clone(),
        rx.clone(),
    );
    spawn_xds_watchers(
        &state.config.global,
        Arc::clone(&state.upstreams),
        rx.clone(),
    );
    spawn_acme_workers(&state.config.http, Arc::clone(&state.cert_resolver), rx);
}

async fn run_worker(
    conf: PathBuf,
    prefix: Option<PathBuf>,
    globals: Option<String>,
    cfg: ServuConfig,
    is_worker_child: bool,
) -> anyhow::Result<()> {
    let cfg = Arc::new(cfg);
    let telemetry = TelemetryRegistry::new();
    let keyvals = KeyValStore::new();

    if !is_worker_child && let Err(e) = write_pid_file_atomic(&cfg.global.pid_file) {
        warn!(pid_file = %cfg.global.pid_file.display(), error = %e, "cannot write pid file");
    }

    let state = build_state(Arc::clone(&cfg), &telemetry, &keyvals, None)?;
    let swap = Arc::new(ArcSwap::from(Arc::clone(&state)));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (mut bg_stop_tx, bg_stop_rx) = watch::channel(false);
    start_background_tasks(&state, bg_stop_rx);

    let (mut http_listeners, addrs) = spawn_http_listeners(Arc::clone(&swap), shutdown_rx.clone())?;
    let mut stream_listeners = servu_stream::StreamListenerManager::new();
    let stream_addrs = stream_listeners.sync(
        &cfg.stream.servers,
        Arc::clone(&state.upstreams),
        Some(Arc::clone(&state.security)),
        Arc::clone(&telemetry),
    )?;
    info!(
        http = ?addrs,
        stream = ?stream_addrs,
        workers = cfg.global.worker_processes.resolve(),
        worker_child = is_worker_child,
        "servu {VERSION} started"
    );

    let mut hup = signal(SignalKind::hangup())?;
    let mut usr1 = signal(SignalKind::user_defined1())?;
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    let mut quit = signal(SignalKind::quit())?;

    loop {
        tokio::select! {
            _ = hup.recv() => {
                info!("SIGHUP: reloading configuration");
                match load_config(&conf, prefix.as_deref(), globals.as_deref()) {
                    Ok((new_cfg, _)) => {
                        let old_state = swap.load_full();
                        match build_state(
                            Arc::new(new_cfg),
                            &telemetry,
                            &keyvals,
                            Some(&old_state.upstreams),
                        ) {
                            Ok(new_state) => {
                                let _ = bg_stop_tx.send(true);
                                let (tx, rx) = watch::channel(false);
                                start_background_tasks(&new_state, rx);
                                bg_stop_tx = tx;

                                let stream_upstreams = Arc::clone(&new_state.upstreams);
                                let stream_security = Arc::clone(&new_state.security);
                                let stream_servers = new_state.config.stream.servers.clone();

                                swap.store(new_state);
                                match http_listeners.sync(&swap, &shutdown_rx) {
                                    Ok(active_addrs) => {
                                        info!(http = ?active_addrs, "reload applied (listeners reconciled, upstream counters preserved)");
                                    }
                                    Err(e) => {
                                        error!("listener rebind error during reload: {e}");
                                    }
                                }
                                if let Err(e) = stream_listeners.sync(
                                    &stream_servers,
                                    stream_upstreams,
                                    Some(stream_security),
                                    Arc::clone(&telemetry),
                                ) {
                                    error!("stream listener rebind error during reload: {e}");
                                }
                                let g = &telemetry.global;
                                g.reload_generation.fetch_add(1, Ordering::Relaxed);
                                g.last_reload_epoch_ms.store(servu_upstream::now_epoch_ms(), Ordering::Relaxed);
                            }
                            Err(e) => {
                                telemetry.global.config_reload_failures.fetch_add(1, Ordering::Relaxed);
                                error!("reload state build failed, keeping previous config: {e}");
                            }
                        }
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
                let _ = bg_stop_tx.send(true);
                http_listeners.shutdown_all();
                stream_listeners.shutdown_all();
                let _ = shutdown_tx.send(true);
                let drain_timeout = swap.load().config.global.worker_shutdown_timeout;
                let deadline = tokio::time::Instant::now() + drain_timeout;
                while telemetry.global.connections_active.load(Ordering::Relaxed) > 0
                    && tokio::time::Instant::now() < deadline
                {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                break;
            }
            _ = term.recv() => {
                info!("SIGTERM: fast shutdown");
                let _ = bg_stop_tx.send(true);
                http_listeners.shutdown_all();
                stream_listeners.shutdown_all();
                let _ = shutdown_tx.send(true);
                break;
            }
            _ = int.recv() => {
                info!("SIGINT: fast shutdown");
                let _ = bg_stop_tx.send(true);
                http_listeners.shutdown_all();
                stream_listeners.shutdown_all();
                let _ = shutdown_tx.send(true);
                break;
            }
        }
    }

    if !is_worker_child {
        let _ = fs::remove_file(&cfg.global.pid_file);
    }
    Ok(())
}
