//! Recursive-descent AST parser and `include` glob expander compatible with `nginx -T`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use servu_core::{Result, ServuError};

use crate::lexer::{Span, Token, TokenKind, tokenize};

/// Parsed configuration statement (either a semicolon-terminated directive or a `{ ... }` block).
#[derive(Debug, Clone)]
pub enum Statement {
    Directive(DirectiveNode),
    Block(BlockNode),
}

/// Simple directive `name arg1 arg2 ...;`
#[derive(Debug, Clone)]
pub struct DirectiveNode {
    pub name: String,
    pub args: Vec<String>,
    pub span: Span,
}

/// Block directive `name [arg1 ...] { statements... }` (also captures raw body for `types` or Lua/match).
#[derive(Debug, Clone)]
pub struct BlockNode {
    pub name: String,
    pub args: Vec<String>,
    pub body: Vec<Statement>,
    pub span: Span,
}

/// Record of every file loaded during configuration resolution (used by `servu -T` and `/status/config_files`).
#[derive(Debug, Clone)]
pub struct LoadedFile {
    pub path: PathBuf,
    pub content: String,
}

/// Output of parsing + expanding `include` directives across the configuration tree.
#[derive(Debug, Clone)]
pub struct ExpandedAst {
    pub root_file: PathBuf,
    pub statements: Vec<Statement>,
    pub loaded_files: Vec<LoadedFile>,
    pub files_map: BTreeMap<String, String>,
}

impl ExpandedAst {
    /// Format all included configuration files identically to `nginx -T` / `angie -T`.
    pub fn render_dump(&self) -> String {
        let mut out = String::new();
        for f in &self.loaded_files {
            out.push_str(&format!("# configuration file {}:\n", f.path.display()));
            out.push_str(&f.content);
            if !f.content.ends_with('\n') {
                out.push('\n');
            }
            out.push('\n');
        }
        out
    }
}

const MAX_BLOCK_DEPTH: usize = 64;

/// Parse tokens from a single file into a raw AST (prior to `include` expansion).
pub fn parse_tokens(file: &Path, tokens: &[Token]) -> Result<Vec<Statement>> {
    let mut pos = 0;
    let stmts = parse_statement_list(file, tokens, &mut pos, false, 0)?;
    if pos < tokens.len() {
        let tok = &tokens[pos];
        return Err(ServuError::ConfigSyntax {
            file: (*tok.span.file).clone(),
            line: tok.span.line,
            column: tok.span.column,
            message: format!("unexpected token {:?}", tok.kind),
        });
    }
    Ok(stmts)
}

fn parse_statement_list(
    file: &Path,
    tokens: &[Token],
    pos: &mut usize,
    inside_block: bool,
    depth: usize,
) -> Result<Vec<Statement>> {
    if depth > MAX_BLOCK_DEPTH {
        let span = tokens.get(*pos).map(|t| &t.span);
        return Err(ServuError::ConfigSyntax {
            file: span
                .map(|s| (*s.file).clone())
                .unwrap_or_else(|| file.to_path_buf()),
            line: span.map(|s| s.line).unwrap_or(1),
            column: span.map(|s| s.column).unwrap_or(1),
            message: format!(
                "configuration block nesting exceeds maximum depth ({MAX_BLOCK_DEPTH})"
            ),
        });
    }
    let mut stmts = Vec::new();

    while *pos < tokens.len() {
        match &tokens[*pos].kind {
            TokenKind::RBrace => {
                if inside_block {
                    *pos += 1;
                    return Ok(stmts);
                }
                let span = &tokens[*pos].span;
                return Err(ServuError::ConfigSyntax {
                    file: (*span.file).clone(),
                    line: span.line,
                    column: span.column,
                    message: "unexpected closing '}' at top level".into(),
                });
            }
            TokenKind::Semicolon => {
                let span = &tokens[*pos].span;
                return Err(ServuError::ConfigSyntax {
                    file: (*span.file).clone(),
                    line: span.line,
                    column: span.column,
                    message: "unexpected empty ';' directive".into(),
                });
            }
            TokenKind::LBrace => {
                let span = &tokens[*pos].span;
                return Err(ServuError::ConfigSyntax {
                    file: (*span.file).clone(),
                    line: span.line,
                    column: span.column,
                    message: "unexpected '{' without block directive name".into(),
                });
            }
            TokenKind::Word { value, .. } => {
                let start_span = tokens[*pos].span.clone();
                let name = value.clone();
                *pos += 1;

                let mut args = Vec::new();
                loop {
                    if *pos >= tokens.len() {
                        return Err(ServuError::ConfigSyntax {
                            file: (*start_span.file).clone(),
                            line: start_span.line,
                            column: start_span.column,
                            message: format!(
                                "unexpected end of file in directive '{name}' (missing ';' or '{{')"
                            ),
                        });
                    }
                    match &tokens[*pos].kind {
                        TokenKind::Word { value: arg, .. } => {
                            args.push(arg.clone());
                            *pos += 1;
                        }
                        TokenKind::Semicolon => {
                            *pos += 1;
                            stmts.push(Statement::Directive(DirectiveNode {
                                name,
                                args,
                                span: start_span,
                            }));
                            break;
                        }
                        TokenKind::LBrace => {
                            *pos += 1;
                            let body = parse_statement_list(file, tokens, pos, true, depth + 1)?;
                            stmts.push(Statement::Block(BlockNode {
                                name,
                                args,
                                body,
                                span: start_span,
                            }));
                            break;
                        }
                        TokenKind::RBrace => {
                            let span = &tokens[*pos].span;
                            return Err(ServuError::ConfigSyntax {
                                file: (*span.file).clone(),
                                line: span.line,
                                column: span.column,
                                message: format!(
                                    "unexpected '}}' before ';' in directive '{name}'"
                                ),
                            });
                        }
                    }
                }
            }
        }
    }

    if inside_block {
        return Err(ServuError::ConfigSyntax {
            file: file.to_path_buf(),
            line: tokens.last().map(|t| t.span.line).unwrap_or(1),
            column: tokens.last().map(|t| t.span.column).unwrap_or(1),
            message: "unclosed '{' block at end of file".into(),
        });
    }

    Ok(stmts)
}

/// Load `root_conf_path`, recursively expand all `include <pattern>;` directives relative to
/// `prefix_dir` (defaulting to `root_conf_path`'s parent directory, identical to NGINX), and
/// optionally append `-g` CLI global directives.
pub fn load_and_expand(
    root_conf_path: &Path,
    prefix_dir: Option<&Path>,
    global_override: Option<&str>,
) -> Result<ExpandedAst> {
    let canonical_root =
        fs::canonicalize(root_conf_path).unwrap_or_else(|_| root_conf_path.to_path_buf());
    let base_dir = match prefix_dir {
        Some(p) => p.to_path_buf(),
        None => canonical_root
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(".")),
    };

    let mut loaded_files = Vec::new();
    let mut files_map = BTreeMap::new();
    let mut active_stack = Vec::new();

    let mut statements = load_file_recursive(
        &canonical_root,
        &base_dir,
        &mut active_stack,
        &mut loaded_files,
        &mut files_map,
    )?;

    if let Some(g_str) = global_override
        && !g_str.trim().is_empty()
    {
        let cli_path = PathBuf::from("<command-line -g>");
        let tokens = tokenize(&cli_path, g_str)?;
        let mut cli_stmts = parse_tokens(&cli_path, &tokens)?;
        expand_includes_in_list(
            &mut cli_stmts,
            &base_dir,
            &mut active_stack,
            &mut loaded_files,
            &mut files_map,
        )?;
        // Prepend or append? In NGINX, `-g` sets global directives alongside main context.
        // Appending allows `-g` to override scalar settings defined earlier in `servu.conf`.
        statements.extend(cli_stmts);
    }

    Ok(ExpandedAst {
        root_file: canonical_root,
        statements,
        loaded_files,
        files_map,
    })
}

/// Parse an in-memory configuration string (useful for unit tests & benchmarks).
pub fn parse_str_with_base(source: &str, base_dir: &Path) -> Result<ExpandedAst> {
    let virtual_path = base_dir.join("servu.conf");
    let tokens = tokenize(&virtual_path, source)?;
    let mut statements = parse_tokens(&virtual_path, &tokens)?;
    let mut loaded_files = vec![LoadedFile {
        path: virtual_path.clone(),
        content: source.to_owned(),
    }];
    let mut files_map = BTreeMap::new();
    files_map.insert(virtual_path.display().to_string(), source.to_owned());
    let mut stack = vec![virtual_path.clone()];

    expand_includes_in_list(
        &mut statements,
        base_dir,
        &mut stack,
        &mut loaded_files,
        &mut files_map,
    )?;

    Ok(ExpandedAst {
        root_file: virtual_path,
        statements,
        loaded_files,
        files_map,
    })
}

fn load_file_recursive(
    file_path: &Path,
    base_dir: &Path,
    active_stack: &mut Vec<PathBuf>,
    loaded_files: &mut Vec<LoadedFile>,
    files_map: &mut BTreeMap<String, String>,
) -> Result<Vec<Statement>> {
    let resolved = fs::canonicalize(file_path).unwrap_or_else(|_| file_path.to_path_buf());
    if active_stack.contains(&resolved) {
        return Err(ServuError::CyclicInclude(resolved));
    }

    let content = fs::read_to_string(file_path)
        .map_err(|e| ServuError::io(format!("reading config file '{}'", file_path.display()), e))?;

    loaded_files.push(LoadedFile {
        path: file_path.to_path_buf(),
        content: content.clone(),
    });
    files_map.insert(file_path.display().to_string(), content.clone());

    active_stack.push(resolved);
    let tokens = tokenize(file_path, &content)?;
    let mut stmts = parse_tokens(file_path, &tokens)?;
    expand_includes_in_list(&mut stmts, base_dir, active_stack, loaded_files, files_map)?;
    active_stack.pop();

    Ok(stmts)
}

fn expand_includes_in_list(
    stmts: &mut Vec<Statement>,
    base_dir: &Path,
    active_stack: &mut Vec<PathBuf>,
    loaded_files: &mut Vec<LoadedFile>,
    files_map: &mut BTreeMap<String, String>,
) -> Result<()> {
    let old = std::mem::take(stmts);
    let mut out = Vec::with_capacity(old.len());

    for stmt in old {
        match stmt {
            Statement::Directive(ref dir) if dir.name == "include" => {
                if dir.args.len() != 1 {
                    return Err(ServuError::ConfigDirective {
                        file: (*dir.span.file).clone(),
                        line: dir.span.line,
                        message: format!(
                            "'include' expects exactly 1 argument, got {}",
                            dir.args.len()
                        ),
                    });
                }
                let raw_pattern = &dir.args[0];
                let full_pattern = if Path::new(raw_pattern).is_absolute() {
                    PathBuf::from(raw_pattern)
                } else {
                    base_dir.join(raw_pattern)
                };
                let pattern_str = full_pattern.to_string_lossy().into_owned();
                let is_glob = pattern_str.contains('*')
                    || pattern_str.contains('?')
                    || pattern_str.contains('[');

                if is_glob {
                    let entries =
                        glob::glob(&pattern_str).map_err(|e| ServuError::ConfigDirective {
                            file: (*dir.span.file).clone(),
                            line: dir.span.line,
                            message: format!("invalid include glob '{pattern_str}': {e}"),
                        })?;
                    let mut paths: Vec<PathBuf> = Vec::new();
                    for entry in entries {
                        let p = entry.map_err(|e| {
                            ServuError::io(
                                format!("iterating include glob '{pattern_str}'"),
                                e.into(),
                            )
                        })?;
                        if p.is_file() {
                            paths.push(p);
                        } else if p
                            .symlink_metadata()
                            .map(|m| m.file_type().is_symlink())
                            .unwrap_or(false)
                        {
                            return Err(ServuError::ConfigDirective {
                                file: (*dir.span.file).clone(),
                                line: dir.span.line,
                                message: format!(
                                    "broken symlink '{}' matched by include glob '{pattern_str}'",
                                    p.display()
                                ),
                            });
                        }
                    }
                    paths.sort();
                    for p in paths {
                        let included = load_file_recursive(
                            &p,
                            base_dir,
                            active_stack,
                            loaded_files,
                            files_map,
                        )?;
                        out.extend(included);
                    }
                } else {
                    let included = load_file_recursive(
                        &full_pattern,
                        base_dir,
                        active_stack,
                        loaded_files,
                        files_map,
                    )?;
                    out.extend(included);
                }
            }
            Statement::Block(mut blk) => {
                // Ensure span file Arc is retained cleanly while expanding nested blocks
                let _span_file: Arc<PathBuf> = Arc::clone(&blk.span.file);
                expand_includes_in_list(
                    &mut blk.body,
                    base_dir,
                    active_stack,
                    loaded_files,
                    files_map,
                )?;
                out.push(Statement::Block(blk));
            }
            other => out.push(other),
        }
    }

    *stmts = out;
    Ok(())
}
