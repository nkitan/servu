//! NGINX-syntax lexical analyzer with exact source spans and regex quantifier support.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use servu_core::{Result, ServuError};

/// Source location for diagnostic reporting matching `nginx -t`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Span {
    pub file: Arc<PathBuf>,
    pub line: usize,
    pub column: usize,
}

impl Span {
    pub fn new(file: Arc<PathBuf>, line: usize, column: usize) -> Self {
        Self { file, line, column }
    }
}

/// Token kinds emitted by the NGINX configuration lexer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    Word { value: String, quoted: bool },
    Semicolon,
    LBrace,
    RBrace,
}

/// Token annotated with its file/line/column origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

/// Tokenize an NGINX/Angie configuration source buffer.
///
/// Handles:
/// - `#` comments outside quotes
/// - Single- and double-quoted literals with backslash escapes
/// - Unquoted words including `{m,n}` regex quantifiers (e.g. `^/v[0-9]{1,3}/`) without
///   misinterpreting them as block delimiters `{ ... }`.
pub fn tokenize(file: &Path, input: &str) -> Result<Vec<Token>> {
    let file_arc = Arc::new(file.to_path_buf());
    let chars: Vec<char> = input.chars().collect();
    let len = chars.len();
    let mut i = 0;
    let mut line = 1_usize;
    let mut col = 1_usize;
    let mut tokens = Vec::with_capacity(len / 6 + 8);

    while i < len {
        let ch = chars[i];

        // Skip whitespace
        if ch.is_whitespace() {
            if ch == '\n' {
                line += 1;
                col = 1;
            } else {
                col += 1;
            }
            i += 1;
            continue;
        }

        // Skip `#` line comments
        if ch == '#' {
            while i < len && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }

        let start_span = Span::new(Arc::clone(&file_arc), line, col);

        match ch {
            ';' => {
                tokens.push(Token {
                    kind: TokenKind::Semicolon,
                    span: start_span,
                });
                i += 1;
                col += 1;
            }
            '{' => {
                tokens.push(Token {
                    kind: TokenKind::LBrace,
                    span: start_span,
                });
                i += 1;
                col += 1;
            }
            '}' => {
                tokens.push(Token {
                    kind: TokenKind::RBrace,
                    span: start_span,
                });
                i += 1;
                col += 1;
            }
            '\'' | '"' => {
                let quote = ch;
                i += 1;
                col += 1;
                let mut buf = String::new();
                let mut closed = false;

                while i < len {
                    let c = chars[i];
                    if c == '\\' && i + 1 < len {
                        let next = chars[i + 1];
                        match next {
                            'n' => buf.push('\n'),
                            'r' => buf.push('\r'),
                            't' => buf.push('\t'),
                            '\\' => buf.push('\\'),
                            '\'' => buf.push('\''),
                            '"' => buf.push('"'),
                            '$' => {
                                buf.push('\\');
                                buf.push('$');
                            }
                            other => {
                                buf.push('\\');
                                buf.push(other);
                            }
                        }
                        i += 2;
                        col += 2;
                        continue;
                    }
                    if c == quote {
                        closed = true;
                        i += 1;
                        col += 1;
                        break;
                    }
                    if c == '\n' {
                        line += 1;
                        col = 1;
                    } else {
                        col += 1;
                    }
                    buf.push(c);
                    i += 1;
                }

                if !closed {
                    return Err(ServuError::ConfigSyntax {
                        file: (*start_span.file).clone(),
                        line: start_span.line,
                        column: start_span.column,
                        message: format!("unterminated {quote}quoted{quote} string literal"),
                    });
                }

                tokens.push(Token {
                    kind: TokenKind::Word {
                        value: buf,
                        quoted: true,
                    },
                    span: start_span,
                });
            }
            _ => {
                let mut buf = String::new();
                while i < len {
                    let c = chars[i];
                    if c.is_whitespace() || c == ';' {
                        break;
                    }
                    if c == '\\' && i + 1 < len {
                        let next = chars[i + 1];
                        buf.push(next);
                        i += 2;
                        col += 2;
                        continue;
                    }
                    if c == '{' {
                        // Preserve regex quantifiers like `{1,4}` or `{3}` inside unquoted words
                        // and NGINX `${var}` variable interpolation braces.
                        if buf.ends_with('$') {
                            if let Some(consumed) = consume_var_brace(&chars[i..]) {
                                for &vc in &chars[i..i + consumed] {
                                    buf.push(vc);
                                }
                                i += consumed;
                                col += consumed;
                                continue;
                            }
                        } else if let Some(consumed) = consume_regex_quantifier(&chars[i..]) {
                            for &qc in &chars[i..i + consumed] {
                                buf.push(qc);
                            }
                            i += consumed;
                            col += consumed;
                            continue;
                        }
                        break;
                    }
                    if c == '}' {
                        break;
                    }
                    buf.push(c);
                    i += 1;
                    col += 1;
                }

                tokens.push(Token {
                    kind: TokenKind::Word {
                        value: buf,
                        quoted: false,
                    },
                    span: start_span,
                });
            }
        }
    }

    Ok(tokens)
}

/// Check if `slice` starts with `${ident}` (starting at `{`). Returns length including `}`.
fn consume_var_brace(slice: &[char]) -> Option<usize> {
    if slice.first().copied() != Some('{') {
        return None;
    }
    let mut idx = 1;
    while idx < slice.len() && (slice[idx].is_ascii_alphanumeric() || slice[idx] == '_') {
        idx += 1;
    }
    if idx > 1 && slice.get(idx).copied() == Some('}') {
        Some(idx + 1)
    } else {
        None
    }
}

/// Check if `slice` starts with a regex quantifier `{N}`, `{N,}`, or `{N,M}`.
fn consume_regex_quantifier(slice: &[char]) -> Option<usize> {
    if slice.first().copied() != Some('{') {
        return None;
    }
    let mut idx = 1;
    let d1_start = idx;
    while idx < slice.len() && slice[idx].is_ascii_digit() {
        idx += 1;
    }
    if idx == d1_start {
        return None;
    }
    if slice.get(idx).copied() == Some(',') {
        idx += 1;
        while idx < slice.len() && slice[idx].is_ascii_digit() {
            idx += 1;
        }
    }
    if slice.get(idx).copied() == Some('}') {
        Some(idx + 1)
    } else {
        None
    }
}
