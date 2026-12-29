//! Daily rolling secret-redacted diagnostic logger (`F012` / Edge Case `E23`).
//!
//! Writes daily rolling files to `<DATA_ROOT>/logs/cfm.YYYY-MM-DD.log` through a
//! byte-stream [`RedactingWriter`] wrapping BOTH file logs and optional `stderr`
//! (NEVER `stdout`, keeping `cfm-cli` JSON envelopes strictly clean).

use std::collections::HashMap;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};

use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::EnvFilter;

const REDACTED: &str = "[REDACTED]";

/// Canonical lowercase alphanumeric sensitive key names (normalized by stripping `_` and `-`),
/// matching snake_case, camelCase, PascalCase, and kebab-case variants uniformly.
const SENSITIVE_KEY_NORMS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "masterpassword",
    "currentpassword",
    "newpassword",
    "nextpassword",
    "archivepassword",
    "proxypassword",
    "totpsecret",
    "totpsecretbase32",
    "secretbase32",
    "secretnotes",
    "secret",
    "wrappeddek",
    "dek",
    "kek",
    "cookies",
    "cookie",
    "cookievalue",
    "setcookie",
    "authtoken",
    "accesstoken",
    "refreshtoken",
    "apikey",
    "authorization",
    "proxyauthorization",
];

/// Guard keeping the redacted rolling log appender reference alive for the lifetime of `AppContext`.
pub struct LoggingGuard {
    _file_sink: Option<Arc<Mutex<RollingFileAppender>>>,
}

#[derive(Clone)]
struct RedactingMakeWriter {
    file_sink: Option<Arc<Mutex<RollingFileAppender>>>,
    log_to_stderr: bool,
}

struct RedactingBufWriter {
    file_sink: Option<Arc<Mutex<RollingFileAppender>>>,
    log_to_stderr: bool,
    buf: Vec<u8>,
}

impl<'a> MakeWriter<'a> for RedactingMakeWriter {
    type Writer = RedactingBufWriter;

    fn make_writer(&'a self) -> Self::Writer {
        RedactingBufWriter {
            file_sink: self.file_sink.clone(),
            log_to_stderr: self.log_to_stderr,
            buf: Vec::with_capacity(256),
        }
    }
}

impl Write for RedactingBufWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_redacted();
        Ok(())
    }
}

impl RedactingBufWriter {
    fn flush_redacted(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        let raw = String::from_utf8_lossy(&self.buf);
        let scrubbed = redact_log_text(&raw);
        let out_bytes = scrubbed.as_bytes();

        if let Some(ref sink) = self.file_sink {
            if let Ok(mut guard) = sink.lock() {
                let _ = guard.write_all(out_bytes);
                let _ = guard.flush();
            }
        }
        if self.log_to_stderr {
            let mut stderr = io::stderr().lock();
            let _ = stderr.write_all(out_bytes);
            let _ = stderr.flush();
        }
        self.buf.clear();
    }
}

impl Drop for RedactingBufWriter {
    fn drop(&mut self) {
        self.flush_redacted();
    }
}

/// Initializes the global daily rolling redacted `tracing` subscriber writing to
/// `<logs_dir>/cfm.YYYY-MM-DD.log` (and optionally `stderr`, NEVER `stdout`).
///
/// Safe to call multiple times in tests: if a global subscriber is already registered,
/// this returns cleanly without panicking.
pub fn init_redacted_file_logger(logs_dir: &Path, log_to_stderr: bool) -> LoggingGuard {
    let file_sink = build_safe_rolling_appender(logs_dir).map(|a| Arc::new(Mutex::new(a)));

    let make_writer = RedactingMakeWriter {
        file_sink: file_sink.clone(),
        log_to_stderr: log_to_stderr || file_sink.is_none(),
    };

    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,hyper=warn,h2=warn,reqwest=warn"));

    let fmt_layer = tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .with_target(true)
        .with_writer(make_writer);

    let _ = tracing_subscriber::registry()
        .with(env_filter)
        .with(fmt_layer)
        .try_init();

    LoggingGuard {
        _file_sink: file_sink,
    }
}

fn build_safe_rolling_appender(logs_dir: &Path) -> Option<RollingFileAppender> {
    if let Ok(meta) = fs::symlink_metadata(logs_dir) {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return None;
        }
    } else if fs::create_dir_all(logs_dir).is_err() {
        return None;
    }

    RollingFileAppender::builder()
        .rotation(Rotation::DAILY)
        .filename_prefix("cfm")
        .filename_suffix("log")
        .build(logs_dir)
        .ok()
}

/// Maximum recursive peeling depth across nested JSON strings, escaped-JSON layers,
/// and quoted wrapper fields (`msg="..."`, `payload="..."`, `payload='...'`).
const MAX_RECURSION_DEPTH: usize = 8;

/// Maximum structural container nesting depth for the Layer 1 JSON/Python span scanner.
const MAX_CONTAINER_DEPTH: usize = 32;

/// Upper bounds for `O(1)` sensitive key matching (`proxyauthorization` = 18 chars).
const MAX_SENSITIVE_NORM_LEN: usize = 24;
const MAX_SENSITIVE_RAW_LEN: usize = 40;

/// Scrubs credentials, TOTP secrets, auth/cookie headers, `otpauth://` URIs,
/// `CAMOU_CONFIG*` dumps, and URL userinfo (raw & percent-encoded) from log text.
///
/// Uses a bounded recursive (`depth <= 8`), strictly `O(N)` linear-time, fail-closed
/// two-layer architecture:
/// - **Layer 1**: exact-whitespace structured JSON/Python container span redaction +
///   whole escaped-JSON fragment peeling (handling arbitrary JSON nesting without
///   fragile line-wide quote-parity heuristics).
/// - **Layer 2**: strictly `O(N)` single-pass fail-closed line redactor combining
///   unified raw & percent-encoded URLs, `CAMOU_CONFIG*`/`CAMOU_PREFS*`, HTTP
///   auth/cookie headers, and sensitive KV pairs with lazy single-pass balanced caching.
pub fn redact_log_text(input: &str) -> String {
    redact_level(input, 0)
}

fn redact_level(input: &str, depth: usize) -> String {
    if input.is_empty() {
        return String::new();
    }
    if depth < MAX_RECURSION_DEPTH {
        // Step A.2: whole escaped-JSON fragment (`{\"masterPassword\":\"DoubleEscaped\"}`)
        if looks_like_escaped_json_fragment(input) {
            let unescaped = unescape_backslash_quote_layer(input);
            if unescaped != input {
                let redacted = redact_level(&unescaped, depth + 1);
                return if redacted != unescaped {
                    redacted.replace('\\', "\\\\").replace('"', "\\\"")
                } else {
                    input.to_owned()
                };
            }
        }
        // Step A.1: whole multi-line JSON/Python container (single-line handled in 1 pass below)
        if input.contains('\n') || input.contains('\r') {
            if let Some(redacted) = try_redact_whole_container(input, depth) {
                return redacted;
            }
        }
    }
    redact_lines(input, depth)
}

fn redact_lines(input: &str, depth: usize) -> String {
    let bytes = input.as_bytes();
    if !bytes.contains(&b'\n') && !bytes.contains(&b'\r') {
        return redact_single_line(input, depth);
    }
    let mut out = String::with_capacity(input.len());
    let mut start = 0;
    while start < bytes.len() {
        let mut end = start;
        while end < bytes.len() && !matches!(bytes[end], b'\n' | b'\r') {
            end += 1;
        }
        if end > start {
            out.push_str(&redact_single_line(&input[start..end], depth));
        }
        if end >= bytes.len() {
            break;
        }
        let step = 1 + usize::from(bytes[end] == b'\r' && bytes.get(end + 1) == Some(&b'\n'));
        out.push_str(&input[end..end + step]);
        start = end + step;
    }
    out
}

/// Strictly `O(N)` single-pass line redactor unifying Layer 1 inline containers,
/// wrapper peeling, URL redaction, `CAMOU_CONFIG*`, HTTP headers, and sensitive KV pairs.
fn redact_single_line(line: &str, depth: usize) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let (mut plain_start, mut brace_depth, mut fail_until, mut i) = (0, 0, 0, 0);
    let mut cache = LineBalancedCache::default();

    while i < bytes.len() {
        let b = bytes[i];
        if b >= 0x80 {
            i += next_utf8_step(line, i);
            continue;
        }
        // 1. Inline JSON or Python single-quoted container `{...}` / `[...]`
        if matches!(b, b'{' | b'[')
            && depth < MAX_RECURSION_DEPTH
            && i >= fail_until
            && !line[i..].starts_with(REDACTED)
        {
            match parse_inline_container(line, i, depth) {
                ContainerOutcome::Complete { end, edits } => {
                    flush_urls(line, plain_start, i, &mut out);
                    apply_edits(line, i, end, &edits, &mut out);
                    (i, plain_start) = (end, end);
                    continue;
                }
                ContainerOutcome::Partial {
                    err_pos,
                    edits,
                    braces_delta,
                } => {
                    fail_until = err_pos.max(i + 1);
                    if let Some(last) = edits.last() {
                        flush_urls(line, plain_start, i, &mut out);
                        apply_edits(line, i, last.end, &edits, &mut out);
                        brace_depth += braces_delta;
                        (i, plain_start) = (last.end, last.end);
                        continue;
                    }
                }
            }
        }
        // 2. CAMOU_CONFIG* / CAMOU_PREFS* dumps
        if let Some(vs) = match_camou_key_len(bytes, i).and_then(|k| match_kv_sep(bytes, i + k)) {
            flush_urls(line, plain_start, i, &mut out);
            let action = classify_camou_kv(line, vs, &mut cache);
            let end = emit_kv_action(line, i, vs, action, &mut out);
            (i, plain_start) = (end, end);
            continue;
        }
        // 3. HTTP auth/cookie headers (raw headers scrub immediately; closed standalone
        //    containers fall through directly to #4 Sensitive KV without cross-pass drift)
        if let Some(colon) = match_http_header_colon(bytes, i) {
            let val_start = skip_hspace(bytes, colon + 1);
            if standalone_structured_header_end(line, val_start, brace_depth > 0, &mut cache)
                .is_none()
            {
                flush_urls(line, plain_start, i, &mut out);
                out.push_str(&line[i..val_start]);
                out.push_str(REDACTED);
                let end = scan_raw_header_end(line, val_start, brace_depth > 0);
                (i, plain_start) = (end, end);
                continue;
            }
        }
        // 4. Sensitive key-value pairs
        if let Some(vs) = match_sensitive_key_len(bytes, i).and_then(|k| match_kv_sep(bytes, i + k))
        {
            flush_urls(line, plain_start, i, &mut out);
            let action = classify_sensitive_kv(line, vs, &mut cache);
            let end = emit_kv_action(line, i, vs, action, &mut out);
            (i, plain_start) = (end, end);
            continue;
        }
        // 5. Unambiguous cleanly closed non-sensitive wrapper `ident="..."` / `ident='...'`
        if depth < MAX_RECURSION_DEPTH {
            if let Some((q, open_q, close_q)) = match_wrapper(line, i, brace_depth > 0) {
                let raw_inner = &line[open_q + 1..close_q];
                let unescaped = if q == b'"' {
                    unescape_lenient(raw_inner, false)
                } else {
                    unescape_single_quoted(raw_inner)
                };
                let redacted = redact_level(&unescaped, depth + 1);
                flush_urls(line, plain_start, open_q, &mut out);
                if redacted != unescaped {
                    out.push(q as char);
                    if q == b'\'' {
                        out.push_str(&redacted.replace('\'', "\\'"));
                    } else {
                        push_escaped_double_wrapper(&redacted, &mut out);
                    }
                    out.push(q as char);
                } else {
                    out.push_str(&line[open_q..=close_q]);
                }
                (i, plain_start) = (close_q + 1, close_q + 1);
                continue;
            }
        }
        brace_depth = match b {
            b'{' => brace_depth + 1,
            b'}' => brace_depth.saturating_sub(1),
            _ => brace_depth,
        };
        i += 1;
    }

    flush_urls(line, plain_start, bytes.len(), &mut out);
    out
}

fn flush_urls(line: &str, start: usize, end: usize, out: &mut String) {
    if end > start {
        let raw = &line[start..end];
        let s1 = redact_urls_mode(raw, false);
        let s2 = redact_urls_mode(s1.as_ref(), true);
        out.push_str(s2.as_ref());
    }
}

struct TextEdit {
    start: usize,
    end: usize,
    replacement: String,
}

fn apply_edits(input: &str, start: usize, end: usize, edits: &[TextEdit], out: &mut String) {
    let mut cursor = start;
    for e in edits {
        if e.start >= cursor && e.end <= end {
            out.push_str(&input[cursor..e.start]);
            out.push_str(&e.replacement);
            cursor = e.end;
        }
    }
    out.push_str(&input[cursor..end]);
}

// ============================================================================
// Shared Byte, UTF-8 & O(1) Key Matchers
// ============================================================================

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn next_utf8_step(s: &str, i: usize) -> usize {
    if s.as_bytes()[i] < 0x80 {
        1
    } else {
        s[i..].chars().next().map_or(1, char::len_utf8)
    }
}

fn skip_hspace(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
        pos += 1;
    }
    pos
}

fn count_backslashes(bytes: &[u8], pos: usize) -> usize {
    bytes[pos..].iter().take_while(|&&b| b == b'\\').count()
}

fn skip_quote_bs(bytes: &[u8], j: usize, quote: u8) -> usize {
    let bs = count_backslashes(bytes, j);
    j + bs + usize::from(!bs.is_multiple_of(2) && bytes.get(j + bs) == Some(&quote))
}

fn skip_plain_bs(bytes: &[u8], j: usize) -> usize {
    let bs = count_backslashes(bytes, j);
    j + bs + usize::from(!bs.is_multiple_of(2) && matches!(bytes.get(j + bs), Some(b'"' | b'\'')))
}

fn is_sensitive_key_str(key: &str) -> bool {
    let trimmed = key.trim_start_matches(['_', '-']);
    !trimmed.is_empty() && match_sensitive_key_len(trimmed.as_bytes(), 0) == Some(trimmed.len())
}

fn is_camou_key_str(key: &str) -> bool {
    match_camou_key_len(key.as_bytes(), 0) == Some(key.len())
}

/// Strictly `O(1)` sensitive key matcher (early-exits beyond 40 raw / 24 normalized bytes).
fn match_sensitive_key_len(bytes: &[u8], start: usize) -> Option<usize> {
    if !bytes.get(start).is_some_and(u8::is_ascii_alphabetic)
        || (start > 0 && is_ident_byte(bytes[start - 1]))
    {
        return None;
    }
    let (mut norm, mut norm_len, mut end) = ([0u8; MAX_SENSITIVE_NORM_LEN], 0, start);
    while end < bytes.len() {
        let b = bytes[end];
        if matches!(b, b'_' | b'-') {
            end += 1;
        } else if b.is_ascii_alphanumeric() {
            if norm_len >= MAX_SENSITIVE_NORM_LEN {
                return None;
            }
            norm[norm_len] = b.to_ascii_lowercase();
            norm_len += 1;
            end += 1;
        } else {
            break;
        }
        if end - start > MAX_SENSITIVE_RAW_LEN {
            return None;
        }
    }
    (norm_len > 0
        && SENSITIVE_KEY_NORMS
            .iter()
            .any(|k| k.as_bytes() == &norm[..norm_len]))
    .then_some(end - start)
}

fn match_camou_key_len(bytes: &[u8], start: usize) -> Option<usize> {
    if start > 0 && is_ident_byte(bytes[start - 1]) {
        return None;
    }
    let prefix = if bytes[start..].starts_with(b"CAMOU_CONFIG") {
        12
    } else if bytes[start..].starts_with(b"CAMOU_PREFS") {
        11
    } else {
        return None;
    };
    let mut end = start + prefix;
    if bytes.get(end) == Some(&b'_') {
        end += 1;
        while end < bytes.len() && bytes[end].is_ascii_digit() {
            end += 1;
        }
    }
    (!bytes.get(end).is_some_and(|&b| is_ident_byte(b))).then_some(end - start)
}

fn match_kv_sep(bytes: &[u8], mut pos: usize) -> Option<usize> {
    if bytes.get(pos) == Some(&b'\\') && matches!(bytes.get(pos + 1), Some(b'"' | b'\'')) {
        pos += 2;
    } else if matches!(bytes.get(pos), Some(b'"' | b'\'')) {
        pos += 1;
    }
    pos = skip_hspace(bytes, pos);
    matches!(bytes.get(pos), Some(b'=' | b':')).then(|| skip_hspace(bytes, pos + 1))
}

fn match_http_header_colon(bytes: &[u8], start: usize) -> Option<usize> {
    if !bytes.get(start).is_some_and(u8::is_ascii_alphabetic)
        || (start > 0 && (is_ident_byte(bytes[start - 1]) || bytes[start - 1] == b'-'))
    {
        return None;
    }
    for hdr in [
        b"proxy-authorization".as_slice(),
        b"authorization".as_slice(),
        b"set-cookie".as_slice(),
        b"cookie".as_slice(),
    ] {
        let end = start + hdr.len();
        if end < bytes.len() && bytes[start..end].eq_ignore_ascii_case(hdr) {
            let pos = skip_hspace(
                bytes,
                end + usize::from(matches!(bytes.get(end), Some(b'"' | b'\''))),
            );
            if bytes.get(pos) == Some(&b':') {
                return Some(pos);
            }
        }
    }
    None
}

// ============================================================================
// Layer 1: Exact-Whitespace JSON/Python Container Scanner & Escape Helpers
// ============================================================================

#[derive(Clone, Copy)]
enum ValKind {
    Object,
    Array,
    String(u8),
    Number,
    SafeLiteral,
}

enum ContainerOutcome {
    Complete {
        end: usize,
        edits: Vec<TextEdit>,
    },
    Partial {
        err_pos: usize,
        edits: Vec<TextEdit>,
        braces_delta: usize,
    },
}

struct ContainerParser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
    rec_depth: usize,
    open_braces: usize,
    braces_at_last_edit: usize,
    edits: Vec<TextEdit>,
}

fn try_redact_whole_container(input: &str, depth: usize) -> Option<String> {
    let bytes = input.as_bytes();
    let start = bytes.iter().position(|b| !b.is_ascii_whitespace())?;
    if !matches!(bytes[start], b'{' | b'[') {
        return None;
    }
    let ContainerOutcome::Complete { end, edits } = parse_inline_container(input, start, depth)
    else {
        return None;
    };
    if bytes[end..].iter().any(|b| !b.is_ascii_whitespace()) {
        return None;
    }
    if edits.is_empty() {
        return Some(input.to_owned());
    }
    let mut out = String::with_capacity(input.len());
    out.push_str(&input[..start]);
    apply_edits(input, start, end, &edits, &mut out);
    out.push_str(&input[end..]);
    Some(out)
}

fn parse_inline_container(input: &str, start: usize, rec_depth: usize) -> ContainerOutcome {
    let mut p = ContainerParser {
        input,
        bytes: input.as_bytes(),
        pos: start,
        rec_depth,
        open_braces: 0,
        braces_at_last_edit: 0,
        edits: Vec::new(),
    };
    match p.parse_value(0, false) {
        Ok(_) => ContainerOutcome::Complete {
            end: p.pos,
            edits: p.edits,
        },
        Err(err_pos) => ContainerOutcome::Partial {
            err_pos,
            edits: p.edits,
            braces_delta: p.braces_at_last_edit,
        },
    }
}

impl ContainerParser<'_> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn at_boundary(&self, pos: usize) -> bool {
        pos == self.bytes.len()
            || self.bytes[pos].is_ascii_whitespace()
            || matches!(self.bytes[pos], b',' | b'}' | b']')
    }

    fn push_edit(&mut self, start: usize, end: usize, replacement: String) {
        self.edits.push(TextEdit {
            start,
            end,
            replacement,
        });
        self.braces_at_last_edit = self.open_braces;
    }

    fn parse_value(&mut self, depth: usize, suppress: bool) -> Result<ValKind, usize> {
        if depth > MAX_CONTAINER_DEPTH {
            return Err(self.pos);
        }
        self.skip_ws();
        match self.bytes.get(self.pos).copied() {
            Some(b'{') => self.parse_object(depth + 1, suppress),
            Some(b'[') => {
                if self.input[self.pos..].starts_with(REDACTED)
                    && self.at_boundary(self.pos + REDACTED.len())
                {
                    self.pos += REDACTED.len();
                    return Ok(ValKind::SafeLiteral);
                }
                self.parse_array(depth + 1, suppress)
            }
            Some(q @ (b'"' | b'\'')) => {
                self.parse_string(q)?;
                Ok(ValKind::String(q))
            }
            Some(b'-' | b'0'..=b'9') => {
                let num_start = self.pos;
                while self.pos < self.bytes.len()
                    && (self.bytes[self.pos].is_ascii_digit()
                        || matches!(self.bytes[self.pos], b'-' | b'+' | b'.' | b'e' | b'E'))
                {
                    self.pos += 1;
                }
                if serde_json::from_str::<serde_json::Number>(&self.input[num_start..self.pos])
                    .is_ok()
                {
                    Ok(ValKind::Number)
                } else {
                    Err(self.pos)
                }
            }
            Some(_) => {
                for kw in ["true", "false", "null", "True", "False", "None"] {
                    if self.input[self.pos..].starts_with(kw)
                        && self.at_boundary(self.pos + kw.len())
                    {
                        self.pos += kw.len();
                        return Ok(ValKind::SafeLiteral);
                    }
                }
                Err(self.pos)
            }
            None => Err(self.pos),
        }
    }

    fn parse_object(&mut self, depth: usize, suppress: bool) -> Result<ValKind, usize> {
        self.pos += 1;
        self.open_braces += 1;
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            self.open_braces -= 1;
            return Ok(ValKind::Object);
        }
        loop {
            self.skip_ws();
            let Some(key_q @ (b'"' | b'\'')) = self.bytes.get(self.pos).copied() else {
                return Err(self.pos);
            };
            let key_start = self.pos;
            self.parse_string(key_q)?;
            let key_end = self.pos;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(self.pos);
            }
            self.pos += 1;
            self.skip_ws();

            let key_str = unescape_container_token(key_q, &self.input[key_start..key_end]);
            let sensitive = is_camou_key_str(&key_str) || is_sensitive_key_str(&key_str);
            let (val_start, saved) = (self.pos, self.edits.len());
            let kind = self.parse_value(depth, suppress || sensitive)?;
            let val_end = self.pos;

            if !suppress {
                if sensitive {
                    match kind {
                        ValKind::SafeLiteral => {}
                        ValKind::String(val_q) => {
                            if unescape_container_token(val_q, &self.input[val_start..val_end])
                                != REDACTED
                            {
                                let qch = val_q as char;
                                self.push_edit(val_start, val_end, format!("{qch}{REDACTED}{qch}"));
                            }
                        }
                        ValKind::Object | ValKind::Array | ValKind::Number => {
                            self.edits.truncate(saved);
                            self.push_edit(val_start, val_end, REDACTED.to_owned());
                        }
                    }
                } else if let ValKind::String(val_q) = kind {
                    self.redact_leaf_string(val_start, val_end, val_q);
                }
            }
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.open_braces -= 1;
                    return Ok(ValKind::Object);
                }
                _ => return Err(self.pos),
            }
        }
    }

    fn parse_array(&mut self, depth: usize, suppress: bool) -> Result<ValKind, usize> {
        self.pos += 1;
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(ValKind::Array);
        }
        loop {
            self.skip_ws();
            let val_start = self.pos;
            let kind = self.parse_value(depth, suppress)?;
            let val_end = self.pos;
            if !suppress {
                if let ValKind::String(val_q) = kind {
                    self.redact_leaf_string(val_start, val_end, val_q);
                }
            }
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(ValKind::Array);
                }
                _ => return Err(self.pos),
            }
        }
    }

    fn redact_leaf_string(&mut self, start: usize, end: usize, q: u8) {
        let unescaped = unescape_container_token(q, &self.input[start..end]);
        let redacted = redact_level(&unescaped, self.rec_depth + 1);
        if redacted != unescaped {
            let encoded = if q == b'"' {
                match serde_json::to_string(&redacted) {
                    Ok(s) => s,
                    Err(_) => format!("\"{REDACTED}\""),
                }
            } else {
                format!("'{}'", redacted.replace('\'', "\\'"))
            };
            self.push_edit(start, end, encoded);
        }
    }

    fn parse_string(&mut self, quote: u8) -> Result<(), usize> {
        self.pos += 1;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b >= 0x80 {
                self.pos += next_utf8_step(self.input, self.pos);
            } else if matches!(b, b'\n' | b'\r') {
                return Err(self.pos);
            } else if b == b'\\' {
                if quote == b'"' {
                    if self.pos + 1 >= self.bytes.len()
                        || matches!(self.bytes[self.pos + 1], b'\n' | b'\r')
                    {
                        return Err(self.pos);
                    }
                    self.pos += 1 + next_utf8_step(self.input, self.pos + 1);
                } else {
                    self.pos = skip_quote_bs(self.bytes, self.pos, b'\'');
                }
            } else if b == quote {
                self.pos += 1;
                return Ok(());
            } else {
                self.pos += 1;
            }
        }
        Err(self.pos)
    }
}

/// Decodes a quoted JSON (`"..."`) or Python (`'...'`) token using `serde_json` on RFC 8259
/// strings and falling back cleanly to lenient unescaping for non-RFC escapes (`\'`, `\中`).
fn unescape_container_token(quote: u8, token: &str) -> String {
    if quote == b'"' {
        if let Ok(decoded) = serde_json::from_str::<String>(token) {
            return decoded;
        }
        unescape_lenient(&token[1..token.len() - 1], true)
    } else {
        unescape_single_quoted(&token[1..token.len() - 1])
    }
}

fn unescape_lenient(raw: &str, json_mode: bool) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            let decoded = match bytes[i + 1] {
                b'"' => Some('"'),
                b'\\' => Some('\\'),
                b'n' => Some('\n'),
                b'r' => Some('\r'),
                b't' => Some('\t'),
                b'/' if json_mode => Some('/'),
                b'\'' if json_mode => Some('\''),
                b'b' if json_mode => Some('\x08'),
                b'f' if json_mode => Some('\x0c'),
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                i += 2;
            } else {
                let step = next_utf8_step(raw, i + 1);
                out.push_str(&raw[i..i + 1 + step]);
                i += 1 + step;
            }
        } else {
            let step = next_utf8_step(raw, i);
            out.push_str(&raw[i..i + step]);
            i += step;
        }
    }
    out
}

fn push_escaped_double_wrapper(value: &str, out: &mut String) {
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(ch),
        }
    }
}

fn unescape_single_quoted(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            let bs = count_backslashes(bytes, i);
            if !bs.is_multiple_of(2) && bytes.get(i + bs) == Some(&b'\'') {
                out.push_str(&raw[i..i + bs - 1]);
                out.push('\'');
                i += bs + 1;
            } else {
                out.push_str(&raw[i..i + bs]);
                i += bs;
            }
        } else {
            let step = next_utf8_step(raw, i);
            out.push_str(&raw[i..i + step]);
            i += step;
        }
    }
    out
}

fn looks_like_escaped_json_fragment(input: &str) -> bool {
    let trimmed = input.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() < 4
        || !((bytes[0] == b'{' && bytes[bytes.len() - 1] == b'}')
            || (bytes[0] == b'[' && bytes[bytes.len() - 1] == b']'))
    {
        return false;
    }
    let (mut k, mut openers) = (0, 0);
    while k < bytes.len() && openers < 8 && matches!(bytes[k], b'{' | b'[') {
        k += 1;
        openers += 1;
        while k < bytes.len() && bytes[k].is_ascii_whitespace() {
            k += 1;
        }
    }
    bytes.get(k) == Some(&b'\\')
        && matches!(bytes.get(k + 1), Some(b'"' | b'\\'))
        && trimmed.contains("\\\"")
}

fn unescape_backslash_quote_layer(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && matches!(bytes.get(i + 1), Some(b'\\' | b'"')) {
            out.push(bytes[i + 1] as char);
            i += 2;
        } else {
            let step = next_utf8_step(raw, i);
            out.push_str(&raw[i..i + step]);
            i += step;
        }
    }
    out
}

// ============================================================================
// Unambiguous Cleanly-Balanced Non-Sensitive Wrapper Detection
// ============================================================================

fn match_wrapper(line: &str, start: usize, in_braces: bool) -> Option<(u8, usize, usize)> {
    let bytes = line.as_bytes();
    if !matches!(bytes.get(start), Some(b'A'..=b'Z' | b'a'..=b'z' | b'_'))
        || (start > 0 && is_ident_byte(bytes[start - 1]))
    {
        return None;
    }
    let mut end = start + 1;
    while end < bytes.len()
        && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'_' | b'-'))
    {
        end += 1;
        if end - start > 64 {
            return None;
        }
    }
    let ident = &line[start..end];
    if is_sensitive_key_str(ident) || is_camou_key_str(ident) {
        return None;
    }
    let sep_pos = skip_hspace(bytes, end);
    let is_colon = match *bytes.get(sep_pos)? {
        b'=' => false,
        b':' if in_braces => true,
        _ => return None,
    };
    let open_q = skip_hspace(bytes, sep_pos + 1);
    let Some(q @ (b'"' | b'\'')) = bytes.get(open_q).copied() else {
        return None;
    };
    let close_q = find_unescaped_quote(bytes, open_q + 1, q)?;
    let after = close_q + 1;
    let valid_after = if is_colon {
        matches!(bytes.get(skip_hspace(bytes, after)), Some(b',' | b'}'))
    } else {
        after == bytes.len()
            || bytes[after].is_ascii_whitespace()
            || matches!(bytes[after], b',' | b';' | b'}' | b']' | b')')
    };
    valid_after.then_some((q, open_q, close_q))
}

fn find_unescaped_quote(bytes: &[u8], start: usize, quote: u8) -> Option<usize> {
    let mut j = start;
    while j < bytes.len() {
        match bytes[j] {
            b'\\' => j = skip_quote_bs(bytes, j, quote),
            b if b == quote => return Some(j),
            b'\n' | b'\r' => return None,
            _ => j += 1,
        }
    }
    None
}

// ============================================================================
// Layer 2: Unified URLs, CAMOU_CONFIG*, Fail-Closed Headers & Sensitive KV
// ============================================================================

fn redact_urls_mode(input: &str, encoded: bool) -> std::borrow::Cow<'_, str> {
    let bytes = input.as_bytes();
    let find_sep = |from: usize| -> Option<usize> {
        if encoded {
            (from..bytes.len().saturating_sub(8))
                .find(|&j| bytes[j] == b'%' && bytes[j..j + 9].eq_ignore_ascii_case(b"%3a%2f%2f"))
        } else {
            input[from..].find("://").map(|rel| from + rel)
        }
    };
    let Some(mut sep_start) = find_sep(0) else {
        return std::borrow::Cow::Borrowed(input);
    };
    let delim_len = if encoded { 9 } else { 3 };
    let (mut out, mut i) = (String::with_capacity(input.len()), 0);

    loop {
        let auth_start = sep_start + delim_len;
        let mut scheme_start = sep_start;
        while scheme_start > 0
            && (bytes[scheme_start - 1].is_ascii_alphanumeric()
                || matches!(bytes[scheme_start - 1], b'+' | b'-' | b'.'))
        {
            scheme_start -= 1;
        }
        let opened_by_quote = (scheme_start > 0 && matches!(bytes[scheme_start - 1], b'"' | b'\''))
            .then(|| bytes[scheme_start - 1]);

        out.push_str(&input[i..auth_start]);
        if let Some((at_pos, at_len)) =
            scan_url_authority(input, auth_start, opened_by_quote, encoded)
        {
            out.push_str(REDACTED);
            out.push_str(&input[at_pos..at_pos + at_len]);
            i = at_pos + at_len;
        } else {
            i = auth_start;
        }
        match find_sep(i) {
            Some(next) => sep_start = next,
            None => break,
        }
    }

    out.push_str(&input[i..]);
    std::borrow::Cow::Owned(out)
}

fn scan_url_authority(
    input: &str,
    auth_start: usize,
    opened_by_quote: Option<u8>,
    encoded: bool,
) -> Option<(usize, usize)> {
    let bytes = input.as_bytes();
    let (mut scan, mut last_at) = (auth_start, None);
    while scan < bytes.len() {
        let b = bytes[scan];
        if b >= 0x80 {
            let Some(ch) = input[scan..].chars().next() else {
                break;
            };
            if ch.is_whitespace() {
                break;
            }
            scan += ch.len_utf8();
            continue;
        }
        if b.is_ascii_whitespace() || matches!(b, b'/' | b'?' | b'#' | b'}' | b']' | b'>') {
            break;
        }
        if encoded && b == b'%' && scan + 3 <= bytes.len() {
            let tri = &bytes[scan..scan + 3];
            if tri.eq_ignore_ascii_case(b"%2f")
                || tri.eq_ignore_ascii_case(b"%3f")
                || tri.eq_ignore_ascii_case(b"%23")
            {
                break;
            }
            if tri.eq_ignore_ascii_case(b"%40") {
                last_at = Some((scan, 3));
                scan += 3;
                continue;
            }
        }
        if b == b'\\' {
            let bs = count_backslashes(bytes, scan);
            if !bs.is_multiple_of(2) && matches!(bytes.get(scan + bs), Some(b'"' | b'\'')) {
                scan += bs + 1;
            } else if bs.is_multiple_of(2)
                && opened_by_quote.is_some_and(|q| bytes.get(scan + bs) == Some(&q))
            {
                break;
            } else {
                scan += bs;
            }
            continue;
        }
        if (b == b'\'' && opened_by_quote == Some(b'\''))
            || (b == b'"'
                && (opened_by_quote == Some(b'"')
                    || bytes
                        .get(scan + 1)
                        .is_none_or(|&n| n.is_ascii_whitespace() || matches!(n, b'}' | b']'))
                    || bytes[scan + 1..].starts_with(b",\"")))
        {
            break;
        }
        if !encoded && b == b'@' {
            last_at = Some((scan, 1));
        }
        scan += 1;
    }
    last_at
}

enum KvAction {
    Preserve(usize),
    Redact(usize),
    Quote(usize, u8),
    EscQuote(usize, u8),
}

fn emit_kv_action(
    line: &str,
    key_start: usize,
    val_start: usize,
    action: KvAction,
    out: &mut String,
) -> usize {
    match action {
        KvAction::Preserve(end) => {
            out.push_str(&line[key_start..end]);
            end
        }
        KvAction::Redact(end) => {
            out.push_str(&line[key_start..val_start]);
            out.push_str(REDACTED);
            end
        }
        KvAction::Quote(end, q) => {
            out.push_str(&line[key_start..val_start]);
            out.push(q as char);
            out.push_str(REDACTED);
            out.push(q as char);
            end
        }
        KvAction::EscQuote(end, q) => {
            out.push_str(&line[key_start..val_start]);
            out.push('\\');
            out.push(q as char);
            out.push_str(REDACTED);
            out.push('\\');
            out.push(q as char);
            end
        }
    }
}

fn classify_camou_kv(line: &str, val_start: usize, cache: &mut LineBalancedCache) -> KvAction {
    let bytes = line.as_bytes();
    if let Some(&q @ (b'"' | b'\'')) = bytes.get(val_start) {
        return KvAction::Quote(scan_camou_quoted(line, val_start, q, false, cache), q);
    }
    if bytes.get(val_start) == Some(&b'\\') {
        if let Some(&q @ (b'"' | b'\'')) = bytes.get(val_start + 1) {
            return KvAction::EscQuote(scan_camou_quoted(line, val_start, q, true, cache), q);
        }
    }
    if bytes.get(val_start) == Some(&b'{') {
        return KvAction::Redact(match scan_camou_brace_end(line, val_start) {
            Some(b_end) => scan_value_tail_end(line, b_end, false, cache),
            None => bytes.len(),
        });
    }
    classify_unquoted_scalar(line, val_start, false, cache)
}

fn scan_camou_quoted(
    line: &str,
    val_start: usize,
    q: u8,
    escaped: bool,
    cache: &mut LineBalancedCache,
) -> usize {
    let bytes = line.as_bytes();
    let inner_start = val_start + if escaped { 2 } else { 1 };
    let obj_start = skip_hspace(bytes, inner_start);
    let close_from = |from: usize, cache: &mut LineBalancedCache| -> usize {
        let closed = if escaped {
            scan_escaped_quote_closed_from(line, from, q, cache)
        } else {
            scan_quoted_closed_from(line, from, q, cache)
        };
        closed.map_or(bytes.len(), |q_end| {
            scan_value_tail_end(line, q_end, false, cache)
        })
    };
    if bytes.get(obj_start) == Some(&b'{') {
        let Some(brace_end) = scan_camou_brace_end(line, obj_start) else {
            return bytes.len();
        };
        let k = skip_hspace(bytes, brace_end);
        let direct = if escaped {
            (bytes.get(k) == Some(&b'\\') && bytes.get(k + 1) == Some(&q)).then_some(k + 2)
        } else {
            (bytes.get(k) == Some(&q)).then_some(k + 1)
        };
        return match direct {
            Some(after_q) => scan_value_tail_end(line, after_q, false, cache),
            None => close_from(brace_end, cache),
        };
    }
    close_from(inner_start, cache)
}

fn scan_camou_brace_end(line: &str, obj_start: usize) -> Option<usize> {
    let bytes = line.as_bytes();
    let (mut depth, mut in_quote, mut j) = (0usize, None::<(bool, u8)>, obj_start);
    while j < bytes.len() {
        let b = bytes[j];
        if matches!(b, b'\n' | b'\r') {
            return None;
        }
        if let Some((esc, q)) = in_quote {
            if b == b'\\' {
                let bs = count_backslashes(bytes, j);
                if esc && bs == 1 && bytes.get(j + 1) == Some(&q) {
                    in_quote = None;
                    j += 2;
                } else {
                    j = j
                        + bs
                        + usize::from(!bs.is_multiple_of(2) && bytes.get(j + bs) == Some(&q));
                }
            } else {
                if !esc && b == q {
                    in_quote = None;
                }
                j += 1;
            }
            continue;
        }
        match b {
            b'{' => {
                depth += 1;
                j += 1;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                j += 1;
                if depth == 0 {
                    return Some(j);
                }
            }
            b'"' | b'\'' => {
                in_quote = Some((false, b));
                j += 1;
            }
            b'\\' => {
                let bs = count_backslashes(bytes, j);
                if bs == 1 && matches!(bytes.get(j + 1), Some(b'"' | b'\'')) {
                    in_quote = Some((true, bytes[j + 1]));
                    j += 2;
                } else {
                    j += bs;
                }
            }
            _ => j += 1,
        }
    }
    None
}

fn standalone_structured_header_end(
    line: &str,
    val_start: usize,
    in_braces: bool,
    cache: &mut LineBalancedCache,
) -> Option<usize> {
    let bytes = line.as_bytes();
    let end = if line[val_start..].starts_with("Some(") {
        cache.match_close(line, val_start + 4, b'(', b')')?
    } else if line[val_start..].starts_with(REDACTED) {
        val_start + REDACTED.len()
    } else {
        match bytes.get(val_start).copied()? {
            q @ (b'"' | b'\'') => scan_quoted_closed_from(line, val_start + 1, q, cache)?,
            b'[' => cache.match_close(line, val_start, b'[', b']')?,
            b'{' => cache.match_close(line, val_start, b'{', b'}')?,
            _ => return None,
        }
    };
    let k = skip_hspace(bytes, end);
    if k == bytes.len() || matches!(bytes[k], b'\n' | b'\r' | b'}' | b']' | b')') {
        return Some(end);
    }
    (bytes[k] == b',' && in_braces && is_structured_field_after_comma(line, k + 1, cache))
        .then_some(end)
}

fn is_structured_field_after_comma(
    line: &str,
    start: usize,
    cache: &mut LineBalancedCache,
) -> bool {
    let bytes = line.as_bytes();
    let k = skip_hspace(bytes, start);
    if k == bytes.len() || matches!(bytes[k], b'}' | b']' | b'\n' | b'\r') {
        return true;
    }
    if matches!(bytes[k], b'"' | b'\'') {
        return scan_quoted_closed_from(line, k + 1, bytes[k], cache)
            .is_some_and(|q_end| bytes.get(skip_hspace(bytes, q_end)) == Some(&b':'));
    }
    if bytes[k].is_ascii_alphabetic() || bytes[k] == b'_' {
        let mut end = k + 1;
        while end < bytes.len()
            && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'_' | b'-'))
        {
            end += 1;
            if end - k > 64 {
                return false;
            }
        }
        return bytes.get(skip_hspace(bytes, end)) == Some(&b':');
    }
    false
}

fn scan_raw_header_end(line: &str, val_start: usize, in_braces: bool) -> usize {
    let bytes = line.as_bytes();
    if !in_braces {
        return bytes.len();
    }
    let (mut inner_braces, mut in_quote, mut j) = (0usize, None::<u8>, val_start);
    while j < bytes.len() {
        let b = bytes[j];
        if let Some(q) = in_quote {
            j = step_inside_quote(bytes, j, q, &mut in_quote);
            continue;
        }
        match b {
            b'"' | b'\''
                if !(b == b'\'' && j > val_start && bytes[j - 1].is_ascii_alphanumeric()) =>
            {
                in_quote = Some(b);
            }
            b'{' => inner_braces += 1,
            b'}' if inner_braces == 0 => return j,
            b'}' => inner_braces -= 1,
            _ => {}
        }
        j += 1;
    }
    bytes.len()
}

fn step_inside_quote(bytes: &[u8], j: usize, q: u8, in_quote: &mut Option<u8>) -> usize {
    if bytes[j] == b'\\' {
        skip_quote_bs(bytes, j, q)
    } else {
        if bytes[j] == q {
            *in_quote = None;
        }
        j + 1
    }
}

// --- Lazy Single-Pass O(N) LineBalancedCache & Sensitive KV Classifier ---

#[derive(Default)]
struct LineBalancedCache {
    maps: [Option<HashMap<usize, usize>>; 3],
    no_quote_close: [bool; 2],
    no_esc_quote_close: [bool; 2],
}

impl LineBalancedCache {
    fn match_close(&mut self, line: &str, open_pos: usize, open: u8, close: u8) -> Option<usize> {
        let idx = match open {
            b'(' => 0,
            b'[' => 1,
            _ => 2,
        };
        if let Some(ref map) = self.maps[idx] {
            return map.get(&open_pos).copied();
        }
        if let Some(end) = fast_scan_balanced_close(line.as_bytes(), open_pos, open, close) {
            return Some(end);
        }
        let map = build_balanced_map(line.as_bytes(), open_pos, open, close);
        let hit = map.get(&open_pos).copied();
        self.maps[idx] = Some(map);
        hit
    }
}

fn fast_scan_balanced_close(bytes: &[u8], open_pos: usize, open: u8, close: u8) -> Option<usize> {
    let (mut depth, mut in_quote, mut j) = (0usize, None::<u8>, open_pos);
    while j < bytes.len() {
        let b = bytes[j];
        if matches!(b, b'\n' | b'\r') {
            return None;
        }
        if let Some(q) = in_quote {
            j = step_inside_quote(bytes, j, q, &mut in_quote);
            continue;
        }
        if b == b'\\' {
            j = skip_plain_bs(bytes, j);
            continue;
        }
        if matches!(b, b'"' | b'\'')
            && !(b == b'\'' && j > open_pos && bytes[j - 1].is_ascii_alphanumeric())
        {
            in_quote = Some(b);
        } else if b == open {
            depth += 1;
        } else if b == close {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(j + 1);
            }
        }
        j += 1;
    }
    None
}

fn build_balanced_map(bytes: &[u8], start: usize, open: u8, close: u8) -> HashMap<usize, usize> {
    let (mut last_dq, mut last_sq) = (0usize, 0usize);
    for (idx, &b) in bytes.iter().enumerate().skip(start) {
        if b == b'"' {
            last_dq = idx;
        } else if b == b'\'' {
            last_sq = idx;
        }
    }
    let (mut map, mut stack, mut in_quote, mut j) = (HashMap::new(), Vec::new(), None::<u8>, start);
    while j < bytes.len() {
        let b = bytes[j];
        if matches!(b, b'\n' | b'\r') {
            break;
        }
        if let Some(q) = in_quote {
            j = step_inside_quote(bytes, j, q, &mut in_quote);
            continue;
        }
        if b == b'\\' {
            j = skip_plain_bs(bytes, j);
            continue;
        }
        if b == b'"' && j < last_dq {
            in_quote = Some(b'"');
        } else if b == b'\'' && j < last_sq && !(j > start && bytes[j - 1].is_ascii_alphanumeric())
        {
            in_quote = Some(b'\'');
        } else if b == open {
            stack.push(j);
        } else if b == close {
            if let Some(op) = stack.pop() {
                map.insert(op, j + 1);
            }
        }
        j += 1;
    }
    map
}

fn scan_quoted_closed_from(
    line: &str,
    start: usize,
    quote: u8,
    cache: &mut LineBalancedCache,
) -> Option<usize> {
    let qidx = usize::from(quote == b'\'');
    if cache.no_quote_close[qidx] {
        return None;
    }
    match find_unescaped_quote(line.as_bytes(), start, quote) {
        Some(close_pos) => Some(close_pos + 1),
        None => {
            cache.no_quote_close[qidx] = true;
            None
        }
    }
}

fn scan_escaped_quote_closed_from(
    line: &str,
    start: usize,
    quote: u8,
    cache: &mut LineBalancedCache,
) -> Option<usize> {
    let qidx = usize::from(quote == b'\'');
    if cache.no_esc_quote_close[qidx] {
        return None;
    }
    let bytes = line.as_bytes();
    let mut j = start;
    while j < bytes.len() && !matches!(bytes[j], b'\n' | b'\r') {
        if bytes[j] == b'\\' {
            let bs = count_backslashes(bytes, j);
            if bs == 1 && bytes.get(j + 1) == Some(&quote) {
                return Some(j + 2);
            }
            j = j + bs + usize::from(!bs.is_multiple_of(2) && bytes.get(j + bs) == Some(&quote));
        } else {
            j += 1;
        }
    }
    cache.no_esc_quote_close[qidx] = true;
    None
}

fn classify_sensitive_kv(line: &str, val_start: usize, cache: &mut LineBalancedCache) -> KvAction {
    let bytes = line.as_bytes();
    if let Some(&q @ (b'"' | b'\'')) = bytes.get(val_start) {
        return match scan_quoted_closed_from(line, val_start + 1, q, cache) {
            Some(q_end) => KvAction::Quote(scan_value_tail_end(line, q_end, true, cache), q),
            None => KvAction::Redact(bytes.len()),
        };
    }
    if bytes.get(val_start) == Some(&b'\\') {
        if let Some(&q @ (b'"' | b'\'')) = bytes.get(val_start + 1) {
            return match scan_escaped_quote_closed_from(line, val_start + 2, q, cache) {
                Some(q_end) => KvAction::EscQuote(scan_value_tail_end(line, q_end, true, cache), q),
                None => KvAction::Redact(bytes.len()),
            };
        }
    }
    if line[val_start..].starts_with("Some(") {
        if let Some(c_end) = cache.match_close(line, val_start + 4, b'(', b')') {
            return KvAction::Redact(scan_value_tail_end(line, c_end, true, cache));
        }
    }
    if bytes.get(val_start) == Some(&b'[') {
        if line[val_start..].starts_with(REDACTED) {
            let after = val_start + REDACTED.len();
            return if after == bytes.len() || is_plain_delimiter(bytes[after], true) {
                KvAction::Preserve(after)
            } else {
                KvAction::Redact(scan_value_tail_end(line, after, true, cache))
            };
        }
        if let Some(c_end) = cache.match_close(line, val_start, b'[', b']') {
            return KvAction::Redact(scan_value_tail_end(line, c_end, true, cache));
        }
    }
    if bytes.get(val_start) == Some(&b'{') {
        if let Some(c_end) = cache.match_close(line, val_start, b'{', b'}') {
            return KvAction::Redact(scan_value_tail_end(line, c_end, true, cache));
        }
    }
    classify_unquoted_scalar(line, val_start, true, cache)
}

fn classify_unquoted_scalar(
    line: &str,
    val_start: usize,
    stop_on_amp: bool,
    cache: &mut LineBalancedCache,
) -> KvAction {
    let end = scan_value_tail_end(line, val_start, stop_on_amp, cache);
    if end == val_start
        || matches!(
            &line[val_start..end],
            "null" | "None" | "true" | "false" | REDACTED
        )
    {
        KvAction::Preserve(end)
    } else {
        KvAction::Redact(end)
    }
}

fn is_plain_delimiter(b: u8, stop_on_amp: bool) -> bool {
    b.is_ascii_whitespace()
        || matches!(b, b',' | b'}' | b']' | b')' | b';')
        || (stop_on_amp && b == b'&')
}

fn scan_value_tail_end(
    line: &str,
    start: usize,
    stop_on_amp: bool,
    cache: &mut LineBalancedCache,
) -> usize {
    let bytes = line.as_bytes();
    let mut j = start;
    while j < bytes.len() {
        let b = bytes[j];
        if b >= 0x80 {
            let Some(ch) = line[j..].chars().next() else {
                break;
            };
            if ch.is_whitespace() {
                break;
            }
            j += ch.len_utf8();
            continue;
        }
        if is_plain_delimiter(b, stop_on_amp) {
            break;
        }
        match b {
            b'\\' => {
                let bs = count_backslashes(bytes, j);
                if bs == 1 {
                    if let Some(&q @ (b'"' | b'\'')) = bytes.get(j + 1) {
                        j = scan_escaped_quote_closed_from(line, j + 2, q, cache).unwrap_or(j + 2);
                        continue;
                    }
                }
                j = skip_plain_bs(bytes, j);
            }
            b'(' | b'[' | b'{' => {
                let close = match b {
                    b'(' => b')',
                    b'[' => b']',
                    _ => b'}',
                };
                j = cache.match_close(line, j, b, close).unwrap_or(j + 1);
            }
            b'"' | b'\'' => {
                if b == b'\'' && j > start && bytes[j - 1].is_ascii_alphanumeric() {
                    j += 1;
                } else {
                    j = scan_quoted_closed_from(line, j + 1, b, cache).unwrap_or(j + 1);
                }
            }
            _ => j += 1,
        }
    }
    j
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn redacts_all_e23_secret_classes_without_panicking_on_utf8() {
        let raw = concat!(
            "proxy=socks5h://alice:s3cr3tP@ss@127.0.0.1:1080 ",
            "encoded=https%3A%2F%2Fbob%3AencPass99%40proxy.example.com%2Fapi ",
            "otp=otpauth://totp/GitHub:dev?secret=JBSWY3DPEHPK3PXP&issuer=GitHub ",
            "{\"master_password\":\"UltraSecret!1\",\"totp_secret\":\"ABCD2345\",\"secret_notes\":\"私钥笔记\",\"dek\":\"deadbeef\"} ",
            "Proxy-Authorization: Basic dXNlcjpwYXNz\n",
            "Cookie: session=topsecret_cookie_123; sid=xyz\n",
            "CAMOU_CONFIG_1={\"navigator.userAgent\":\"secret\"} ",
            "benign=12345"
        );

        let scrubbed = redact_log_text(raw);
        for forbidden in [
            "s3cr3tP",
            "encPass99",
            "JBSWY3DPEHPK3PXP",
            "UltraSecret!1",
            "ABCD2345",
            "私钥笔记",
            "deadbeef",
            "dXNlcjpwYXNz",
            "topsecret_cookie_123",
            "navigator.userAgent",
        ] {
            assert!(
                !scrubbed.contains(forbidden),
                "leaked {forbidden} in: {scrubbed}"
            );
        }
        assert!(scrubbed.contains("socks5h://[REDACTED]@127.0.0.1:1080"));
        assert!(scrubbed.contains("benign=12345"));
    }

    #[test]
    fn redacting_file_writer_writes_daily_log_and_scrubs_secrets() {
        let tmp = TempDir::new().expect("tempdir");
        let logs_dir = tmp.path().join("logs");
        let sink = Arc::new(Mutex::new(
            build_safe_rolling_appender(&logs_dir).expect("appender"),
        ));
        let make_writer = RedactingMakeWriter {
            file_sink: Some(sink),
            log_to_stderr: false,
        };

        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(make_writer)
            .finish();

        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(
                password = "MyRawPassword123",
                proxy_url = "http://user:MyProxyPass@10.0.0.1:8080",
                "audit_probe_event"
            );
        });

        let entries: Vec<_> = fs::read_dir(&logs_dir)
            .expect("read logs")
            .flatten()
            .collect();
        assert_eq!(entries.len(), 1);
        let name = entries[0].file_name().to_string_lossy().into_owned();
        assert!(
            name.starts_with("cfm.") && name.ends_with(".log"),
            "got {name}"
        );
        let content = fs::read_to_string(entries[0].path()).expect("read log");
        assert!(content.contains("audit_probe_event"));
        assert!(!content.contains("MyRawPassword123"));
        assert!(!content.contains("MyProxyPass"));
        assert!(content.contains("[REDACTED]"));
    }

    #[test]
    fn closes_all_five_redaction_bypass_classes_while_preserving_exact_metadata() {
        // 1. Unquoted prefix-match bypasses (`true*`, `null*`, `None*`, `false*`, `[REDACTED]*`)
        let prefix_input = concat!(
            "password=trueSecret123 ",
            "password=nullPass99 ",
            "secret=None12345 ",
            "totp_secret=falseAlarm! ",
            "password=[REDACTED]RealSecret"
        );
        let prefix_scrubbed = redact_log_text(prefix_input);
        for leaked in [
            "trueSecret123",
            "nullPass99",
            "None12345",
            "falseAlarm!",
            "RealSecret",
        ] {
            assert!(
                !prefix_scrubbed.contains(leaked),
                "prefix bypass leaked {leaked} in: {prefix_scrubbed}"
            );
        }
        assert_eq!(
            prefix_scrubbed,
            "password=[REDACTED] password=[REDACTED] secret=[REDACTED] totp_secret=[REDACTED] password=[REDACTED]"
        );

        // 2. Rust Debug `Some(...)` & balanced `[...]` / `{...}` containers
        let container_input = concat!(
            "password=Some(\"MySecret123\") ",
            "totp_secret: Some(\"JBSWY3DPEHPK3PXP\"), ",
            "dek=[12, 34, 56] ",
            "cookies=[{\"name\":\"sid\",\"value\":\"topsecret\"}] ",
            "cookie={\"sid\":\"bracedSecret\"} ",
            "trailing=ok"
        );
        let container_scrubbed = redact_log_text(container_input);
        for leaked in [
            "MySecret123",
            "JBSWY3DPEHPK3PXP",
            "12, 34, 56",
            "topsecret",
            "bracedSecret",
        ] {
            assert!(
                !container_scrubbed.contains(leaked),
                "container bypass leaked {leaked} in: {container_scrubbed}"
            );
        }
        assert!(container_scrubbed.contains("trailing=ok"));

        // 3. Escaped JSON quotes (`\"...\"`) including inner escaped quotes and containers
        let escaped_input = concat!(
            "payload=\"{\\\"password\\\":\\\"UltraSecret\\\"}\" ",
            "nested=\"{\\\"password\\\":\\\"a\\\\\\\"b\\\",\\\"cookies\\\":[{\\\"name\\\":\\\"sid\\\",\\\"value\\\":\\\"escCookie\\\"}]}\""
        );
        let escaped_scrubbed = redact_log_text(escaped_input);
        for leaked in ["UltraSecret", "a\\\\\\\"b", "escCookie"] {
            assert!(
                !escaped_scrubbed.contains(leaked),
                "escaped JSON leaked {leaked} in: {escaped_scrubbed}"
            );
        }
        assert!(
            escaped_scrubbed.contains("payload=\"{\\\"password\\\":\\\"[REDACTED]\\\"}\""),
            "unexpected escaped output: {escaped_scrubbed}"
        );

        // 4. camelCase sensitive JSON keys
        let camel_input = concat!(
            "{\"masterPassword\":\"UltraSecret\",",
            "\"currentPassword\":\"CurSecret\",",
            "\"newPassword\":\"NewSecret\",",
            "\"nextPassword\":\"NextSecret\",",
            "\"totpSecret\":\"JBSWY3DPEHPK3PXP\",",
            "\"totpSecretBase32\":\"GEZDGNBV\",",
            "\"secretNotes\":\"privateNote\",",
            "\"proxyPassword\":\"pwProxy\",",
            "\"archivePassword\":\"pwArchive\",",
            "\"secretBase32\":\"JBSWBASE\",",
            "\"wrappedDek\":\"wrapDekHex\",",
            "\"authToken\":\"tokAuth\",",
            "\"accessToken\":\"tokAccess\",",
            "\"refreshToken\":\"tokRefresh\",",
            "\"apiKey\":\"keyApi\",",
            "\"proxyAuthorization\":\"Basic cHJveHk=\",",
            "\"cookieValue\":\"valCookie\"}"
        );
        let camel_scrubbed = redact_log_text(camel_input);
        for leaked in [
            "UltraSecret",
            "CurSecret",
            "NewSecret",
            "NextSecret",
            "JBSWY3DPEHPK3PXP",
            "GEZDGNBV",
            "privateNote",
            "pwProxy",
            "pwArchive",
            "JBSWBASE",
            "wrapDekHex",
            "tokAuth",
            "tokAccess",
            "tokRefresh",
            "keyApi",
            "cHJveHk=",
            "valCookie",
        ] {
            assert!(
                !camel_scrubbed.contains(leaked),
                "camelCase bypass leaked {leaked} in: {camel_scrubbed}"
            );
        }

        // 5. Exact metadata literals & benign non-sensitive flags MUST remain intact
        let metadata_input = concat!(
            "password=null, ",
            "password=None) ",
            "secret=true ",
            "password=[REDACTED] ",
            "\"has_password\":true, ",
            "\"has_totp\":false"
        );
        let metadata_scrubbed = redact_log_text(metadata_input);
        assert_eq!(metadata_scrubbed, metadata_input);
    }

    #[test]
    fn closes_nested_escaped_json_rfc6265_cookies_and_post_redacted_containers() {
        // 1. Double- and triple-escaped JSON (`\\\"`, `\\\\\\\"`) including inner escaped quotes & UTF-8
        let double_escaped =
            "payload=\"{\\\\\\\"masterPassword\\\\\\\":\\\\\\\"DoubleEscaped\\\\\\\"}\"";
        let scrubbed_double = redact_log_text(double_escaped);
        assert!(
            !scrubbed_double.contains("DoubleEscaped"),
            "double-escaped JSON leaked: {scrubbed_double}"
        );
        assert_eq!(
            scrubbed_double,
            "payload=\"{\\\\\\\"masterPassword\\\\\\\":\\\\\\\"[REDACTED]\\\\\\\"}\""
        );

        let double_inner =
            "payload=\"{\\\\\\\"password\\\\\\\":\\\\\\\"dbl\\\\\\\\\\\\\\\"InnerLeak\\\\\\\"}\"";
        let scrubbed_double_inner = redact_log_text(double_inner);
        assert!(
            !scrubbed_double_inner.contains("dbl") && !scrubbed_double_inner.contains("InnerLeak"),
            "double-escaped inner quote leaked: {scrubbed_double_inner}"
        );
        assert_eq!(
            scrubbed_double_inner,
            "payload=\"{\\\\\\\"password\\\\\\\":\\\\\\\"[REDACTED]\\\\\\\"}\""
        );

        let triple_escaped = concat!(
            "payload=\"{\\\\\\\\\\\\\\\"masterPassword\\\\\\\\\\\\\\\":",
            "\\\\\\\\\\\\\\\"TripleSecret\\\\\\\\\\\\\\\"}\" ",
            "utf8=\"{\\\\\\\"secret\\\\\\\":\\\\\\\"a\\\\\\中b\\\\\\🔐c\\\\\\\"}\""
        );
        let scrubbed_triple = redact_log_text(triple_escaped);
        for leaked in ["TripleSecret", "中", "🔐"] {
            assert!(
                !scrubbed_triple.contains(leaked),
                "triple/utf8 escaped JSON leaked {leaked} in: {scrubbed_triple}"
            );
        }

        // 2. RFC 6265 quoted, leading-quote, and JSON-valued HTTP Cookie / Set-Cookie headers
        let cookie_rfc6265 = "Cookie: sid=\"TopSecretCookieVal\"; session=OtherSecretCookie";
        let scrubbed_rfc6265 = redact_log_text(cookie_rfc6265);
        assert!(
            !scrubbed_rfc6265.contains("TopSecretCookieVal")
                && !scrubbed_rfc6265.contains("OtherSecretCookie"),
            "RFC 6265 quoted Cookie leaked: {scrubbed_rfc6265}"
        );
        assert_eq!(scrubbed_rfc6265, "Cookie: [REDACTED]");

        let set_cookie_json =
            "Set-Cookie: prefs={\"token\":\"JsonCookieLeak\"}; Path=/; HttpOnly\nHost: safe.test";
        let scrubbed_set_cookie = redact_log_text(set_cookie_json);
        assert!(
            !scrubbed_set_cookie.contains("JsonCookieLeak"),
            "JSON Set-Cookie leaked: {scrubbed_set_cookie}"
        );
        assert_eq!(
            scrubbed_set_cookie,
            "Set-Cookie: [REDACTED]\nHost: safe.test"
        );

        let leading_quote_cookie = "Cookie: \"sid=firstSecret\"; session=SecondCookieLeak";
        let scrubbed_leading = redact_log_text(leading_quote_cookie);
        assert!(
            !scrubbed_leading.contains("firstSecret")
                && !scrubbed_leading.contains("SecondCookieLeak"),
            "leading-quote Cookie leaked: {scrubbed_leading}"
        );
        assert_eq!(scrubbed_leading, "Cookie: [REDACTED]");

        // Embedded HTTP header inside JSON string and apostrophe prose preserve trailing context
        let embedded_header =
            "{\"msg\": \"Cookie: sid=\\\"TopSecret\\\"; session=Other\", \"ok\": true}";
        let scrubbed_embedded = redact_log_text(embedded_header);
        assert!(
            !scrubbed_embedded.contains("TopSecret") && !scrubbed_embedded.contains("Other"),
            "embedded JSON Cookie header leaked: {scrubbed_embedded}"
        );
        assert!(
            scrubbed_embedded.contains("\"ok\": true"),
            "embedded JSON trailing field corrupted: {scrubbed_embedded}"
        );

        let prose_cookie =
            "WARN user's request failed Cookie: name=O'Brien; session=ApostropheLeak";
        let scrubbed_prose = redact_log_text(prose_cookie);
        assert!(
            !scrubbed_prose.contains("O'Brien") && !scrubbed_prose.contains("ApostropheLeak"),
            "prose apostrophe Cookie leaked: {scrubbed_prose}"
        );

        // Structured JSON/Debug cookie fields still preserve trailing fields cleanly
        let json_cookie = "{\"Cookie\": \"sid=jsonSecret\", \"safe\": 42}";
        let scrubbed_json_cookie = redact_log_text(json_cookie);
        assert!(!scrubbed_json_cookie.contains("jsonSecret"));
        assert!(scrubbed_json_cookie.contains("\"safe\": 42"));

        let debug_cookie = "Req { cookie: Some(\"debugSecret\"), safe: 7 }";
        let scrubbed_debug_cookie = redact_log_text(debug_cookie);
        assert!(!scrubbed_debug_cookie.contains("debugSecret"));
        assert!(scrubbed_debug_cookie.contains("safe: 7"));

        let some_header_cookie = "Cookie: Some(firstSecret); session=TrailingCookieLeak";
        let scrubbed_some_header = redact_log_text(some_header_cookie);
        assert!(
            !scrubbed_some_header.contains("firstSecret")
                && !scrubbed_some_header.contains("TrailingCookieLeak"),
            "Some(...) Cookie header leaked: {scrubbed_some_header}"
        );
        assert_eq!(scrubbed_some_header, "Cookie: [REDACTED]");

        // 3. Post-[REDACTED] container/quote bypasses while preserving exact [REDACTED] metadata
        let post_redacted = concat!(
            "password=[REDACTED](\"SneakyAfterRedacted\") ",
            "secret=[REDACTED][\"BracketLeak\"] ",
            "totp_secret=[REDACTED]{\"k\":\"BraceLeak\"} ",
            "api_key=[REDACTED]\"QuoteLeak\" ",
            "safe=keep"
        );
        let scrubbed_post = redact_log_text(post_redacted);
        for leaked in [
            "SneakyAfterRedacted",
            "BracketLeak",
            "BraceLeak",
            "QuoteLeak",
        ] {
            assert!(
                !scrubbed_post.contains(leaked),
                "post-[REDACTED] bypass leaked {leaked} in: {scrubbed_post}"
            );
        }
        assert_eq!(
            scrubbed_post,
            "password=[REDACTED] secret=[REDACTED] totp_secret=[REDACTED] api_key=[REDACTED] safe=keep"
        );

        let quoted_exact_redacted = "msg=\"password=[REDACTED]\" safe=keep";
        assert_eq!(
            redact_log_text(quoted_exact_redacted),
            quoted_exact_redacted
        );
    }

    #[test]
    fn closes_iter4_escaped_quote_tails_camou_json_concat_tails_and_cookie_edge_cases() {
        // 1. Escaped quotes inside quoted/JSON fields & nested escaped-JSON R5 preservation
        assert_eq!(
            redact_log_text(
                r#"{"error":"proxy auth failed: password=MyPass\"Secret99","ok":false}"#
            ),
            r#"{"error":"proxy auth failed: password=[REDACTED]","ok":false}"#
        );
        assert_eq!(
            redact_log_text(
                r#"2026-12-04T06:00:00Z ERROR cfm_app: msg="login failed password=MyPass\"Secret99""#
            ),
            r#"2026-12-04T06:00:00Z ERROR cfm_app: msg="login failed password=[REDACTED]""#
        );
        assert_eq!(
            redact_log_text(r#"msg='login failed password=MyPass\'SingleSecret99'"#),
            r#"msg='login failed password=[REDACTED]'"#
        );
        assert_eq!(
            redact_log_text(r#"msg="api_key=[REDACTED]\"QuoteLeak\"" safe=ok"#),
            r#"msg="api_key=[REDACTED]" safe=ok"#
        );
        assert_eq!(
            redact_log_text(r#"msg="password=abc\"SecretAfterEscQuote\"" safe=ok"#),
            r#"msg="password=[REDACTED]" safe=ok"#
        );
        assert_eq!(
            redact_log_text(r#"api_key=[REDACTED]\"QuoteLeak\" safe=ok"#),
            r#"api_key=[REDACTED] safe=ok"#
        );
        assert_eq!(
            redact_log_text(r#"{"msg":"password=[REDACTED]\"SneakyTail\" safe=1"}"#),
            r#"{"msg":"password=[REDACTED] safe=1"}"#
        );
        assert_eq!(
            redact_log_text(r#"{"msg":"password=[REDACTED]\\\"SneakyDoubleEsc\\\" safe=1"}"#),
            r#"{"msg":"password=[REDACTED] safe=1"}"#
        );
        assert_eq!(
            redact_log_text(r#"{"msg": "password=null\"SneakyAfterNull\""}"#),
            r#"{"msg": "password=[REDACTED]"}"#
        );
        assert_eq!(
            redact_log_text(r#"payload="{\"msg\":\"password=[REDACTED]\\\"DeepSneaky\\\"\"}" "#),
            r#"payload="{\"msg\":\"password=[REDACTED]\"}" "#
        );
        // R5: exact nested escaped-JSON [REDACTED] preserved byte-for-byte
        let r5 = r#"payload="{\"msg\":\"password=[REDACTED]\"}""#;
        assert_eq!(redact_log_text(r5), r5);
        // Triple-escaped nested R5 preserved byte-for-byte
        let r5_triple = r#"payload="{\"outer\":\"{\\\"msg\\\":\\\"password=[REDACTED]\\\"}\"}""#;
        assert_eq!(redact_log_text(r5_triple), r5_triple);
        // Even backslashes before outer closing quote preserve outer closing quote
        assert_eq!(
            redact_log_text(r#"msg="password=foo\\""#),
            r#"msg="password=[REDACTED]""#
        );
        // Inner escaped quote inside nested escaped-JSON preserves closing \"}
        assert_eq!(
            redact_log_text(r#"payload="{\"msg\":\"password=MyPass\\\"Secret99\"}""#),
            r#"payload="{\"msg\":\"password=[REDACTED]\"}""#
        );
        // Unpaired prose escaped quote before password= inside JSON must not leak
        let unpaired_prose =
            redact_log_text(r#"{"error":"msg: \"unmatched password=MyPass\"Secret99","ok":false}"#);
        assert!(
            !unpaired_prose.contains("Secret99") && unpaired_prose.contains(r#""ok":false"#),
            "unpaired escaped quote leaked or corrupted: {unpaired_prose}"
        );
        // 5-backslash odd run before quote inside JSON must not leak
        assert_eq!(
            redact_log_text(r#"{"msg":"password=MyPass\\\\\"Secret99","ok":false}"#),
            r#"{"msg":"password=[REDACTED]","ok":false}"#
        );
        // Multi-byte UTF-8 after backslash inside quoted strings: zero panics, zero leaks
        for utf8_case in [
            "msg=\"password=abc\\\\秘Secret\"",
            "msg=\"password=abc\\秘Secret\"",
            "msg=\"password=abc\\\"秘Secret\"",
        ] {
            let scrubbed = redact_log_text(utf8_case);
            assert!(
                !scrubbed.contains("秘") && !scrubbed.contains("Secret"),
                "UTF-8 escape case leaked on {utf8_case}: {scrubbed}"
            );
            assert_eq!(scrubbed, "msg=\"password=[REDACTED]\"");
        }

        // 2. JSON & escaped-JSON CAMOU_CONFIG* / CAMOU_PREFS* dumps
        let camou_json = r#"{"CAMOU_CONFIG_1":"{\"navigator.userAgent\":\"LeakUA\",\"webrtc:ipv4\":\"203.0.113.9\"}","CAMOU_PREFS_1":"{\"network.proxy.http\":\"127.0.0.1\",\"custom.secret_pref\":\"LeakPref\"}"}"#;
        let scrubbed_camou_json = redact_log_text(camou_json);
        for leaked in ["LeakUA", "203.0.113.9", "127.0.0.1", "LeakPref"] {
            assert!(
                !scrubbed_camou_json.contains(leaked),
                "JSON CAMOU dump leaked {leaked} in: {scrubbed_camou_json}"
            );
        }
        assert_eq!(
            scrubbed_camou_json,
            r#"{"CAMOU_CONFIG_1":"[REDACTED]","CAMOU_PREFS_1":"[REDACTED]"}"#
        );

        let camou_esc_json = r#"payload="{\"CAMOU_CONFIG_1\":\"{\\\"navigator.userAgent\\\":\\\"EscCamouUA\\\"}\"}""#;
        let scrubbed_camou_esc = redact_log_text(camou_esc_json);
        assert!(!scrubbed_camou_esc.contains("EscCamouUA"));
        assert_eq!(
            scrubbed_camou_esc,
            r#"payload="{\"CAMOU_CONFIG_1\":\"[REDACTED]\"}""#
        );

        let camou_esc_spaces = r#"payload="CAMOU_CONFIG_1=\"{\"ua\": \"CamouEscLeak\"}\"""#;
        let scrubbed_camou_spaces = redact_log_text(camou_esc_spaces);
        assert!(!scrubbed_camou_spaces.contains("CamouEscLeak"));
        assert_eq!(
            scrubbed_camou_spaces,
            r#"payload="CAMOU_CONFIG_1=\"[REDACTED]\"""#
        );

        let camou_single = r#"{'CAMOU_CONFIG_1': '{"ua": "SingleQuoteLeak"}'}"#;
        let scrubbed_camou_single = redact_log_text(camou_single);
        assert!(!scrubbed_camou_single.contains("SingleQuoteLeak"));
        assert_eq!(scrubbed_camou_single, "{'CAMOU_CONFIG_1': '[REDACTED]'}");

        let camou_plain = r#"CAMOU_CONFIG_1={"navigator.userAgent":"LeakUA"} CAMOU_PREFS_2={"secret":1} CAMOU_CONFIG={"ua":"Leak"}"#;
        let scrubbed_camou_plain = redact_log_text(camou_plain);
        assert!(!scrubbed_camou_plain.contains("LeakUA") && !scrubbed_camou_plain.contains("Leak"));
        assert_eq!(
            scrubbed_camou_plain,
            "CAMOU_CONFIG_1=[REDACTED] CAMOU_PREFS_2=[REDACTED] CAMOU_CONFIG=[REDACTED]"
        );

        // 3. Concatenated quoted+unquoted & quoted+quoted secret tails
        assert_eq!(
            redact_log_text(r#"password="part1"part2Secret safe=1"#),
            r#"password="[REDACTED]" safe=1"#
        );
        assert_eq!(
            redact_log_text(r#"password="part1"'part2Secret' safe=1"#),
            r#"password="[REDACTED]" safe=1"#
        );
        assert_eq!(
            redact_log_text(r#"{"password":"abc","safe":1}"#),
            r#"{"password":"[REDACTED]","safe":1}"#
        );
        assert_eq!(
            redact_log_text(r#"msg="password=\"part1\"part2Secret safe=1""#),
            r#"msg="password=\"[REDACTED]\" safe=1""#
        );
        assert_eq!(
            redact_log_text(r#"payload="{\"password\":\"abc\",\"safe\":1}""#),
            r#"payload="{\"password\":\"[REDACTED]\",\"safe\":1}""#
        );

        // 4. Leading-apostrophe prose before Cookie: & comma-folded raw HTTP Set-Cookie:
        assert_eq!(
            redact_log_text("WARN 'tis broken Cookie: sid='TopSecret'; session=Leak2"),
            "WARN 'tis broken Cookie: [REDACTED]"
        );
        assert_eq!(
            redact_log_text("msg='Cookie: sid=TopSecret' safe=1"),
            "msg='Cookie: [REDACTED]' safe=1"
        );
        let folded_set_cookie = redact_log_text("Set-Cookie: \"a=Secret1\", b=Secret2");
        assert!(
            !folded_set_cookie.contains("Secret1") && !folded_set_cookie.contains("Secret2"),
            "comma-folded Set-Cookie leaked: {folded_set_cookie}"
        );
        assert_eq!(folded_set_cookie, "Set-Cookie: [REDACTED]");
        assert_eq!(
            redact_log_text(r#"{"Cookie": "a=Secret1", "safe": 42}"#),
            r#"{"Cookie": "[REDACTED]", "safe": 42}"#
        );
        assert_eq!(
            redact_log_text(r#"Log { cookie: Some("a=Secret1"), safe: 7 }"#),
            r#"Log { cookie: [REDACTED], safe: 7 }"#
        );
        // Embedded Cookie inside double-escaped JSON also preserves trailing JSON fields
        assert_eq!(
            redact_log_text(
                r#"payload="{\"msg\":\"Cookie: sid=\\\"TopSecret\\\"; session=Other\", \"ok\": true}""#
            ),
            r#"payload="{\"msg\":\"Cookie: [REDACTED]\", \"ok\": true}""#
        );
        // Embedded comma-folded Set-Cookie inside JSON string scrubs BOTH cookies while preserving outer JSON
        assert_eq!(
            redact_log_text(r#"{"msg": "Set-Cookie: \"a=Secret1\", b=Secret2", "ok": true}"#),
            r#"{"msg": "Set-Cookie: [REDACTED]", "ok": true}"#
        );
        // Additional edge coverage: nested JSON object CAMOU_CONFIG + escaped-quote concatenated tails
        assert_eq!(
            redact_log_text(r#"{"CAMOU_CONFIG_1":{"ua":"ObjLeak"},"ok":true}"#),
            r#"{"CAMOU_CONFIG_1":[REDACTED],"ok":true}"#
        );
        assert_eq!(
            redact_log_text(r#"password="abc\"def"tailSecret safe=1"#),
            r#"password="[REDACTED]" safe=1"#
        );
        assert_eq!(
            redact_log_text(r#"password="part1"\"part2Secret\" safe=1"#),
            r#"password="[REDACTED]" safe=1"#
        );
    }

    #[test]
    fn closes_iter5_quote_parity_nested_json_camou_braces_single_quotes_and_url_userinfo() {
        // Fix 1: Quote-parity hijack defense (`W1a–W1f`, `W2a–W2d`, plus unmatched-quote defense-in-depth)
        assert_eq!(
            redact_log_text(
                r#"ERROR parser: unexpected char '"' before password="UltraSecret123" safe=1"#
            ),
            r#"ERROR parser: unexpected char '"' before password="[REDACTED]" safe=1"#
        );
        let w1b = redact_log_text(
            r#"ERROR unexpected char '"' before {"password":"UltraSecret123","ok":true}"#,
        );
        assert_eq!(
            w1b,
            r#"ERROR unexpected char '"' before {"password":"[REDACTED]","ok":true}"#
        );
        assert_eq!(
            redact_log_text(
                r#"ERROR unexpected char '"' before CAMOU_CONFIG_1="{\"ua\":\"LeakUA\"}""#
            ),
            r#"ERROR unexpected char '"' before CAMOU_CONFIG_1="[REDACTED]""#
        );
        assert_eq!(
            redact_log_text(
                r#"ERROR unexpected char '"' before Cookie: sid="TopSecret"; session=Leak2"#
            ),
            r#"ERROR unexpected char '"' before Cookie: [REDACTED]"#
        );
        assert_eq!(
            redact_log_text(r#"WARN 5" screen password="TopSecret" safe=1"#),
            r#"WARN 5" screen password="[REDACTED]" safe=1"#
        );
        assert_eq!(
            redact_log_text(r#"WARN 5" screen Cookie: sid="TopSecret"; session=Leak2"#),
            r#"WARN 5" screen Cookie: [REDACTED]"#
        );
        assert_eq!(
            redact_log_text(
                r#"ERROR unexpected char '\'' before password='UltraSecret123' safe=1"#
            ),
            r#"ERROR unexpected char '\'' before password='[REDACTED]' safe=1"#
        );
        assert_eq!(
            redact_log_text(
                r#"ERROR unexpected char '\\' before password="UltraSecret123" safe=1"#
            ),
            r#"ERROR unexpected char '\\' before password="[REDACTED]" safe=1"#
        );
        // Unmatched space-preceded quote defense-in-depth
        let unmatched_dq_pw =
            redact_log_text(r#"WARN unmatched " password="UltraSecret123" safe=1"#);
        assert!(
            !unmatched_dq_pw.contains("UltraSecret123") && unmatched_dq_pw.contains("safe=1"),
            "unmatched double-quote leaked: {unmatched_dq_pw}"
        );
        let unmatched_dq_cookie =
            redact_log_text(r#"WARN unmatched " Cookie: sid="TopSecret"; session=Leak2"#);
        assert!(
            !unmatched_dq_cookie.contains("TopSecret") && !unmatched_dq_cookie.contains("Leak2"),
            "unmatched double-quote Cookie leaked: {unmatched_dq_cookie}"
        );
        // W2a–W2d: contractions at line start, after `(`, and after unquoted `ident:` inside `{...}`
        assert_eq!(
            redact_log_text("'tis broken Cookie: sid='TopSecret'; session=Leak2"),
            "'tis broken Cookie: [REDACTED]"
        );
        assert_eq!(
            redact_log_text("WARN ('tis broken) Cookie: sid='TopSecret'; session=Leak2"),
            "WARN ('tis broken) Cookie: [REDACTED]"
        );
        let w2c =
            redact_log_text("{warn: 'tis broken, hdr: Cookie: sid='TopSecret'; session=Leak2}");
        assert!(
            !w2c.contains("TopSecret") && !w2c.contains("Leak2"),
            "W2c leaked: {w2c}"
        );
        assert_eq!(
            redact_log_text("'tis broken password='TopSecret' safe=1"),
            "'tis broken password='[REDACTED]' safe=1"
        );
        // Legitimate single-quoted dicts/lists/fields still preserve trailing structure
        assert_eq!(
            redact_log_text("{'msg': 'Cookie: sid=TopSecret', 'ok': True}"),
            "{'msg': 'Cookie: [REDACTED]', 'ok': True}"
        );
        assert_eq!(
            redact_log_text("['Cookie: sid=TopSecret', 'ok']"),
            "['Cookie: [REDACTED]', 'ok']"
        );
        assert_eq!(
            redact_log_text(r#"msg="password=" safe=1"#),
            r#"msg="password=" safe=1"#
        );

        // Fix 2: Nested escaped-JSON container tracking & strict `is_after_escaped_closing_quote`
        // (`L1/L1b/L1c/L1d`, `L2/L2b/L2c`, `L3`, `W4a–W4d`, `W5a–W5c`)
        for (label, input, forbidden, must_keep, expect_valid_json) in [
            (
                "L1",
                r#"{"error":"bad header: \"Cookie: sid=\"TopSecret\"; session=Leak2\"","ok":false}"#,
                vec!["TopSecret", "Leak2"],
                r#""ok":false"#,
                true,
            ),
            (
                "L1b",
                r#"2026-12-04T07:00:00Z WARN cfm: msg="bad header: \"Cookie: sid=\"TopSecret\"; session=Leak2\"" safe=1"#,
                vec!["TopSecret", "Leak2"],
                "safe=1",
                false,
            ),
            (
                "L1c",
                r#"{"msg":"warn: \"unmatched Cookie: sid=\"TopSecret\"; session=Leak2","ok":true}"#,
                vec!["TopSecret", "Leak2"],
                r#""ok":true"#,
                true,
            ),
            (
                "L1d",
                r#"{"msg":"\"Cookie: sid=\"TopSecret\"; session=Leak2\"","ok":true}"#,
                vec!["TopSecret", "Leak2"],
                r#""ok":true"#,
                true,
            ),
            (
                "L2",
                r#"{"error":"auth failed: \"password=MyPass\":Secret99\"","ok":false}"#,
                vec!["MyPass", "Secret99"],
                r#""ok":false"#,
                true,
            ),
            (
                "L2b",
                r#"{"error":"auth failed: \"password=MyPass\";Secret99\"","ok":false}"#,
                vec!["MyPass", "Secret99"],
                r#""ok":false"#,
                true,
            ),
            (
                "L2c",
                r#"{"error":"auth failed: \"password=MyPass\",Secret99\"","ok":false}"#,
                vec!["MyPass", "Secret99"],
                r#""ok":false"#,
                true,
            ),
            (
                "L3",
                r#"{"msg":"\"password=[REDACTED]\":Secret99\"","ok":true}"#,
                vec!["Secret99"],
                r#""ok":true"#,
                true,
            ),
            (
                "W4a",
                r#"{"error":"upstream: \"bad header Cookie: sid=\"TopSecret\"; session=Leak2\"","ok":false}"#,
                vec!["TopSecret", "Leak2"],
                r#""ok":false"#,
                true,
            ),
            (
                "W4b",
                r#"{"error":"msg=\"Cookie: sid=\"TopSecret\"; session=Leak2\"","ok":false}"#,
                vec!["TopSecret", "Leak2"],
                r#""ok":false"#,
                true,
            ),
            (
                "W4c",
                r#"{"error":"\"Cookie: sid=\"TopSecret\"; session=Leak2\"","ok":false}"#,
                vec!["TopSecret", "Leak2"],
                r#""ok":false"#,
                true,
            ),
            (
                "W4d",
                r#"{"error":"msg=\"Set-Cookie: \"a=Secret1\", b=Secret2\"","ok":false}"#,
                vec!["Secret1", "Secret2"],
                r#""ok":false"#,
                true,
            ),
            (
                "W5a",
                r#"{"error":"details: \"failed password=MyPass\":Secret99\"","ok":false}"#,
                vec!["MyPass", "Secret99"],
                r#""ok":false"#,
                true,
            ),
            (
                "W5b",
                r#"{"error":"auth: \"password=\" SecretWithLeadingSpace\"","ok":false}"#,
                vec!["SecretWithLeadingSpace"],
                r#""ok":false"#,
                true,
            ),
            (
                "W5c",
                r#"{"error":"reason: \"invalid password=\":SecretAfterColon\"","ok":false}"#,
                vec!["SecretAfterColon"],
                r#""ok":false"#,
                true,
            ),
        ] {
            let scrubbed = redact_log_text(input);
            for secret in forbidden {
                assert!(
                    !scrubbed.contains(secret),
                    "{label} leaked {secret} in: {scrubbed}"
                );
            }
            assert!(
                scrubbed.contains(must_keep),
                "{label} corrupted trailing context ({must_keep}) in: {scrubbed}"
            );
            if expect_valid_json {
                assert!(
                    serde_json::from_str::<serde_json::Value>(&scrubbed).is_ok(),
                    "{label} produced invalid JSON: {scrubbed}"
                );
            }
            assert_eq!(
                redact_log_text(&scrubbed),
                scrubbed,
                "{label} redaction not idempotent"
            );
        }

        // Quad-escaped R5 preservation & nested escaped JSON Set-Cookie
        let r5_quad = r#"payload="{\"a\":\"{\\\"b\\\":\\\"{\\\\\\\"msg\\\\\\\":\\\\\\\"password=[REDACTED]\\\\\\\"}\\\"}\"}""#;
        assert_eq!(redact_log_text(r5_quad), r5_quad);
        assert_eq!(
            redact_log_text(
                r#"payload="{\"msg\":\"Set-Cookie: \\\"a=Secret1\\\", b=Secret2\",\"ok\":true}""#
            ),
            r#"payload="{\"msg\":\"Set-Cookie: [REDACTED]\",\"ok\":true}""#
        );

        // Fix 3: Balanced `{...}` completion for quoted & escaped-quoted `CAMOU_CONFIG*` / `CAMOU_PREFS*`
        // (`W3a–W3d`, `L5a–L5e`, nested braces, malformed unclosed `{` inside JSON)
        for (label, input, expected, forbidden, expect_valid_json) in [
            (
                "W3a",
                r#"{"cmd":"CAMOU_CONFIG_1=\"{\"navigator.userAgent\":\"Mozilla/5.0 Windows NT 10.0\"}\""}"#,
                r#"{"cmd":"CAMOU_CONFIG_1=\"[REDACTED]\""}"#,
                vec!["Mozilla", "Windows NT 10.0"],
                true,
            ),
            (
                "W3b",
                r#"{"cmd":"CAMOU_PREFS_1=\"{\"network.proxy.http\":\"127.0.0.1\", \"custom.secret_pref\":\"Leak Pref Value\"}\""}"#,
                r#"{"cmd":"CAMOU_PREFS_1=\"[REDACTED]\""}"#,
                vec!["127.0.0.1", "Leak", "Pref Value"],
                true,
            ),
            (
                "W3c",
                r#"{"outer":"{\"cmd\":\"CAMOU_CONFIG_1=\\\"{\\\"ua\\\": \\\"Double EscLeak\\\"}\\\"\"}"}"#,
                r#"{"outer":"{\"cmd\":\"CAMOU_CONFIG_1=\\\"[REDACTED]\\\"\"}"}"#,
                vec!["Double", "EscLeak"],
                true,
            ),
            (
                "W3d",
                r#"payload="CAMOU_CONFIG_1=\"{\"ua\": \"Leak One\", \"fp\": \"Leak Two\"}\"""#,
                r#"payload="CAMOU_CONFIG_1=\"[REDACTED]\"""#,
                vec!["Leak", "One", "Two"],
                false,
            ),
            (
                "L5a",
                r#"payload="CAMOU_CONFIG_1=\"{\"navigator.userAgent\": \"Mozilla/5.0 LeakUA\", \"webrtc:ipv4\": \"203.0.113.9\"}\"""#,
                r#"payload="CAMOU_CONFIG_1=\"[REDACTED]\"""#,
                vec!["LeakUA", "203.0.113.9", "webrtc"],
                false,
            ),
            (
                "L5b",
                r#"CAMOU_CONFIG_1="{"navigator.userAgent": "Mozilla/5.0 LeakUA", "webrtc:ipv4": "203.0.113.9"}""#,
                r#"CAMOU_CONFIG_1="[REDACTED]""#,
                vec!["LeakUA", "203.0.113.9", "webrtc"],
                false,
            ),
            (
                "L5c",
                r#"{"CAMOU_CONFIG_1":"{\"navigator.userAgent\":\"Mozilla/5.0 LeakUA\"}","ok":true}"#,
                r#"{"CAMOU_CONFIG_1":"[REDACTED]","ok":true}"#,
                vec!["LeakUA"],
                true,
            ),
            (
                "L5d",
                r#"payload="{\"CAMOU_CONFIG_1\":\"{\\\"navigator.userAgent\\\":\\\"Mozilla/5.0 EscCamouUA\\\"}\",\"ok\":true}""#,
                r#"payload="{\"CAMOU_CONFIG_1\":\"[REDACTED]\",\"ok\":true}""#,
                vec!["EscCamouUA"],
                false,
            ),
            (
                "L5e",
                r#"payload="CAMOU_CONFIG_1=\"{\"ua\": \"Mozilla/5.0 CamouEscLeak\"}\"""#,
                r#"payload="CAMOU_CONFIG_1=\"[REDACTED]\"""#,
                vec!["Mozilla", "CamouEscLeak"],
                false,
            ),
            (
                "nested_braces",
                r#"{"cmd":"CAMOU_CONFIG_1=\"{\"nested\":{\"ua\":\"Leak1\"},\"ip\":\"Leak2\"}\""}"#,
                r#"{"cmd":"CAMOU_CONFIG_1=\"[REDACTED]\""}"#,
                vec!["Leak1", "Leak2"],
                true,
            ),
            (
                "malformed_unclosed_camou_preserves_outer_json",
                r#"{"cmd":"CAMOU_CONFIG_1=\"{\"ua\":\"UnclosedLeak","ok":true}"#,
                r#"{"cmd":"CAMOU_CONFIG_1=\"[REDACTED]\"","ok":true}"#,
                vec!["UnclosedLeak"],
                true,
            ),
        ] {
            let scrubbed = redact_log_text(input);
            for secret in forbidden {
                assert!(
                    !scrubbed.contains(secret),
                    "{label} leaked {secret} in: {scrubbed}"
                );
            }
            assert_eq!(scrubbed, expected, "{label} mismatch");
            if expect_valid_json {
                assert!(
                    serde_json::from_str::<serde_json::Value>(&scrubbed).is_ok(),
                    "{label} produced invalid JSON: {scrubbed}"
                );
            }
        }

        // Fix 4: Single-quoted outer strings (`W6a–W6d`) & unpaired apostrophe/containers in JSON (`W7`)
        assert_eq!(
            redact_log_text(r#"msg='password=abc\"Secret Tail\" safe=1'"#),
            "msg='password=[REDACTED] safe=1'"
        );
        assert_eq!(
            redact_log_text(r#"payload='{"msg":"password=[REDACTED]\"Sneaky Tail\" safe=1"}'"#),
            r#"payload='{"msg":"password=[REDACTED] safe=1"}'"#
        );
        assert_eq!(
            redact_log_text(r#"payload='{"error":"password=[REDACTED]","ok":false}'"#),
            r#"payload='{"error":"password=[REDACTED]","ok":false}'"#
        );
        assert_eq!(
            redact_log_text(r#"payload='{"error":"password=abc","ok":false}'"#),
            r#"payload='{"error":"password=[REDACTED]","ok":false}'"#
        );
        assert_eq!(
            redact_log_text(
                r#"payload='{"error":"Cookie: sid=\"TopSecret\"; session=Leak2","ok":false}'"#
            ),
            r#"payload='{"error":"Cookie: [REDACTED]","ok":false}'"#
        );
        let w7 = redact_log_text(
            r#"{"error":"user login failed: password=O'Brien123","user_id":42,"safe":"ok"}"#,
        );
        assert_eq!(
            w7,
            r#"{"error":"user login failed: password=[REDACTED]","user_id":42,"safe":"ok"}"#
        );
        assert!(serde_json::from_str::<serde_json::Value>(&w7).is_ok());
        // Unpaired opening `'` or `(` in JSON password must not truncate JSON
        let unpaired_sq = redact_log_text(r#"{"error":"password='Brien123","ok":true}"#);
        assert_eq!(unpaired_sq, r#"{"error":"password=[REDACTED]","ok":true}"#);
        let unpaired_paren = redact_log_text(r#"{"error":"password=p@ss(123","ok":true}"#);
        assert_eq!(
            unpaired_paren,
            r#"{"error":"password=[REDACTED]","ok":true}"#
        );

        // Fix 5: `redact_url_userinfo` JSON-escaped quotes & RFC 3986 userinfo sub-delims (`W8a–W8d`)
        let w8a = redact_log_text(r#"{"proxy":"http://user:pa\"ss@1.2.3.4:8080"}"#);
        assert_eq!(w8a, r#"{"proxy":"http://[REDACTED]@1.2.3.4:8080"}"#);
        assert!(serde_json::from_str::<serde_json::Value>(&w8a).is_ok());
        assert_eq!(
            redact_log_text("url=socks5h://alice:my,pass@10.0.0.1:1080"),
            "url=socks5h://[REDACTED]@10.0.0.1:1080"
        );
        assert_eq!(
            redact_log_text("url=socks5h://alice:p'ass@10.0.0.1:1080"),
            "url=socks5h://[REDACTED]@10.0.0.1:1080"
        );
        assert_eq!(
            redact_log_text("url=socks5h://alice:p)ass@10.0.0.1:1080"),
            "url=socks5h://[REDACTED]@10.0.0.1:1080"
        );
        assert_eq!(
            redact_log_text("(http://u:p@host:8080),"),
            "(http://[REDACTED]@host:8080),"
        );
        assert_eq!(
            redact_log_text("'http://u:p@host:8080'"),
            "'http://[REDACTED]@host:8080'"
        );
        assert_eq!(
            redact_log_text(r#"{"proxy":"http://u:p@host:8080","ok":true}"#),
            r#"{"proxy":"http://[REDACTED]@host:8080","ok":true}"#
        );
        assert_eq!(
            redact_log_text(r#"{"url":"https://example.com/a,b?x=1","email":"a@b.com"}"#),
            r#"{"url":"https://example.com/a,b?x=1","email":"a@b.com"}"#
        );
        assert_eq!(
            redact_log_text(r#"{"url":"https://example.com","email":"a@b.com"}"#),
            r#"{"url":"https://example.com","email":"a@b.com"}"#
        );
        assert_eq!(
            redact_log_text(r#"payload="{\"url\":\"https://example.com\",\"email\":\"a@b.com\"}""#),
            r#"payload="{\"url\":\"https://example.com\",\"email\":\"a@b.com\"}""#
        );
        assert_eq!(
            redact_log_text(r#"{"proxy":"http://example.com\\","email":"a@b.com"}"#),
            r#"{"proxy":"http://example.com\\","email":"a@b.com"}"#
        );

        // Bonus: braced raw HTTP `Set-Cookie:` (`L9a`, `W9`) while preserving structured JSON/Rust Debug
        let l9a = redact_log_text(r#"{ Set-Cookie: "a=Secret1", b=Secret2 }"#);
        assert!(
            !l9a.contains("Secret1") && !l9a.contains("Secret2"),
            "L9a leaked: {l9a}"
        );
        let w9 = redact_log_text(r#"Log { raw: Set-Cookie: "a=Secret1", b=Secret2 }"#);
        assert!(
            !w9.contains("Secret1") && !w9.contains("Secret2"),
            "W9 leaked: {w9}"
        );
        assert_eq!(
            redact_log_text(r#"{ Cookie: "a=Secret1", safe: 42 }"#),
            r#"{ Cookie: "[REDACTED]", safe: 42 }"#
        );

        // Fuzz invariants: multi-byte UTF-8 truncations, backslash sweeps (0..=36), and deep-nesting DoS
        let utf8_samples = [
            "{\"proxy\":\"http://用户:秘\\\"码@1.2.3.4:8080\"}",
            "payload=\"CAMOU_CONFIG_1=\\\"{\\\"ua\\\": \\\"秘🔐中文\\\"}\\\"\"",
            "WARN '秘' Cookie: sid=\"秘🔐\"; session=中文",
            "payload='{\"error\":\"password=O\\'秘Brien\",\"ok\":false}'",
        ];
        for sample in utf8_samples {
            for (idx, _) in sample.char_indices() {
                let _ = redact_log_text(&sample[..idx]);
            }
            let _ = redact_log_text(sample);
        }
        for bs in 0..=36usize {
            let slashes = "\\".repeat(bs);
            let _ = redact_log_text(&format!(
                r#"{{"msg":"password=abc{slashes}\"Secret","ok":1}}"#
            ));
            let _ = redact_log_text(&format!(
                r#"{{"proxy":"http://u:p{slashes}\"@1.2.3.4:80"}}"#
            ));
            let _ = redact_log_text(&format!(
                r#"{{"msg":"CAMOU_CONFIG_1={slashes}\"{{\"ua\":\"x\"}}"}}"#
            ));
        }
        // Cross-quote unpaired escaped apostrophe/quote inside JSON & single-quoted strings
        assert_eq!(
            redact_log_text(r#"{"msg":"password=O\'Brien","ok":false}"#),
            r#"{"msg":"password=[REDACTED]","ok":false}"#
        );
        assert_eq!(
            redact_log_text(r#"msg='password=abc\"Secret' safe=1"#),
            "msg='password=[REDACTED]' safe=1"
        );
        assert_eq!(
            redact_log_text(r#"payload="{\"msg\":\"password=O\\\'Brien\",\"ok\":true}""#),
            r#"payload="{\"msg\":\"password=[REDACTED]\",\"ok\":true}""#
        );
        assert_eq!(
            redact_log_text(r#"{"msg":"Cookie: 'unclosed","ok":true}"#),
            r#"{"msg":"Cookie: [REDACTED]","ok":true}"#
        );
        // Combined white-box edge cases: double-escaped URL userinfo, host brackets, level-2 nested
        // prose Cookie, char-literal + spaced raw CAMOU_CONFIG, and inner-escaped quote in CAMOU_CONFIG
        assert_eq!(
            redact_log_text(r#"payload="{\"proxy\":\"http://user:pa\\\"ss@1.2.3.4:8080\"}""#),
            r#"payload="{\"proxy\":\"http://[REDACTED]@1.2.3.4:8080\"}""#
        );
        assert_eq!(
            redact_log_text("[http://example.com],a@b.com"),
            "[http://example.com],a@b.com"
        );
        assert_eq!(
            redact_log_text(
                r#"payload="{\"error\":\"auth: \\\"Cookie: sid=\\\"TopSecret\\\"; session=Leak2\\\"\",\"ok\":false}""#
            ),
            r#"payload="{\"error\":\"auth: \\\"Cookie: [REDACTED]\",\"ok\":false}""#
        );
        assert_eq!(
            redact_log_text(
                r#"ERROR unexpected char '"' before CAMOU_CONFIG_1="{"ua": "Leak One", "ip": "1.2.3.4"}" safe=1"#
            ),
            r#"ERROR unexpected char '"' before CAMOU_CONFIG_1="[REDACTED]" safe=1"#
        );
        let camou_inner_esc = redact_log_text(
            r#"{"cmd":"CAMOU_CONFIG_1=\"{\"ua\":\"Mozilla \\\"Fox\\\" 5.0\", \"ip\":\"203.0.113.9\"}\""}"#,
        );
        assert_eq!(
            camou_inner_esc,
            r#"{"cmd":"CAMOU_CONFIG_1=\"[REDACTED]\""}"#
        );
        assert!(serde_json::from_str::<serde_json::Value>(&camou_inner_esc).is_ok());

        let deep_parens = format!(
            r#"{{"error":"password={}Secret","ok":true}}"#,
            "(".repeat(4000)
        );
        let scrubbed_deep = redact_log_text(&deep_parens);
        assert!(
            !scrubbed_deep.contains("Secret") && scrubbed_deep.contains(r#""ok":true"#),
            "deep paren DoS corrupted or leaked"
        );
    }

    #[test]
    fn closes_iter6_wave5_rev2_unclosed_headers_and_chal2_adversarial_repros() {
        // Wave 5 Rev 2 Defect #2: all 6 unclosed `{` / `[` / `Some(` Cookie & Authorization repros
        for (label, input, forbidden, must_keep, expect_valid_json) in [
            (
                "Rev2_D2_1_cookie_unclosed_brace",
                r#"{"msg": "Cookie: {unclosed; session=Leak2", "ok": true}"#,
                vec!["unclosed", "Leak2"],
                r#""ok": true"#,
                true,
            ),
            (
                "Rev2_D2_2_cookie_unclosed_bracket",
                r#"{"msg": "Cookie: [unclosed; session=Leak2", "ok": true}"#,
                vec!["unclosed", "Leak2"],
                r#""ok": true"#,
                true,
            ),
            (
                "Rev2_D2_3_cookie_unclosed_some",
                r#"{"msg": "Cookie: Some(unclosed; session=Leak2", "ok": true}"#,
                vec!["unclosed", "Leak2"],
                r#""ok": true"#,
                true,
            ),
            (
                "Rev2_D2_4_cookie_unclosed_bracket_space",
                r#"{"msg": "Cookie: [unclosed secret2", "ok": true}"#,
                vec!["unclosed", "secret2"],
                r#""ok": true"#,
                true,
            ),
            (
                "Rev2_D2_5_auth_unclosed_brace",
                r#"{"msg": "Authorization: {Bearer TopSecretToken", "ok": true}"#,
                vec!["Bearer", "TopSecretToken"],
                r#""ok": true"#,
                true,
            ),
            (
                "Rev2_D2_6_escaped_json_cookie_unclosed_brace",
                r#"payload="{\"msg\": \"Cookie: {unclosed; session=Leak2\", \"ok\": true}""#,
                vec!["unclosed", "Leak2"],
                r#"\"ok\": true"#,
                false,
            ),
            (
                "RustDebug_unclosed_header_in_braces",
                r#"Log { msg: "Cookie: {unclosed; session=Leak2", ok: true }"#,
                vec!["unclosed", "Leak2"],
                "ok: true",
                false,
            ),
        ] {
            let scrubbed = redact_log_text(input);
            for secret in forbidden {
                assert!(
                    !scrubbed.contains(secret),
                    "{label} leaked {secret} in: {scrubbed}"
                );
            }
            assert!(
                scrubbed.contains(must_keep),
                "{label} corrupted trailing context ({must_keep}) in: {scrubbed}"
            );
            if expect_valid_json {
                assert!(
                    serde_json::from_str::<serde_json::Value>(&scrubbed).is_ok(),
                    "{label} produced invalid JSON: {scrubbed}"
                );
            }
            assert_eq!(
                redact_log_text(&scrubbed),
                scrubbed,
                "{label} not idempotent"
            );
        }

        // Wave 5 Chal 2: all 14 live adversarial repros (`ADV1a–ADV1d`, `ADV2a–ADV2b`, `ADV3a–ADV3e`, `ADV3g–ADV3h`, `ADV4`)
        for (label, input, forbidden, expect_valid_json_fragment) in [
            (
                "ADV1a_encoded_url_apostrophe",
                "WARN cfm_fingerprint::schema: key=M1a http%3A%2F%2Fu%3AO'BrienEnc99%40proxy.test%3A8080",
                vec!["O'BrienEnc99"],
                false,
            ),
            (
                "ADV1b_encoded_url_rparen",
                "WARN cfm_fingerprint::schema: key=M1b http%3A%2F%2Fu%3APass)EncParen99%40proxy.test%3A8080",
                vec!["EncParen99"],
                false,
            ),
            (
                "ADV1c_encoded_url_comma",
                "WARN cfm_fingerprint::schema: key=M1c http%3A%2F%2Fu%3APass,EncComma99%40proxy.test%3A8080",
                vec!["EncComma99"],
                false,
            ),
            (
                "ADV1d_encoded_url_json_escaped_quote",
                r#"{"next":"http%3A%2F%2Fu%3APass\"EncQ99%40proxy.test%3A8080"}"#,
                vec!["EncQ99"],
                true,
            ),
            (
                "ADV2a_quoted_camou_leading_space",
                r#"WARN cfm_fingerprint::schema: key=M2a CAMOU_CONFIG_1=" {"ua": "Mozilla/5.0 (Windows NT 10.0)", "webrtc:ipv4": "198.51.100.66" }""#,
                vec!["Windows NT 10.0", "198.51.100.66"],
                false,
            ),
            (
                "ADV2b_escaped_quoted_camou_leading_space",
                r#"{"msg": "CAMOU_CONFIG_1=\" {\"a\": \"two words one\", \"b\": \"EscSpacedCamou88\" }\"", "safe": "adv2b_ok"}"#,
                vec!["two words one", "EscSpacedCamou88"],
                true,
            ),
            (
                "ADV3a_prose_dquote_before_leadspace_password",
                r#"WARN cfm_fingerprint::schema: key=M3a err: expected " at col 5; password=" LeadSpaceSecret99""#,
                vec!["LeadSpaceSecret99"],
                false,
            ),
            (
                "ADV3b_prose_dquote_before_comma_password",
                r#"WARN cfm_fingerprint::schema: key=M3b err: expected " at col 5; password=",CommaSecret99""#,
                vec!["CommaSecret99"],
                false,
            ),
            (
                "ADV3c_prose_dquote_before_quoted_cookie",
                r#"WARN cfm_fingerprint::schema: key=M3c err: expected " at col 5; Cookie: "sid=QuotedCookieSec1"; tok=QuotedCookieSec2"#,
                vec!["QuotedCookieSec1", "QuotedCookieSec2"],
                false,
            ),
            (
                "ADV3d_prose_dquote_before_space_cookie",
                r#"WARN cfm_fingerprint::schema: key=M3d err: expected " at col 5; Cookie: sid=" SpaceCookieSec1"; tok=SpaceCookieSec2"#,
                vec!["SpaceCookieSec1", "SpaceCookieSec2"],
                false,
            ),
            (
                "ADV3e_backtick_dquote_before_quoted_cookie",
                r#"WARN cfm_fingerprint::schema: key=M3e err: unexpected `"` token; Cookie: "sid=BacktickCookie1"; tok=BacktickCookie2"#,
                vec!["BacktickCookie1", "BacktickCookie2"],
                false,
            ),
            (
                "ADV3g_prose_dquote_before_single_quoted_pw_with_dquote",
                r#"WARN cfm_fingerprint::schema: key=M3g err: expected " at col 5; password='MyPass"SqDquoteSec99'"#,
                vec!["MyPass", "SqDquoteSec99"],
                false,
            ),
            (
                "ADV3h_prose_dquote_before_leadspace_camou",
                r#"WARN cfm_fingerprint::schema: key=M3h err: expected " at col 5; CAMOU_CONFIG_1=" {\"webrtc:ipv4\": \"198.51.100.99\"}""#,
                vec!["198.51.100.99"],
                false,
            ),
            (
                "ADV4_raw_url_literal_dquote_password",
                r#"WARN cfm_fingerprint::schema: key=M4 proxy=http://u:MyPass"RawUrlQ99@proxy.test:8080/path"#,
                vec!["MyPass", "RawUrlQ99"],
                false,
            ),
        ] {
            let scrubbed = redact_log_text(input);
            for secret in forbidden {
                assert!(
                    !scrubbed.contains(secret),
                    "{label} leaked {secret} in: {scrubbed}"
                );
            }
            if expect_valid_json_fragment {
                assert!(
                    serde_json::from_str::<serde_json::Value>(&scrubbed).is_ok(),
                    "{label} produced invalid JSON: {scrubbed}"
                );
            }
            assert_eq!(
                redact_log_text(&scrubbed),
                scrubbed,
                "{label} not idempotent"
            );
        }

        // Preserve exact CRLF line endings & multi-line JSON objects
        let crlf = "Cookie: sid=TopSecret\r\nHost: safe.test\r\n";
        assert_eq!(
            redact_log_text(crlf),
            "Cookie: [REDACTED]\r\nHost: safe.test\r\n"
        );
        let multiline_json = "{\n  \"password\": \"MultiLineSec\",\n  \"ok\": true\n}\n";
        assert_eq!(
            redact_log_text(multiline_json),
            "{\n  \"password\": \"[REDACTED]\",\n  \"ok\": true\n}\n"
        );
    }

    #[test]
    fn enforces_linear_time_on_64kb_adversarial_dos_inputs() {
        use std::time::{Duration, Instant};

        let limit = if cfg!(debug_assertions) {
            Duration::from_millis(2000)
        } else {
            Duration::from_millis(50)
        };

        let cases: Vec<(&str, String, Option<&str>)> = vec![
            (
                "unclosed_parens_plus_one_close_64k",
                format!(
                    r#"{{"error":"password={})Secret","ok":true}}"#,
                    "(".repeat(64_000)
                ),
                Some("Secret"),
            ),
            (
                "unclosed_brackets_plus_one_close_64k",
                format!(
                    r#"{{"error":"password={}]Secret","ok":true}}"#,
                    "[".repeat(64_000)
                ),
                Some("Secret"),
            ),
            (
                "unclosed_braces_plus_one_close_64k",
                format!(
                    r#"{{"error":"password={}}}Secret","ok":true}}"#,
                    "{".repeat(64_000)
                ),
                Some("Secret"),
            ),
            (
                "repeating_open_open_close_64k",
                format!(
                    r#"{{"error":"password={}Secret","ok":true}}"#,
                    "(()".repeat(21_000)
                ),
                Some("Secret"),
            ),
            (
                "camou_64k_backslashes",
                format!(r#"CAMOU_CONFIG_1="{{{}}}""#, "\\".repeat(64_000)),
                None,
            ),
            (
                "kv_braces_64k_backslashes",
                format!("password={{{}}}", "\\".repeat(64_000)),
                None,
            ),
            (
                "json_cookie_array_64k",
                format!(
                    "[{} {{\"cookie\":\"LastSec\"}}]",
                    "{\"cookie\":\"ItemSec\"},".repeat(3_200)
                ),
                Some("ItemSec"),
            ),
            ("repeated_scheme_sep_64k", "://".repeat(21_000), None),
            (
                "repeated_encoded_scheme_64k",
                "http%3A%2F%2F".repeat(5_000),
                None,
            ),
            ("hyphenated_ident_64k", "a-".repeat(32_000), None),
            ("unclosed_braces_64k", "{".repeat(64_000), None),
            ("unclosed_brackets_64k", "[".repeat(64_000), None),
            ("unclosed_json_array_64k", "[\"a\",".repeat(16_000), None),
            ("repeated_wrapper_openers_64k", "a=\"".repeat(21_000), None),
            (
                "repeated_kv_unclosed_paren_64k",
                "password=( ".repeat(6_000),
                None,
            ),
            (
                "repeated_cookie_headers_64k",
                "Cookie: ".repeat(8_000),
                None,
            ),
        ];

        for (name, input, forbidden) in cases {
            let start = Instant::now();
            let scrubbed = redact_log_text(&input);
            let elapsed = start.elapsed();
            println!("64KB_BENCH {name}: {elapsed:?} (len={})", input.len());
            assert!(
                elapsed < limit,
                "{name} exceeded linear-time limit {limit:?}: took {elapsed:?}"
            );
            if let Some(secret) = forbidden {
                assert!(
                    !scrubbed.contains(secret),
                    "{name} leaked {secret} in 64KB case"
                );
            }
            let second = redact_log_text(&scrubbed);
            assert_eq!(second, scrubbed, "{name} not idempotent");
        }
    }

    #[test]
    fn fuzz_multibyte_utf8_panic_freedom_and_idempotency_sweep() {
        const TOKENS: &[&str] = &[
            "password=",
            "Cookie: ",
            "Set-Cookie: ",
            "Authorization: ",
            "CAMOU_CONFIG_1=",
            "msg=",
            "payload=",
            "http://u:p@h",
            "http%3A%2F%2Fu%3Ap%40h",
            "\"",
            "'",
            "\\\"",
            "\\'",
            "\\\\",
            "{",
            "}",
            "[",
            "]",
            "(",
            ")",
            "Some(",
            ";",
            ",",
            ":",
            " ",
            "\n",
            "\r\n",
            "é",
            "中",
            "秘",
            "🔐",
            "\u{00A0}",
            "\u{200B}",
            "[REDACTED]",
            "null",
            "true",
            "ok",
        ];

        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        for seed in 0..4_000usize {
            let token_count = ((next_u64() % 18) + 1) as usize;
            let mut input = String::with_capacity(128);
            for _ in 0..token_count {
                let idx = (next_u64() as usize) % TOKENS.len();
                input.push_str(TOKENS[idx]);
            }
            let once = redact_log_text(&input);
            let twice = redact_log_text(&once);
            assert_eq!(
                twice, once,
                "non-idempotent on fuzz seed {seed}: input={input:?} once={once:?} twice={twice:?}"
            );
        }
    }
}
