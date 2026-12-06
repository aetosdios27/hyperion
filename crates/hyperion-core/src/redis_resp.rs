//! Ghost Redis: DSN parsing, a bounded RESP2/RESP3 command parser, a streaming reply framer,
//! fail-closed command classification and redacted previews.
//!
//! Nothing here performs I/O. The proxy (`hyperion-proxy::redis_proxy`) owns sockets; this module
//! owns every decision about bytes that came from an untrusted client or upstream.

use std::fmt;

use thiserror::Error;
use zeroize::Zeroizing;

/// Default Redis TCP port when a DSN names none.
pub const DEFAULT_REDIS_PORT: u16 = 6379;

/// Prefix of the per-DSN local user a Ghost Redis listener accepts.
pub const GHOST_REDIS_USER_PREFIX: &str = "hyp_ghost_redis";

/// Maximum number of arguments (including the command name) in one client command.
pub const MAX_REDIS_ARGS: usize = 65_536;

/// Maximum size of one bulk-string argument in a client command (16 MiB).
pub const MAX_REDIS_BULK_BYTES: usize = 16 * 1024 * 1024;

/// Maximum encoded size of one client command (32 MiB).
pub const MAX_REDIS_COMMAND_BYTES: usize = 32 * 1024 * 1024;

/// Maximum size of one inline (telnet-style) command line (64 KiB, same as Redis).
pub const MAX_REDIS_INLINE_BYTES: usize = 64 * 1024;

/// Maximum size of one RESP header / simple-string line in an upstream reply.
pub const MAX_RESP_LINE_BYTES: usize = 64 * 1024;

/// Maximum nesting depth of aggregate replies.
pub const MAX_RESP_DEPTH: usize = 32;

/// Maximum declared element count of one aggregate reply (the framer never buffers elements).
pub const MAX_RESP_AGGREGATE_LEN: u64 = 1 << 32;

/// Maximum declared length of one bulk reply (512 MiB, Redis' own `proto-max-bulk-len`).
pub const MAX_RESP_REPLY_BULK_BYTES: u64 = 512 * 1024 * 1024;

/// `DEL` / `UNLINK` naming more keys than this escalate as a bulk delete.
pub const REDIS_BULK_DELETE_THRESHOLD: usize = 16;

/// Highest logical database index accepted in a DSN.
pub const MAX_REDIS_DB_INDEX: u32 = 65_535;

/// Keys shown per preview; the rest are counted.
const MAX_PREVIEW_KEYS: usize = 8;
/// Characters shown per key in a preview.
const MAX_PREVIEW_KEY_CHARS: usize = 64;
/// Hard cap on a preview's length.
const MAX_PREVIEW_BYTES: usize = 1024;

// ---------------------------------------------------------------------------
// DSN
// ---------------------------------------------------------------------------

/// Parsed `redis://` / `rediss://` DSN. `Debug` never prints the password.
#[derive(Clone, PartialEq, Eq)]
pub struct RedisDsn {
    /// `rediss://`: upstream must be dialed with verified TLS.
    pub tls: bool,
    /// ACL user (`AUTH user pass`); `None` authenticates as the server's default user.
    pub user: Option<String>,
    pub password: Option<Zeroizing<String>>,
    pub host: String,
    pub port: u16,
    pub db: u32,
}

impl fmt::Debug for RedisDsn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisDsn")
            .field("tls", &self.tls)
            .field("user", &self.user)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("host", &self.host)
            .field("port", &self.port)
            .field("db", &self.db)
            .finish()
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = hex_nibble(*bytes.get(i + 1)?)?;
            let lo = hex_nibble(*bytes.get(i + 2)?)?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let decoded = String::from_utf8(out).ok()?;
    // A credential that decodes to control bytes could smuggle a second RESP command.
    if decoded.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    Some(decoded)
}

fn percent_encode_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Parses `redis://[[user]:password@]host[:port][/db][?query]` (or `rediss://`).
///
/// Fails closed (`None`) on anything ambiguous: a user without a password (some clients read
/// that slot as the password), a non-numeric database, control characters, or a missing host.
/// The query string is ignored: Hyperion never relaxes TLS verification because a DSN asks.
pub fn parse_redis_dsn(url: &str) -> Option<RedisDsn> {
    if url.is_empty()
        || url.len() > 4096
        || url
            .bytes()
            .any(|b| b < 0x21 || b == 0x7f || b == b'\\' || b == b'"')
    {
        return None;
    }
    let (raw_scheme, rest) = url.split_once("://")?;
    let tls = if raw_scheme.eq_ignore_ascii_case("redis") {
        false
    } else if raw_scheme.eq_ignore_ascii_case("rediss") {
        true
    } else {
        return None;
    };
    let rest = rest.split('#').next().unwrap_or(rest);
    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let after = &rest[authority_end..];
    let raw_db = match after.strip_prefix('/') {
        Some(path) => path.split('?').next().unwrap_or(path),
        None => "",
    };

    let (user, password, hostport) = match authority.rsplit_once('@') {
        Some((userinfo, hp)) => {
            let (u, p) = userinfo.split_once(':')?;
            let user = percent_decode(u)?;
            let password = percent_decode(p)?;
            if password.is_empty() {
                return None;
            }
            (
                (!user.is_empty()).then_some(user),
                Some(Zeroizing::new(password)),
                hp,
            )
        }
        None => (None, None, authority),
    };
    let (host, port) = parse_host_port(hostport)?;
    let db = if raw_db.is_empty() {
        0
    } else {
        if raw_db.len() > 5 || !raw_db.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let db: u32 = raw_db.parse().ok()?;
        if db > MAX_REDIS_DB_INDEX {
            return None;
        }
        db
    };
    Some(RedisDsn {
        tls,
        user,
        password,
        host,
        port,
        db,
    })
}

fn parse_host_port(hostport: &str) -> Option<(String, u16)> {
    if hostport.is_empty() {
        return None;
    }
    let (host, port_str) = if let Some(after_open) = hostport.strip_prefix('[') {
        let close = after_open.find(']')?;
        let host = &after_open[..close];
        let remainder = &after_open[close + 1..];
        let port = if remainder.is_empty() {
            None
        } else {
            Some(remainder.strip_prefix(':')?)
        };
        (host, port)
    } else {
        match hostport.split_once(':') {
            Some((h, p)) => {
                if p.contains(':') {
                    return None;
                }
                (h, Some(p))
            }
            None => (hostport, None),
        }
    };
    if host.is_empty() || host.contains(['@', '/', '[', ']']) {
        return None;
    }
    let port = match port_str {
        None => DEFAULT_REDIS_PORT,
        Some(p) => {
            if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let port: u16 = p.parse().ok()?;
            if port == 0 {
                return None;
            }
            port
        }
    };
    Some((host.to_owned(), port))
}

/// The per-DSN local user for a granted placeholder: `hyp_ghost_redis_<12 hex of sha256>`.
#[must_use]
pub fn ghost_redis_user_for(placeholder: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(placeholder.as_bytes());
    let mut out = String::from(GHOST_REDIS_USER_PREFIX);
    out.push('_');
    for byte in digest.iter().take(6) {
        out.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0'));
    }
    out
}

/// The child-facing DSN for one Ghost Redis listener: plaintext loopback, the per-DSN ghost
/// user, the per-run password and the granted database index.
#[must_use]
pub fn build_ghost_redis_session_dsn(
    ghost_user: &str,
    session_token: &str,
    local_port: u16,
    db: u32,
) -> String {
    format!(
        "redis://{}:{}@127.0.0.1:{local_port}/{db}",
        percent_encode_component(ghost_user),
        percent_encode_component(session_token),
    )
}

// ---------------------------------------------------------------------------
// Client command parser
// ---------------------------------------------------------------------------

/// Errors from the bounded RESP parsers. Messages never echo payload bytes.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RespError {
    #[error("RESP line exceeds size limit")]
    LineTooLong,
    #[error("RESP line is not CRLF-terminated")]
    BadLineEnding,
    #[error("invalid RESP integer")]
    BadInteger,
    #[error("RESP array length out of range")]
    BadArrayLength,
    #[error("RESP bulk length out of range")]
    BadBulkLength,
    #[error("RESP command exceeds size limit")]
    CommandTooLarge,
    #[error("expected RESP bulk string in command array")]
    ExpectedBulk,
    #[error("RESP bulk string not followed by CRLF")]
    BadBulkTerminator,
    #[error("unsupported or malformed inline command")]
    BadInline,
    #[error("unexpected RESP type byte")]
    BadType,
    #[error("RESP reply nesting too deep")]
    TooDeep,
    #[error("credential bytes in a scalar reply")]
    CredentialInScalar,
    #[error("credential bytes survived masking")]
    CredentialSurvivedMask,
    #[error("rewritten RESP reply exceeds size limit")]
    ReplyTooLarge,
}

/// One client command, as an argument vector. Hyperion re-encodes every command it forwards
/// from this vector, so upstream executes exactly what was classified.
#[derive(Clone, PartialEq, Eq)]
pub struct RedisCommand {
    pub args: Vec<Vec<u8>>,
}

impl fmt::Debug for RedisCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Arguments may carry credentials or values: show the redacted preview only.
        f.debug_struct("RedisCommand")
            .field("preview", &redact_redis_preview(&self.args))
            .finish()
    }
}

impl RedisCommand {
    /// Upper-cased command name (lossy for non-UTF-8 bytes).
    #[must_use]
    pub fn name(&self) -> String {
        self.args
            .first()
            .map(|n| String::from_utf8_lossy(n).to_ascii_uppercase())
            .unwrap_or_default()
    }

    /// Canonical RESP array-of-bulk-strings encoding.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        encode_command(&self.args)
    }
}

/// Encodes an argument vector as a RESP array of bulk strings.
#[must_use]
pub fn encode_command<A: AsRef<[u8]>>(args: &[A]) -> Vec<u8> {
    let total: usize = args.iter().map(|a| a.as_ref().len() + 16).sum();
    let mut out = Vec::with_capacity(total + 16);
    out.extend_from_slice(format!("*{}\r\n", args.len()).as_bytes());
    for arg in args {
        let arg = arg.as_ref();
        out.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
        out.extend_from_slice(arg);
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// A parse result from [`parse_command`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedCommand {
    Command(RedisCommand),
    /// An empty inline line, which Redis ignores.
    Empty,
}

/// Finds a CRLF-terminated line starting at `pos`. `Ok(None)` means more bytes are needed.
fn find_line(buf: &[u8], pos: usize, max: usize) -> Result<Option<(&[u8], usize)>, RespError> {
    let window_end = buf.len().min(pos.saturating_add(max).saturating_add(2));
    let Some(window) = buf.get(pos..window_end) else {
        return Ok(None);
    };
    match window.iter().position(|&b| b == b'\n') {
        Some(nl) => {
            if nl == 0 || window[nl - 1] != b'\r' {
                return Err(RespError::BadLineEnding);
            }
            Ok(Some((&window[..nl - 1], pos + nl + 1)))
        }
        None if window.len() >= max.saturating_add(2) => Err(RespError::LineTooLong),
        None => Ok(None),
    }
}

/// Strict decimal: optional `-`, 1..=18 digits, no leading `+`, no whitespace.
fn parse_decimal(bytes: &[u8]) -> Result<i64, RespError> {
    let (neg, digits) = match bytes.split_first() {
        Some((b'-', rest)) => (true, rest),
        _ => (false, bytes),
    };
    if digits.is_empty() || digits.len() > 18 || !digits.iter().all(u8::is_ascii_digit) {
        return Err(RespError::BadInteger);
    }
    let mut value: i64 = 0;
    for d in digits {
        value = value * 10 + i64::from(d - b'0');
    }
    Ok(if neg { -value } else { value })
}

/// Parses one client command from the front of `buf`.
///
/// Returns `Ok(None)` when more bytes are needed, `Ok(Some((cmd, consumed)))` on success, and
/// `Err` on malformed or oversized input (the caller must close the connection). Every length is
/// checked against the `MAX_REDIS_*` bounds before any allocation.
pub fn parse_command(buf: &[u8]) -> Result<Option<(ParsedCommand, usize)>, RespError> {
    match buf.first() {
        None => Ok(None),
        Some(b'*') => parse_array_command(buf),
        Some(_) => parse_inline_command(buf),
    }
}

fn parse_array_command(buf: &[u8]) -> Result<Option<(ParsedCommand, usize)>, RespError> {
    let Some((header, mut pos)) = find_line(buf, 0, 32)? else {
        return Ok(None);
    };
    let count = parse_decimal(header.get(1..).unwrap_or_default())?;
    let count = usize::try_from(count).map_err(|_| RespError::BadArrayLength)?;
    if count == 0 || count > MAX_REDIS_ARGS {
        return Err(RespError::BadArrayLength);
    }
    let mut args: Vec<Vec<u8>> = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        let Some(line) = find_line(buf, pos, 32)? else {
            return Ok(None);
        };
        let (header, next) = line;
        if header.first() != Some(&b'$') {
            return Err(RespError::ExpectedBulk);
        }
        let len = parse_decimal(&header[1..])?;
        let len = usize::try_from(len).map_err(|_| RespError::BadBulkLength)?;
        if len > MAX_REDIS_BULK_BYTES {
            return Err(RespError::BadBulkLength);
        }
        let end = next.saturating_add(len).saturating_add(2);
        if end > MAX_REDIS_COMMAND_BYTES {
            return Err(RespError::CommandTooLarge);
        }
        if buf.len() < end {
            return Ok(None);
        }
        if &buf[next + len..end] != b"\r\n" {
            return Err(RespError::BadBulkTerminator);
        }
        args.push(buf[next..next + len].to_vec());
        pos = end;
    }
    Ok(Some((ParsedCommand::Command(RedisCommand { args }), pos)))
}

fn parse_inline_command(buf: &[u8]) -> Result<Option<(ParsedCommand, usize)>, RespError> {
    // A RESP type byte here is a protocol violation, not a telnet command.
    if matches!(
        buf.first(),
        Some(b'$' | b'+' | b'-' | b':' | b'_' | b',' | b'#' | b'(' | b'!' | b'=' | b'%' | b'~')
            | Some(b'>' | b'|')
    ) {
        return Err(RespError::BadType);
    }
    let window = &buf[..buf.len().min(MAX_REDIS_INLINE_BYTES + 1)];
    let Some(nl) = window.iter().position(|&b| b == b'\n') else {
        if window.len() > MAX_REDIS_INLINE_BYTES {
            return Err(RespError::LineTooLong);
        }
        return Ok(None);
    };
    let mut line = &window[..nl];
    if let Some(stripped) = line.strip_suffix(b"\r") {
        line = stripped;
    }
    // No quoting support: quotes, control bytes and non-ASCII make an inline command malformed
    // rather than silently re-tokenised differently from Redis.
    if line
        .iter()
        .any(|&b| (b < 0x20 && b != b'\t') || b >= 0x7f || b == b'"' || b == b'\'')
    {
        return Err(RespError::BadInline);
    }
    let args: Vec<Vec<u8>> = line
        .split(|&b| b == b' ' || b == b'\t')
        .filter(|tok| !tok.is_empty())
        .map(<[u8]>::to_vec)
        .collect();
    if args.len() > MAX_REDIS_ARGS {
        return Err(RespError::BadInline);
    }
    if args.is_empty() {
        return Ok(Some((ParsedCommand::Empty, nl + 1)));
    }
    Ok(Some((
        ParsedCommand::Command(RedisCommand { args }),
        nl + 1,
    )))
}

// ---------------------------------------------------------------------------
// Streaming reply framer
// ---------------------------------------------------------------------------

/// A top-level reply boundary inside one fed chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyEvent {
    /// A top-level reply starts at byte `at`; `kind` is its RESP type byte.
    Start { at: usize, kind: u8 },
    /// The current top-level reply ends just before byte `at`.
    End { at: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FramerState {
    Line,
    Bulk(u64),
    Cr,
    Lf,
}

/// Incremental RESP2/RESP3 reply framer. It never buffers payloads: it only tracks where each
/// top-level reply starts and ends, so the proxy can count replies and splice local errors in
/// order. Attributes (`|`) and streamed strings (`$?`) are rejected (Redis does not send them).
#[derive(Debug)]
pub struct RespReplyFramer {
    state: FramerState,
    line: Vec<u8>,
    stack: Vec<u64>,
    frame_open: bool,
}

impl Default for RespReplyFramer {
    fn default() -> Self {
        Self::new()
    }
}

impl RespReplyFramer {
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: FramerState::Line,
            line: Vec::new(),
            stack: Vec::new(),
            frame_open: false,
        }
    }

    /// Feeds one chunk, appending boundary events (offsets relative to `data`).
    pub fn feed(&mut self, data: &[u8], events: &mut Vec<ReplyEvent>) -> Result<(), RespError> {
        let mut i = 0;
        while i < data.len() {
            match self.state {
                FramerState::Bulk(remaining) => {
                    let avail = (data.len() - i) as u64;
                    let take = remaining.min(avail);
                    // `take <= data.len() - i`, so the cast is lossless.
                    i += usize::try_from(take).unwrap_or(data.len() - i);
                    let left = remaining - take;
                    self.state = if left == 0 {
                        FramerState::Cr
                    } else {
                        FramerState::Bulk(left)
                    };
                }
                FramerState::Cr => {
                    if data[i] != b'\r' {
                        return Err(RespError::BadBulkTerminator);
                    }
                    i += 1;
                    self.state = FramerState::Lf;
                }
                FramerState::Lf => {
                    if data[i] != b'\n' {
                        return Err(RespError::BadBulkTerminator);
                    }
                    i += 1;
                    self.state = FramerState::Line;
                    self.complete_value(i, events);
                }
                FramerState::Line => {
                    if !self.frame_open && self.line.is_empty() {
                        self.frame_open = true;
                        events.push(ReplyEvent::Start {
                            at: i,
                            kind: data[i],
                        });
                    }
                    let rest = &data[i..];
                    match rest.iter().position(|&b| b == b'\n') {
                        Some(nl) => {
                            if self.line.len().saturating_add(nl) > MAX_RESP_LINE_BYTES {
                                return Err(RespError::LineTooLong);
                            }
                            self.line.extend_from_slice(&rest[..nl]);
                            i += nl + 1;
                            let line = std::mem::take(&mut self.line);
                            self.process_header(&line, i, events)?;
                        }
                        None => {
                            if self.line.len().saturating_add(rest.len()) > MAX_RESP_LINE_BYTES {
                                return Err(RespError::LineTooLong);
                            }
                            self.line.extend_from_slice(rest);
                            i = data.len();
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn process_header(
        &mut self,
        line: &[u8],
        end: usize,
        events: &mut Vec<ReplyEvent>,
    ) -> Result<(), RespError> {
        let Some(line) = line.strip_suffix(b"\r") else {
            return Err(RespError::BadLineEnding);
        };
        let Some((&kind, rest)) = line.split_first() else {
            return Err(RespError::BadType);
        };
        match kind {
            b'+' | b'-' | b':' | b'_' | b',' | b'#' | b'(' => {
                if kind == b':' {
                    parse_decimal(rest)?;
                }
                self.complete_value(end, events);
            }
            b'$' | b'=' | b'!' => {
                let len = parse_decimal(rest)?;
                if len == -1 && kind == b'$' {
                    self.complete_value(end, events);
                } else {
                    let len = u64::try_from(len).map_err(|_| RespError::BadBulkLength)?;
                    if len > MAX_RESP_REPLY_BULK_BYTES {
                        return Err(RespError::BadBulkLength);
                    }
                    self.state = if len == 0 {
                        FramerState::Cr
                    } else {
                        FramerState::Bulk(len)
                    };
                }
            }
            b'*' | b'~' | b'>' | b'%' => {
                let n = parse_decimal(rest)?;
                if n == -1 && kind == b'*' {
                    self.complete_value(end, events);
                    return Ok(());
                }
                let n = u64::try_from(n).map_err(|_| RespError::BadArrayLength)?;
                if n > MAX_RESP_AGGREGATE_LEN {
                    return Err(RespError::BadArrayLength);
                }
                let n = if kind == b'%' { n * 2 } else { n };
                if n == 0 {
                    self.complete_value(end, events);
                } else {
                    if self.stack.len() >= MAX_RESP_DEPTH {
                        return Err(RespError::TooDeep);
                    }
                    self.stack.push(n);
                }
            }
            _ => return Err(RespError::BadType),
        }
        Ok(())
    }

    fn complete_value(&mut self, end: usize, events: &mut Vec<ReplyEvent>) {
        loop {
            match self.stack.last_mut() {
                None => {
                    self.frame_open = false;
                    events.push(ReplyEvent::End { at: end });
                    return;
                }
                Some(remaining) => {
                    *remaining -= 1;
                    if *remaining > 0 {
                        return;
                    }
                    self.stack.pop();
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Classification
// ---------------------------------------------------------------------------

/// Why a command needs a human decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedisRiskKind {
    /// `FLUSHALL` / `FLUSHDB`.
    Flush,
    /// Server administration, configuration, persistence, replication, ACLs, client control.
    Admin,
    /// Server-side code: `EVAL*`, `SCRIPT`, `FUNCTION`, `FCALL*`.
    Scripting,
    /// `DEL` / `UNLINK` naming more than [`REDIS_BULK_DELETE_THRESHOLD`] keys.
    BulkDelete,
    /// `KEYS` (blocks the server, enumerates the keyspace) and pattern-reading `SORT`.
    KeyspaceScan,
    /// Not on Hyperion's allowlist.
    Unknown,
    /// `SUBSCRIBE` family: switches the connection into push mode.
    PubSub,
    /// `MONITOR`: streams every client's commands, values included.
    Monitor,
    /// Touches a database other than the granted one (`SELECT n`, `MOVE`, `SWAPDB`, `COPY … DB`).
    CrossDb,
    /// `CLIENT REPLY`: changes how many replies the server sends.
    ReplyMode,
}

impl RedisRiskKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Flush => "flush",
            Self::Admin => "admin",
            Self::Scripting => "scripting",
            Self::BulkDelete => "bulk_delete",
            Self::KeyspaceScan => "keyspace_scan",
            Self::Unknown => "unknown_command",
            Self::PubSub => "pubsub",
            Self::Monitor => "monitor",
            Self::CrossDb => "cross_db",
            Self::ReplyMode => "reply_mode",
        }
    }

    #[must_use]
    pub const fn rule_id(self) -> &'static str {
        match self {
            Self::Flush => "redis-destructive-flush",
            Self::Admin => "redis-admin",
            Self::Scripting => "redis-scripting",
            Self::BulkDelete => "redis-destructive-bulk-delete",
            Self::KeyspaceScan => "redis-keyspace-scan",
            Self::Unknown => "redis-unknown-command",
            Self::PubSub => "redis-pubsub",
            Self::Monitor => "redis-monitor",
            Self::CrossDb => "redis-cross-db",
            Self::ReplyMode => "redis-reply-mode",
        }
    }

    /// Severity ordering used to pick the worst command of a transaction.
    #[must_use]
    pub const fn severity(self) -> u8 {
        match self {
            Self::Flush => 9,
            Self::Scripting => 8,
            Self::Admin => 7,
            Self::Monitor => 6,
            Self::CrossDb => 5,
            Self::BulkDelete => 4,
            Self::Unknown => 3,
            Self::KeyspaceScan => 2,
            Self::PubSub => 1,
            Self::ReplyMode => 1,
        }
    }

    /// Once approved, the connection stops being one-reply-per-command (push messages, a
    /// monitor stream, or suppressed replies). The proxy then stops splicing local replies.
    #[must_use]
    pub const fn changes_reply_stream(self) -> bool {
        matches!(self, Self::PubSub | Self::Monitor | Self::ReplyMode)
    }
}

/// Commands the proxy itself handles (authentication, transactions, connection state).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedisControl {
    Auth,
    Hello,
    Multi,
    Exec,
    Discard,
    Quit,
    Select,
    /// `RESET` drops authentication upstream; never forwarded.
    Reset,
}

/// Fail-closed verdict for one command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedisVerdict {
    Allow,
    Escalate(RedisRiskKind),
    Control(RedisControl),
    /// Refused outright, never escalated: the reply would reveal the real credential
    /// (`CONFIG GET`, user-revealing `ACL` subcommands, `CLIENT INFO` / `CLIENT LIST`).
    Deny,
}

/// Where a command's key arguments sit (for redacted previews).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeySpec {
    None,
    /// `args[1]`.
    First,
    /// `args[1..]`.
    All,
    /// `args[1..len-1]` (blocking pops: trailing timeout).
    AllButLast,
    /// `args[1], args[3], …` (`MSET`).
    Pairs,
    /// `args[1], args[2]`.
    FirstTwo,
    /// `args[idx]` holds `numkeys`, keys follow it.
    NumKeysAt(usize),
    /// `args[1]` is a destination key, `args[idx]` holds `numkeys`, keys follow it.
    DestThenNumKeys(usize),
}

const READ_ONE: &[&str] = &[
    "GET",
    "GETRANGE",
    "SUBSTR",
    "STRLEN",
    "TYPE",
    "TTL",
    "PTTL",
    "EXPIRETIME",
    "PEXPIRETIME",
    "HGET",
    "HMGET",
    "HGETALL",
    "HKEYS",
    "HVALS",
    "HLEN",
    "HEXISTS",
    "HSTRLEN",
    "HRANDFIELD",
    "HSCAN",
    "HTTL",
    "HPTTL",
    "HEXPIRETIME",
    "HPEXPIRETIME",
    "LRANGE",
    "LLEN",
    "LINDEX",
    "LPOS",
    "SMEMBERS",
    "SISMEMBER",
    "SMISMEMBER",
    "SCARD",
    "SRANDMEMBER",
    "SSCAN",
    "ZRANGE",
    "ZRANGEBYSCORE",
    "ZREVRANGE",
    "ZREVRANGEBYSCORE",
    "ZRANGEBYLEX",
    "ZREVRANGEBYLEX",
    "ZSCORE",
    "ZMSCORE",
    "ZRANK",
    "ZREVRANK",
    "ZCARD",
    "ZCOUNT",
    "ZLEXCOUNT",
    "ZSCAN",
    "ZRANDMEMBER",
    "XRANGE",
    "XREVRANGE",
    "XLEN",
    "XPENDING",
    "GETBIT",
    "BITCOUNT",
    "BITPOS",
    "BITFIELD_RO",
    "GEODIST",
    "GEOHASH",
    "GEOPOS",
    "GEOSEARCH",
    "GEORADIUS_RO",
    "GEORADIUSBYMEMBER_RO",
    "DUMP",
    "LCS",
];

const READ_ALL: &[&str] = &[
    "MGET", "EXISTS", "TOUCH", "SINTER", "SUNION", "SDIFF", "PFCOUNT",
];

const WRITE_ONE: &[&str] = &[
    "SET",
    "SETNX",
    "SETEX",
    "PSETEX",
    "GETSET",
    "GETDEL",
    "GETEX",
    "APPEND",
    "INCR",
    "INCRBY",
    "INCRBYFLOAT",
    "DECR",
    "DECRBY",
    "SETRANGE",
    "EXPIRE",
    "PEXPIRE",
    "EXPIREAT",
    "PEXPIREAT",
    "PERSIST",
    "HSET",
    "HSETNX",
    "HMSET",
    "HDEL",
    "HINCRBY",
    "HINCRBYFLOAT",
    "HEXPIRE",
    "HPEXPIRE",
    "HEXPIREAT",
    "HPEXPIREAT",
    "HPERSIST",
    "HGETDEL",
    "HGETEX",
    "HSETEX",
    "LPUSH",
    "RPUSH",
    "LPUSHX",
    "RPUSHX",
    "LPOP",
    "RPOP",
    "LSET",
    "LINSERT",
    "LREM",
    "LTRIM",
    "SADD",
    "SREM",
    "SPOP",
    "ZADD",
    "ZINCRBY",
    "ZREM",
    "ZPOPMIN",
    "ZPOPMAX",
    "ZREMRANGEBYRANK",
    "ZREMRANGEBYSCORE",
    "ZREMRANGEBYLEX",
    "XADD",
    "XDEL",
    "XTRIM",
    "XACK",
    "XCLAIM",
    "XAUTOCLAIM",
    "SETBIT",
    "BITFIELD",
    "PFADD",
    "GEOADD",
    "WATCH",
];

const WRITE_TWO: &[&str] = &[
    "RENAME",
    "RENAMENX",
    "LMOVE",
    "RPOPLPUSH",
    "SMOVE",
    "SINTERSTORE",
    "SUNIONSTORE",
    "SDIFFSTORE",
    "ZRANGESTORE",
    "GEOSEARCHSTORE",
    "PFMERGE",
    "BITOP",
];

const BLOCKING_POPS: &[&str] = &["BLPOP", "BRPOP", "BZPOPMIN", "BZPOPMAX"];

const NUMKEYS_AT_1: &[&str] = &[
    "ZINTER",
    "ZUNION",
    "ZDIFF",
    "ZINTERCARD",
    "SINTERCARD",
    "LMPOP",
    "ZMPOP",
];

const NUMKEYS_AT_2: &[&str] = &["BLMPOP", "BZMPOP"];

const DEST_NUMKEYS: &[&str] = &["ZINTERSTORE", "ZUNIONSTORE", "ZDIFFSTORE"];

/// Escalated outright, whatever their arguments.
const ESCALATE: &[(&str, RedisRiskKind)] = &[
    ("FLUSHALL", RedisRiskKind::Flush),
    ("FLUSHDB", RedisRiskKind::Flush),
    ("CONFIG", RedisRiskKind::Admin),
    ("SHUTDOWN", RedisRiskKind::Admin),
    ("DEBUG", RedisRiskKind::Admin),
    ("MODULE", RedisRiskKind::Admin),
    ("MIGRATE", RedisRiskKind::Admin),
    ("REPLICAOF", RedisRiskKind::Admin),
    ("SLAVEOF", RedisRiskKind::Admin),
    ("ACL", RedisRiskKind::Admin),
    ("SAVE", RedisRiskKind::Admin),
    ("BGSAVE", RedisRiskKind::Admin),
    ("BGREWRITEAOF", RedisRiskKind::Admin),
    ("SYNC", RedisRiskKind::Admin),
    ("PSYNC", RedisRiskKind::Admin),
    ("FAILOVER", RedisRiskKind::Admin),
    ("CLUSTER", RedisRiskKind::Admin),
    ("SLOWLOG", RedisRiskKind::Admin),
    ("LATENCY", RedisRiskKind::Admin),
    ("RESTORE", RedisRiskKind::Admin),
    ("RESTORE-ASKING", RedisRiskKind::Admin),
    ("LOLWUT", RedisRiskKind::Admin),
    ("EVAL", RedisRiskKind::Scripting),
    ("EVAL_RO", RedisRiskKind::Scripting),
    ("EVALSHA", RedisRiskKind::Scripting),
    ("EVALSHA_RO", RedisRiskKind::Scripting),
    ("SCRIPT", RedisRiskKind::Scripting),
    ("FUNCTION", RedisRiskKind::Scripting),
    ("FCALL", RedisRiskKind::Scripting),
    ("FCALL_RO", RedisRiskKind::Scripting),
    ("KEYS", RedisRiskKind::KeyspaceScan),
    ("SWAPDB", RedisRiskKind::CrossDb),
    ("MOVE", RedisRiskKind::CrossDb),
    ("SUBSCRIBE", RedisRiskKind::PubSub),
    ("PSUBSCRIBE", RedisRiskKind::PubSub),
    ("SSUBSCRIBE", RedisRiskKind::PubSub),
    ("UNSUBSCRIBE", RedisRiskKind::PubSub),
    ("PUNSUBSCRIBE", RedisRiskKind::PubSub),
    ("SUNSUBSCRIBE", RedisRiskKind::PubSub),
    ("MONITOR", RedisRiskKind::Monitor),
];

fn key_spec_for(name: &str) -> KeySpec {
    if READ_ONE.contains(&name) || WRITE_ONE.contains(&name) {
        KeySpec::First
    } else if READ_ALL.contains(&name) || matches!(name, "DEL" | "UNLINK") {
        KeySpec::All
    } else if WRITE_TWO.contains(&name) || matches!(name, "COPY" | "BLMOVE" | "BRPOPLPUSH") {
        KeySpec::FirstTwo
    } else if matches!(name, "MSET" | "MSETNX") {
        KeySpec::Pairs
    } else if BLOCKING_POPS.contains(&name) {
        KeySpec::AllButLast
    } else if NUMKEYS_AT_1.contains(&name) {
        KeySpec::NumKeysAt(1)
    } else if NUMKEYS_AT_2.contains(&name)
        || matches!(
            name,
            "EVAL" | "EVALSHA" | "EVAL_RO" | "EVALSHA_RO" | "FCALL" | "FCALL_RO"
        )
    {
        KeySpec::NumKeysAt(2)
    } else if DEST_NUMKEYS.contains(&name) {
        KeySpec::DestThenNumKeys(2)
    } else if matches!(
        name,
        "KEYS" | "SORT" | "SORT_RO" | "MOVE" | "RESTORE" | "OBJECT" | "MEMORY"
    ) {
        // KEYS takes a pattern; OBJECT/MEMORY are `<sub> <key>` and handled below.
        KeySpec::First
    } else {
        KeySpec::None
    }
}

/// Explicit strict read-only allowlist for [`classify_redis_command`].
/// Everything outside this list, `RedisControl`, and safe `CLIENT`/`OBJECT`/`MEMORY`
/// subcommands escalates for human approval.
const SAFE_READ_ONLY_COMMANDS: &[&str] = &[
    // Strings / bitmaps
    "GET",
    "MGET",
    "STRLEN",
    "GETRANGE",
    "SUBSTR",
    "BITCOUNT",
    "BITPOS",
    "GETBIT",
    // Hashes
    "HGET",
    "HMGET",
    "HGETALL",
    "HEXISTS",
    "HLEN",
    "HKEYS",
    "HVALS",
    "HSTRLEN",
    // Lists
    "LRANGE",
    "LLEN",
    "LINDEX",
    "LPOS",
    // Sets
    "SMEMBERS",
    "SISMEMBER",
    "SMISMEMBER",
    "SCARD",
    "SINTER",
    "SUNION",
    "SDIFF",
    // Sorted sets
    "ZRANGE",
    "ZREVRANGE",
    "ZRANGEBYSCORE",
    "ZREVRANGEBYSCORE",
    "ZRANGEBYLEX",
    "ZSCORE",
    "ZMSCORE",
    "ZRANK",
    "ZREVRANK",
    "ZCARD",
    "ZCOUNT",
    "ZLEXCOUNT",
    // Key inspection & cursor scans
    "EXISTS",
    "TTL",
    "PTTL",
    "EXPIRETIME",
    "PEXPIRETIME",
    "TYPE",
    "SCAN",
    "HSCAN",
    "SSCAN",
    "ZSCAN",
    "RANDOMKEY",
    "DBSIZE",
    // Streams (read-only)
    "XLEN",
    "XRANGE",
    "XREVRANGE",
    "XREAD",
    "XINFO",
    // Connection / optimistic-lock lifecycle
    "PING",
    "ECHO",
    "INFO",
    "TIME",
    "WATCH",
    "UNWATCH",
];

/// Classifies one command against a strict read-only allowlist.
/// Every mutating, administrative, scripting, or unknown command escalates; nothing is allowed
/// by default.
#[must_use]
pub fn classify_redis_command(args: &[Vec<u8>]) -> RedisVerdict {
    let Some(raw_name) = args.first() else {
        return RedisVerdict::Escalate(RedisRiskKind::Unknown);
    };
    if raw_name.len() > 64 || !raw_name.iter().all(|b| b.is_ascii_graphic()) {
        return RedisVerdict::Escalate(RedisRiskKind::Unknown);
    }
    let name = String::from_utf8_lossy(raw_name).to_ascii_uppercase();
    // Redis compares option and subcommand names with `strcasecmp` on C strings, so `BY\0x`
    // reads as `BY`. Deny checks use the C-string view (prefix before NUL); allow decisions
    // treat any NUL in an option position as ambiguous and escalate.
    let sub = |i: usize| -> String {
        args.get(i)
            .map(|a| {
                let c = a.split(|&b| b == 0).next().unwrap_or_default();
                String::from_utf8_lossy(c).to_ascii_uppercase()
            })
            .unwrap_or_default()
    };
    let nul_in = |from: usize| args.iter().skip(from).any(|a| a.contains(&0));

    let control = match name.as_str() {
        "AUTH" => Some(RedisControl::Auth),
        "HELLO" => Some(RedisControl::Hello),
        "MULTI" => Some(RedisControl::Multi),
        "EXEC" => Some(RedisControl::Exec),
        "DISCARD" => Some(RedisControl::Discard),
        "QUIT" => Some(RedisControl::Quit),
        "SELECT" => Some(RedisControl::Select),
        "RESET" => Some(RedisControl::Reset),
        _ => None,
    };
    if let Some(control) = control {
        return RedisVerdict::Control(control);
    }

    match (name.as_str(), sub(1).as_str()) {
        ("CONFIG", "GET")
        | ("ACL", "WHOAMI" | "LIST" | "GETUSER" | "DRYRUN" | "USERS" | "LOG")
        | ("CLIENT", "INFO" | "LIST") => return RedisVerdict::Deny,
        _ => {}
    }

    if let Some((_, kind)) = ESCALATE.iter().find(|(n, _)| *n == name) {
        return RedisVerdict::Escalate(*kind);
    }

    if name == "CLIENT" && sub(1) == "REPLY" {
        // Approved reply suppression is tracked as streaming mode; anything Hyperion cannot
        // classify exactly would stall the relay instead, so it is refused.
        let exact = args.len() == 3
            && args[1].eq_ignore_ascii_case(b"REPLY")
            && [b"ON".as_slice(), b"OFF", b"SKIP"]
                .iter()
                .any(|m| args[2].eq_ignore_ascii_case(m));
        return if exact {
            RedisVerdict::Escalate(RedisRiskKind::ReplyMode)
        } else {
            RedisVerdict::Deny
        };
    }

    if matches!(name.as_str(), "CLIENT" | "OBJECT" | "MEMORY") && nul_in(1) {
        return RedisVerdict::Escalate(RedisRiskKind::Unknown);
    }

    match name.as_str() {
        "DEL" | "UNLINK" => return RedisVerdict::Escalate(RedisRiskKind::BulkDelete),
        "CLIENT" => {
            return match sub(1).as_str() {
                "SETNAME" | "GETNAME" | "ID" | "SETINFO" | "GETREDIR" | "TRACKINGINFO" => {
                    RedisVerdict::Allow
                }
                "REPLY" => RedisVerdict::Escalate(RedisRiskKind::ReplyMode),
                _ => RedisVerdict::Escalate(RedisRiskKind::Admin),
            };
        }
        "OBJECT" => {
            return match sub(1).as_str() {
                "ENCODING" | "FREQ" | "IDLETIME" | "REFCOUNT" | "HELP" => RedisVerdict::Allow,
                _ => RedisVerdict::Escalate(RedisRiskKind::Unknown),
            };
        }
        "MEMORY" => {
            return match sub(1).as_str() {
                "USAGE" => RedisVerdict::Allow,
                _ => RedisVerdict::Escalate(RedisRiskKind::Admin),
            };
        }
        "SORT" | "SORT_RO" => {
            // BY / GET dereference arbitrary other keys by pattern; SORT can also STORE.
            // Both variants escalate under the strict read-only allowlist.
            let reads_patterns = nul_in(2)
                || args
                    .iter()
                    .skip(2)
                    .any(|a| a.eq_ignore_ascii_case(b"BY") || a.eq_ignore_ascii_case(b"GET"));
            return if reads_patterns {
                RedisVerdict::Escalate(RedisRiskKind::KeyspaceScan)
            } else {
                RedisVerdict::Escalate(RedisRiskKind::Unknown)
            };
        }
        "COPY" => {
            let other_db = nul_in(3) || args.iter().skip(3).any(|a| a.eq_ignore_ascii_case(b"DB"));
            return if other_db {
                RedisVerdict::Escalate(RedisRiskKind::CrossDb)
            } else {
                RedisVerdict::Escalate(RedisRiskKind::Unknown)
            };
        }
        _ => {}
    }

    if SAFE_READ_ONLY_COMMANDS.contains(&name.as_str()) {
        RedisVerdict::Allow
    } else {
        RedisVerdict::Escalate(RedisRiskKind::Unknown)
    }
}

// ---------------------------------------------------------------------------
// Redaction
// ---------------------------------------------------------------------------

fn display_token(bytes: &[u8], max_chars: usize) -> String {
    let mut out = String::new();
    for (shown, &b) in bytes.iter().enumerate() {
        if shown >= max_chars {
            out.push('…');
            break;
        }
        if b.is_ascii_graphic() && b != b'\\' {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("\\x{b:02x}"));
        }
    }
    out
}

fn key_indices(spec: KeySpec, args: &[Vec<u8>]) -> Vec<usize> {
    let n = args.len();
    match spec {
        KeySpec::None => Vec::new(),
        KeySpec::First => (n > 1).then_some(1).into_iter().collect(),
        KeySpec::All => (1..n).collect(),
        KeySpec::AllButLast => (1..n.saturating_sub(1)).collect(),
        KeySpec::Pairs => (1..n).step_by(2).collect(),
        KeySpec::FirstTwo => (1..n.min(3)).collect(),
        KeySpec::NumKeysAt(idx) | KeySpec::DestThenNumKeys(idx) => {
            let count = args
                .get(idx)
                .and_then(|a| std::str::from_utf8(a).ok())
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(0);
            let mut keys: Vec<usize> = Vec::new();
            if matches!(spec, KeySpec::DestThenNumKeys(_)) && n > 1 {
                keys.push(1);
            }
            keys.extend((idx + 1..n).take(count.min(MAX_REDIS_ARGS)));
            keys
        }
    }
}

/// Redacted preview safe to persist and display: the command name, a subcommand for
/// container commands, and key names. Every value, script body, password and other argument
/// is replaced by a count. Non-printable bytes are escaped; the result is bounded.
#[must_use]
pub fn redact_redis_preview(args: &[Vec<u8>]) -> String {
    let Some(raw_name) = args.first() else {
        return "[empty command]".to_owned();
    };
    let name_display = display_token(&raw_name.to_ascii_uppercase(), 32);
    let name = String::from_utf8_lossy(raw_name).to_ascii_uppercase();
    let mut out = name_display;
    let mut shown_args = 1usize;

    let has_subcommand = matches!(
        name.as_str(),
        "CONFIG"
            | "CLIENT"
            | "ACL"
            | "SCRIPT"
            | "FUNCTION"
            | "OBJECT"
            | "MEMORY"
            | "XINFO"
            | "XGROUP"
            | "PUBSUB"
            | "COMMAND"
            | "CLUSTER"
            | "MODULE"
            | "DEBUG"
            | "SLOWLOG"
            | "LATENCY"
    );
    if has_subcommand
        && let Some(sub) = args.get(1)
        && sub.len() <= 32
        && sub.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    {
        out.push(' ');
        out.push_str(&String::from_utf8_lossy(sub).to_ascii_uppercase());
        shown_args += 1;
    }

    // Authentication commands never show anything after the name.
    let keys = if matches!(name.as_str(), "AUTH" | "HELLO" | "MIGRATE") {
        Vec::new()
    } else {
        let mut spec = key_spec_for(&name);
        if matches!(name.as_str(), "OBJECT" | "MEMORY") {
            spec = KeySpec::None;
        }
        let mut idx = key_indices(spec, args);
        if matches!(name.as_str(), "OBJECT" | "MEMORY") && args.len() > 2 {
            idx.push(2);
        }
        idx
    };

    let mut keys_shown = 0usize;
    for &i in &keys {
        let Some(key) = args.get(i) else { continue };
        if keys_shown >= MAX_PREVIEW_KEYS {
            break;
        }
        out.push(' ');
        out.push_str(&display_token(key, MAX_PREVIEW_KEY_CHARS));
        keys_shown += 1;
        if out.len() > MAX_PREVIEW_BYTES {
            break;
        }
    }
    let hidden_keys = keys.len().saturating_sub(keys_shown);
    if hidden_keys > 0 {
        out.push_str(&format!(" [+{hidden_keys} keys]"));
    }
    let redacted = args
        .len()
        .saturating_sub(shown_args)
        .saturating_sub(keys.len());
    if redacted > 0 {
        out.push_str(&format!(" [{redacted} args redacted]"));
    }
    if out.len() > MAX_PREVIEW_BYTES {
        let mut cut = MAX_PREVIEW_BYTES;
        while !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
        out.push('…');
    }
    out
}

// ---------------------------------------------------------------------------
// Credential scrubber
// ---------------------------------------------------------------------------

/// Bulk / verbatim / blob-error payloads up to this size are buffered and rewritten with the
/// ghost value (length prefix recomputed). Larger payloads are streamed and masked in place
/// with `*` of the same length, so memory stays bounded.
pub const MAX_SCRUB_BUFFERED_BULK: usize = 1024 * 1024;

#[derive(Debug)]
enum ScrubState {
    Line,
    Buffered { kind: u8, need: usize, buf: Vec<u8> },
    Streamed { remaining: u64, status: bool },
    Crlf(u8),
}

/// Rewrites real credential bytes in upstream replies before they reach the client.
///
/// Simple strings, errors, bulk strings, verbatim strings and blob errors are scanned; every
/// occurrence of a real value is replaced by its ghost counterpart, and RESP length prefixes
/// are rewritten to match. Operates on the raw stream, so top-level frame boundaries are
/// preserved for the reply framer that runs on its output.
pub struct RespSecretScrubber {
    /// (real, ghost, everywhere), longest real value first. Empty values are never added.
    /// `everywhere == false` patterns are rewritten only in simple-string and error replies.
    pairs: Vec<(Zeroizing<Vec<u8>>, Vec<u8>, bool)>,
    max_pattern: usize,
    state: ScrubState,
    line: Vec<u8>,
    carry: Zeroizing<Vec<u8>>,
    /// Last emitted bytes of a streamed (masked) payload, to detect a credential that masking
    /// itself re-creates across emitted segments.
    mask_tail: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for RespSecretScrubber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RespSecretScrubber")
            .field("patterns", &self.pairs.len())
            .finish()
    }
}

impl RespSecretScrubber {
    /// `everywhere` pairs `(real, ghost)` are rewritten in every string reply (the password);
    /// `status_only` pairs only in simple-string and error replies (the username, which is too
    /// likely to occur inside ordinary values and key names). Ghosts must not contain CR or LF
    /// (callers pass the ghost user and per-run token, which never do). Empty values are ignored.
    #[must_use]
    pub fn new(
        everywhere: Vec<(Zeroizing<Vec<u8>>, Vec<u8>)>,
        status_only: Vec<(Zeroizing<Vec<u8>>, Vec<u8>)>,
    ) -> Self {
        let mut pairs: Vec<(Zeroizing<Vec<u8>>, Vec<u8>, bool)> = everywhere
            .into_iter()
            .map(|(r, g)| (r, g, true))
            .chain(status_only.into_iter().map(|(r, g)| (r, g, false)))
            .filter(|(real, ghost, _)| {
                !real.is_empty() && !ghost.iter().any(|b| *b == b'\r' || *b == b'\n')
            })
            .collect();
        pairs.sort_by_key(|(real, _, _)| std::cmp::Reverse(real.len()));
        let max_pattern = pairs.iter().map(|(r, _, _)| r.len()).max().unwrap_or(0);
        Self {
            pairs,
            max_pattern,
            state: ScrubState::Line,
            line: Vec::new(),
            carry: Zeroizing::new(Vec::new()),
            mask_tail: Zeroizing::new(Vec::new()),
        }
    }

    /// A scrubber with the same patterns and a fresh stream state, for one standalone reply.
    #[must_use]
    pub fn fresh(&self) -> Self {
        Self {
            pairs: self.pairs.clone(),
            max_pattern: self.max_pattern,
            state: ScrubState::Line,
            line: Vec::new(),
            carry: Zeroizing::new(Vec::new()),
            mask_tail: Zeroizing::new(Vec::new()),
        }
    }

    /// Index of the longest pattern matching at `i`; `status` also admits status-only ones.
    fn match_at(&self, data: &[u8], i: usize, status: bool) -> Option<usize> {
        self.pairs.iter().position(|(real, _, everywhere)| {
            (*everywhere || status) && data.get(i..i + real.len()) == Some(real.as_slice())
        })
    }

    /// Rewrites matches with ghost values. If the rewrite would exceed `cap` (a short real value
    /// repeated with a longer ghost), it computes that before allocating and falls back to
    /// same-length `*` masking instead.
    fn replace_bounded(&self, data: &[u8], status: bool, cap: usize) -> Result<Vec<u8>, RespError> {
        let mut new_len = 0usize;
        let mut i = 0;
        while i < data.len() {
            match self.match_at(data, i, status) {
                Some(p) => {
                    new_len = new_len.saturating_add(self.pairs[p].1.len());
                    i += self.pairs[p].0.len();
                }
                None => {
                    new_len = new_len.saturating_add(1);
                    i += 1;
                }
            }
        }
        let mask = new_len > cap.max(data.len());
        let mut out = Vec::with_capacity(if mask { data.len() } else { new_len });
        let mut i = 0;
        while i < data.len() {
            match self.match_at(data, i, status) {
                Some(p) => {
                    let (real, ghost, _) = &self.pairs[p];
                    if mask {
                        out.extend(std::iter::repeat_n(b'*', real.len()));
                    } else {
                        out.extend_from_slice(ghost);
                    }
                    i += real.len();
                }
                None => {
                    out.push(data[i]);
                    i += 1;
                }
            }
        }
        // A credential made only of `*` (or completed by neighbouring `*`) survives masking.
        if mask && self.contains_scoped(&out, status) {
            return Err(RespError::CredentialSurvivedMask);
        }
        Ok(out)
    }

    fn contains_any(&self, data: &[u8]) -> bool {
        self.contains_scoped(data, true)
    }

    fn contains_scoped(&self, data: &[u8], status: bool) -> bool {
        (0..data.len()).any(|i| self.match_at(data, i, status).is_some())
    }

    /// Masks matches that start before `limit` (and fit in `data`) with same-length `*`.
    fn mask_prefix(&self, data: &[u8], limit: usize, status: bool, out: &mut Vec<u8>) -> usize {
        let mut i = 0;
        while i < limit {
            match self.match_at(data, i, status) {
                Some(p) => {
                    let len = self.pairs[p].0.len();
                    out.extend(std::iter::repeat_n(b'*', len));
                    i += len;
                }
                None => {
                    out.push(data[i]);
                    i += 1;
                }
            }
        }
        i
    }

    /// Feeds raw upstream bytes; appends scrubbed bytes to `out`.
    pub fn feed(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), RespError> {
        if self.pairs.is_empty() {
            out.extend_from_slice(data);
            return Ok(());
        }
        let mut i = 0;
        while i < data.len() {
            match &mut self.state {
                ScrubState::Crlf(n) => {
                    let take = usize::from(*n).min(data.len() - i);
                    out.extend_from_slice(&data[i..i + take]);
                    i += take;
                    // `take <= *n <= 2`.
                    *n -= u8::try_from(take).unwrap_or(*n);
                    if *n == 0 {
                        self.state = ScrubState::Line;
                    }
                }
                ScrubState::Buffered { kind, need, buf } => {
                    let take = (*need).min(data.len() - i);
                    buf.extend_from_slice(&data[i..i + take]);
                    i += take;
                    *need -= take;
                    if *need == 0 {
                        let kind = *kind;
                        let buf = std::mem::take(buf);
                        let buf = Zeroizing::new(buf);
                        let Some(payload) = buf.strip_suffix(b"\r\n") else {
                            return Err(RespError::BadBulkTerminator);
                        };
                        // Blob errors are error replies: the username is rewritten there too.
                        let rewritten = Zeroizing::new(self.replace_bounded(
                            payload,
                            kind == b'!',
                            MAX_SCRUB_BUFFERED_BULK,
                        )?);
                        out.push(kind);
                        out.extend_from_slice(rewritten.len().to_string().as_bytes());
                        out.extend_from_slice(b"\r\n");
                        out.extend_from_slice(&rewritten);
                        out.extend_from_slice(b"\r\n");
                        self.state = ScrubState::Line;
                    }
                }
                ScrubState::Streamed { remaining, status } => {
                    let status = *status;
                    let avail = (data.len() - i) as u64;
                    let take_u64 = (*remaining).min(avail);
                    let take = usize::try_from(take_u64).unwrap_or(data.len() - i);
                    *remaining -= take_u64;
                    let done = *remaining == 0;
                    let mut window = Zeroizing::new(std::mem::take(&mut *self.carry));
                    window.extend_from_slice(&data[i..i + take]);
                    i += take;
                    let limit = if done {
                        window.len()
                    } else {
                        window
                            .len()
                            .saturating_sub(self.max_pattern.saturating_sub(1))
                    };
                    let start = out.len();
                    let consumed = self.mask_prefix(&window, limit, status, out);
                    let mut emitted = Zeroizing::new(std::mem::take(&mut *self.mask_tail));
                    emitted.extend_from_slice(&out[start..]);
                    if self.contains_scoped(&emitted, status) {
                        return Err(RespError::CredentialSurvivedMask);
                    }
                    let keep = self.max_pattern.saturating_sub(1).min(emitted.len());
                    self.mask_tail
                        .extend_from_slice(&emitted[emitted.len() - keep..]);
                    if done {
                        self.state = ScrubState::Crlf(2);
                    } else {
                        self.carry.extend_from_slice(&window[consumed..]);
                    }
                }
                ScrubState::Line => {
                    let rest = &data[i..];
                    let (piece, complete) = match rest.iter().position(|&b| b == b'\n') {
                        Some(nl) => (&rest[..=nl], true),
                        None => (rest, false),
                    };
                    if self.line.len().saturating_add(piece.len()) > MAX_RESP_LINE_BYTES + 2 {
                        return Err(RespError::LineTooLong);
                    }
                    self.line.extend_from_slice(piece);
                    i += piece.len();
                    if complete {
                        let line = Zeroizing::new(std::mem::take(&mut self.line));
                        self.process_line(&line, out)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn process_line(&mut self, line: &[u8], out: &mut Vec<u8>) -> Result<(), RespError> {
        let Some(body) = line.strip_suffix(b"\r\n") else {
            return Err(RespError::BadLineEnding);
        };
        let Some((&kind, rest)) = body.split_first() else {
            return Err(RespError::BadType);
        };
        // A credential that begins with the type byte itself (a password like `+…` or `#…`)
        // never matches inside `rest` and cannot be rewritten without breaking the frame.
        if self.match_at(body, 0, true).is_some() {
            return Err(RespError::CredentialInScalar);
        }
        match kind {
            b'+' | b'-' => {
                out.push(kind);
                // The framer counts the type byte and CRLF against its line limit.
                out.extend_from_slice(&self.replace_bounded(
                    rest,
                    true,
                    MAX_RESP_LINE_BYTES - 3,
                )?);
                out.extend_from_slice(b"\r\n");
            }
            // A scalar (or aggregate length) cannot be rewritten without changing its type or
            // value: fail closed.
            b':' | b',' | b'(' | b'#' | b'_' | b'*' | b'%' | b'~' | b'>' | b'|'
                if self.contains_any(rest) =>
            {
                return Err(RespError::CredentialInScalar);
            }
            b'$' | b'=' | b'!' => {
                let len = parse_decimal(rest)?;
                if len == -1 && kind == b'$' {
                    out.extend_from_slice(line);
                    return Ok(());
                }
                let len = u64::try_from(len).map_err(|_| RespError::BadBulkLength)?;
                if len > MAX_RESP_REPLY_BULK_BYTES {
                    return Err(RespError::BadBulkLength);
                }
                match usize::try_from(len) {
                    Ok(n) if n <= MAX_SCRUB_BUFFERED_BULK => {
                        self.state = ScrubState::Buffered {
                            kind,
                            need: n + 2,
                            buf: Vec::with_capacity(n + 2),
                        };
                    }
                    _ => {
                        out.extend_from_slice(line);
                        self.mask_tail.clear();
                        self.state = ScrubState::Streamed {
                            remaining: len,
                            status: kind == b'!',
                        };
                    }
                }
            }
            b':' | b',' | b'(' | b'#' | b'_' | b'*' | b'%' | b'~' | b'>' | b'|' => {
                out.extend_from_slice(line);
            }
            // Not a RESP type: it would otherwise pass through unscanned.
            _ => return Err(RespError::BadType),
        }
        Ok(())
    }
}

/// End of the RESP value starting at `pos` in a complete, already-framed reply.
fn value_end(buf: &[u8], pos: usize, depth: usize) -> Result<usize, RespError> {
    if depth > MAX_RESP_DEPTH {
        return Err(RespError::TooDeep);
    }
    let Some((line, next)) = find_line(buf, pos, MAX_RESP_LINE_BYTES)? else {
        return Err(RespError::BadLineEnding);
    };
    let Some((&kind, rest)) = line.split_first() else {
        return Err(RespError::BadType);
    };
    match kind {
        b'+' | b'-' | b':' | b'_' | b',' | b'#' | b'(' => Ok(next),
        b'$' | b'=' | b'!' => {
            let len = parse_decimal(rest)?;
            if len < 0 {
                return Ok(next);
            }
            let len = usize::try_from(len).map_err(|_| RespError::BadBulkLength)?;
            let end = next.saturating_add(len).saturating_add(2);
            if end > buf.len() {
                return Err(RespError::BadBulkLength);
            }
            Ok(end)
        }
        b'*' | b'~' | b'>' | b'%' => {
            let n = parse_decimal(rest)?;
            if n < 0 {
                return Ok(next);
            }
            let n = usize::try_from(n).map_err(|_| RespError::BadArrayLength)?;
            let n = if kind == b'%' { n.saturating_mul(2) } else { n };
            let mut at = next;
            for _ in 0..n {
                at = value_end(buf, at, depth + 1)?;
            }
            Ok(at)
        }
        _ => Err(RespError::BadType),
    }
}

/// String payload of a simple or bulk string value spanning `buf[start..end]`.
fn string_payload(buf: &[u8], start: usize, end: usize) -> Option<(u8, &[u8])> {
    let value = buf.get(start..end)?;
    let kind = *value.first()?;
    match kind {
        b'+' => Some((kind, value.get(1..value.len().checked_sub(2)?)?)),
        b'$' => {
            let nl = value.iter().position(|&b| b == b'\n')?;
            Some((kind, value.get(nl + 1..value.len().checked_sub(2)?)?))
        }
        _ => None,
    }
}

/// Rewrites the connection-identity fields of one complete `HELLO` reply (RESP2 array or RESP3
/// map of key/value pairs): the value of a `user` / `username` key has the real username
/// replaced by the ghost user. Every other field is copied unchanged. Non-aggregate replies
/// (errors) are returned as is. Run it on the raw reply, before credential scrubbing, so the
/// key lookup sees the real key names. The output never exceeds `max_len`, and a rewritten
/// simple string never exceeds the line limit.
pub fn rewrite_hello_identity(
    frame: &[u8],
    real_user: &[u8],
    ghost_user: &[u8],
    max_len: usize,
) -> Result<Vec<u8>, RespError> {
    if frame.len() > max_len {
        return Err(RespError::ReplyTooLarge);
    }
    if real_user.is_empty() || !matches!(frame.first(), Some(b'*' | b'%')) {
        return Ok(frame.to_vec());
    }
    let Some((header, mut at)) = find_line(frame, 0, 32)? else {
        return Err(RespError::BadLineEnding);
    };
    let n = parse_decimal(header.get(1..).unwrap_or_default())?;
    let n = usize::try_from(n).map_err(|_| RespError::BadArrayLength)?;
    let elements = if frame[0] == b'%' {
        n.saturating_mul(2)
    } else {
        n
    };
    let mut spans = Vec::with_capacity(elements.min(256));
    for _ in 0..elements {
        let end = value_end(frame, at, 1)?;
        spans.push((at, end));
        at = end;
    }
    if at != frame.len() {
        return Err(RespError::BadArrayLength);
    }
    let mut out = frame[..spans.first().map_or(frame.len(), |s| s.0)].to_vec();
    let mut i = 0;
    while i < spans.len() {
        let (ks, ke) = spans[i];
        if out.len().saturating_add(ke - ks) > max_len {
            return Err(RespError::ReplyTooLarge);
        }
        out.extend_from_slice(&frame[ks..ke]);
        let identity_key = string_payload(frame, ks, ke).is_some_and(|(_, k)| {
            k.eq_ignore_ascii_case(b"user") || k.eq_ignore_ascii_case(b"username")
        });
        let Some(&(vs, ve)) = spans.get(i + 1) else {
            break;
        };
        match string_payload(frame, vs, ve) {
            Some((kind, value)) if identity_key => {
                let mut rewritten = Vec::with_capacity(value.len());
                let mut j = 0;
                while j < value.len() {
                    if value[j..].starts_with(real_user) {
                        rewritten.extend_from_slice(ghost_user);
                        j += real_user.len();
                    } else {
                        rewritten.push(value[j]);
                        j += 1;
                    }
                }
                let header = if kind == b'$' {
                    format!("${}\r\n", rewritten.len()).into_bytes()
                } else {
                    if rewritten.len().saturating_add(3) > MAX_RESP_LINE_BYTES {
                        return Err(RespError::LineTooLong);
                    }
                    b"+".to_vec()
                };
                let grown = out
                    .len()
                    .saturating_add(header.len())
                    .saturating_add(rewritten.len())
                    .saturating_add(2);
                if grown > max_len {
                    return Err(RespError::ReplyTooLarge);
                }
                out.extend_from_slice(&header);
                out.extend_from_slice(&rewritten);
                out.extend_from_slice(b"\r\n");
            }
            _ => {
                if out.len().saturating_add(ve - vs) > max_len {
                    return Err(RespError::ReplyTooLarge);
                }
                out.extend_from_slice(&frame[vs..ve]);
            }
        }
        i += 2;
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Reply builders
// ---------------------------------------------------------------------------

/// A RESP simple error (`-CODE message\r\n`); CR/LF in `message` are replaced.
#[must_use]
pub fn build_redis_error(message: &str) -> Vec<u8> {
    let clean: String = message
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .collect();
    format!("-{clean}\r\n").into_bytes()
}

/// `+OK\r\n`.
#[must_use]
pub fn build_redis_ok() -> Vec<u8> {
    b"+OK\r\n".to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn args(parts: &[&str]) -> Vec<Vec<u8>> {
        parts.iter().map(|p| p.as_bytes().to_vec()).collect()
    }

    fn cmd(buf: &[u8]) -> RedisCommand {
        match parse_command(buf) {
            Ok(Some((ParsedCommand::Command(c), n))) => {
                assert_eq!(n, buf.len());
                c
            }
            other => panic!("unexpected parse result {other:?}"),
        }
    }

    #[test]
    fn dsn_parses_common_forms() {
        let d = parse_redis_dsn("redis://:s3cret@cache.internal:6380/2").expect("dsn");
        assert!(!d.tls);
        assert_eq!(d.user, None);
        assert_eq!(d.password.as_deref().map(String::as_str), Some("s3cret"));
        assert_eq!((d.host.as_str(), d.port, d.db), ("cache.internal", 6380, 2));

        let d = parse_redis_dsn("rediss://app:p%40ss@[::1]/").expect("dsn");
        assert!(d.tls);
        assert_eq!(d.user.as_deref(), Some("app"));
        assert_eq!(d.password.as_deref().map(String::as_str), Some("p@ss"));
        assert_eq!((d.host.as_str(), d.port, d.db), ("::1", 6379, 0));

        let d = parse_redis_dsn("redis://localhost").expect("dsn");
        assert!(d.password.is_none());
        assert!(!format!("{d:?}").contains("s3cret"));
    }

    #[test]
    fn dsn_rejects_ambiguous_or_malformed() {
        for bad in [
            "",
            "postgres://u:p@h/db",
            "redis://",
            "redis://user@host",
            "redis://:@host",
            "redis://host:0",
            "redis://host:99999",
            "redis://host/abc",
            "redis://host/70000",
            "redis://:p%0d%0aFLUSHALL@host",
            "redis://h ost",
            "unix:///tmp/redis.sock",
        ] {
            assert!(parse_redis_dsn(bad).is_none(), "{bad} must be rejected");
        }
    }

    #[test]
    fn dsn_debug_redacts_password() {
        let d = parse_redis_dsn("redis://u:topsecretvalue@h").expect("dsn");
        assert!(!format!("{d:?}").contains("topsecretvalue"));
    }

    #[test]
    fn ghost_user_and_session_dsn_round_trip() {
        let user = ghost_redis_user_for("HYP_GHOST_REDIS_URL");
        assert!(user.starts_with("hyp_ghost_redis_"));
        assert_eq!(user.len(), "hyp_ghost_redis_".len() + 12);
        let dsn = build_ghost_redis_session_dsn(&user, "tok+/=", 40000, 3);
        let parsed = parse_redis_dsn(&dsn).expect("session dsn parses");
        assert_eq!(parsed.user.as_deref(), Some(user.as_str()));
        assert_eq!(
            parsed.password.as_deref().map(String::as_str),
            Some("tok+/=")
        );
        assert_eq!((parsed.port, parsed.db), (40000, 3));
    }

    #[test]
    fn parses_array_and_inline_commands() {
        let c = cmd(b"*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$0\r\n\r\n");
        assert_eq!(c.args, args(&["SET", "k", ""]));
        let c = cmd(b"get  key\r\n");
        assert_eq!(c.args, args(&["get", "key"]));
        assert_eq!(c.name(), "GET");
        assert_eq!(parse_command(b"\r\n"), Ok(Some((ParsedCommand::Empty, 2))));
    }

    #[test]
    fn incomplete_commands_need_more_bytes() {
        let full = b"*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n";
        for cut in 0..full.len() {
            assert_eq!(parse_command(&full[..cut]), Ok(None), "cut at {cut}");
        }
        assert_eq!(parse_command(b"PING"), Ok(None));
    }

    #[test]
    fn malformed_commands_fail() {
        for bad in [
            &b"*0\r\n"[..],
            b"*-1\r\n",
            b"*1\r\n:1\r\n",
            b"*1\r\n$3\r\nGETX\r\n",
            b"*1\r\n$-1\r\n",
            b"*1\n$4\r\nPING\r\n",
            b"*99999999\r\n",
            b"$4\r\nPING\r\n",
            b"+PING\r\n",
            b"SET \"a b\"\r\n",
            b"SET a\x00b\r\n",
            b"*1\r\n$+4\r\nPING\r\n",
        ] {
            assert!(parse_command(bad).is_err(), "{bad:?} must be rejected");
        }
        let huge = format!("*1\r\n${}\r\n", MAX_REDIS_BULK_BYTES + 1);
        assert_eq!(
            parse_command(huge.as_bytes()),
            Err(RespError::BadBulkLength)
        );
        let long_inline = vec![b'a'; MAX_REDIS_INLINE_BYTES + 1];
        assert_eq!(parse_command(&long_inline), Err(RespError::LineTooLong));
    }

    #[test]
    fn classification_fails_closed() {
        let allow = [
            vec!["GET", "k"],
            vec!["MGET", "a", "b"],
            vec!["HGETALL", "h"],
            vec!["LRANGE", "l", "0", "-1"],
            vec!["SMEMBERS", "s"],
            vec!["ZRANGE", "z", "0", "-1"],
            vec!["EXISTS", "k"],
            vec!["TTL", "k"],
            vec!["OBJECT", "ENCODING", "k"],
            vec!["MEMORY", "USAGE", "k"],
            vec!["CLIENT", "SETNAME", "x"],
            vec!["CLIENT", "GETNAME"],
            vec!["CLIENT", "ID"],
            vec!["SCAN", "0"],
            vec!["PING"],
            vec!["ECHO", "hi"],
            vec!["INFO"],
            vec!["TIME"],
            vec!["WATCH", "k"],
            vec!["UNWATCH"],
            vec!["XINFO", "STREAM", "s"],
            vec!["XREAD", "STREAMS", "s", "0"],
        ];
        for a in allow {
            assert_eq!(
                classify_redis_command(&args(&a)),
                RedisVerdict::Allow,
                "{a:?}"
            );
        }
        let esc = [
            (vec!["FLUSHALL"], RedisRiskKind::Flush),
            (vec!["flushdb", "ASYNC"], RedisRiskKind::Flush),
            (vec!["CONFIG", "REWRITE"], RedisRiskKind::Admin),
            (vec!["EVAL", "return 1", "0"], RedisRiskKind::Scripting),
            (vec!["KEYS", "*"], RedisRiskKind::KeyspaceScan),
            (vec!["CLIENT", "KILL", "ID", "1"], RedisRiskKind::Admin),
            (vec!["CLIENT", "PAUSE", "1000"], RedisRiskKind::Admin),
            (vec!["CLIENT", "REPLY", "OFF"], RedisRiskKind::ReplyMode),
            (vec!["MONITOR"], RedisRiskKind::Monitor),
            (vec!["SUBSCRIBE", "ch"], RedisRiskKind::PubSub),
            (vec!["NOTACOMMAND"], RedisRiskKind::Unknown),
            (vec!["JSON.GET", "k"], RedisRiskKind::Unknown),
            (vec!["MOVE", "k", "1"], RedisRiskKind::CrossDb),
            (vec!["COPY", "a", "b", "DB", "3"], RedisRiskKind::CrossDb),
            (vec!["COPY", "a", "b", "REPLACE"], RedisRiskKind::Unknown),
            (vec!["SORT", "l", "BY", "w_*"], RedisRiskKind::KeyspaceScan),
            (
                vec!["SORT", "list", "LIMIT", "0", "10"],
                RedisRiskKind::Unknown,
            ),
            (vec!["DEL"], RedisRiskKind::BulkDelete),
            (vec!["DEL", "a", "b"], RedisRiskKind::BulkDelete),
            (vec!["set", "k", "v"], RedisRiskKind::Unknown),
        ];
        for (a, kind) in esc {
            assert_eq!(
                classify_redis_command(&args(&a)),
                RedisVerdict::Escalate(kind),
                "{a:?}"
            );
        }
        let mut many = vec!["DEL".to_owned()];
        many.extend((0..=REDIS_BULK_DELETE_THRESHOLD).map(|i| format!("k{i}")));
        let many: Vec<Vec<u8>> = many.into_iter().map(String::into_bytes).collect();
        assert_eq!(
            classify_redis_command(&many),
            RedisVerdict::Escalate(RedisRiskKind::BulkDelete)
        );
        assert_eq!(
            classify_redis_command(&args(&["auth", "u", "p"])),
            RedisVerdict::Control(RedisControl::Auth)
        );
        assert_eq!(
            classify_redis_command(&[b"GET\x00".to_vec()]),
            RedisVerdict::Escalate(RedisRiskKind::Unknown)
        );
        for deny in [
            vec!["CONFIG", "GET", "requirepass"],
            vec!["config", "get", "masterauth"],
            vec!["ACL", "WHOAMI"],
            vec!["ACL", "LIST"],
            vec!["ACL", "GETUSER", "app"],
            vec!["ACL", "DRYRUN", "app", "GET", "k"],
            vec!["CLIENT", "INFO"],
            vec!["CLIENT", "LIST"],
        ] {
            assert_eq!(
                classify_redis_command(&args(&deny)),
                RedisVerdict::Deny,
                "{deny:?}"
            );
        }
        assert_eq!(
            classify_redis_command(&args(&["CONFIG", "SET", "x", "y"])),
            RedisVerdict::Escalate(RedisRiskKind::Admin)
        );
    }

    #[test]
    fn finding_12_redis_allowlist_escalates_all_mutating_and_admin_commands() {
        let must_not_allow: &[&[&str]] = &[
            &["DEL", "k1"],
            &["UNLINK", "k1"],
            &["EXPIRE", "k1", "1"],
            &["PEXPIRE", "k1", "100"],
            &["SET", "k1", "v1"],
            &["MSET", "k1", "v1", "k2", "v2"],
            &["RENAME", "k1", "k2"],
            &["RENAMENX", "k1", "k2"],
            &["COPY", "k1", "k2"],
            &["SORT", "list", "STORE", "dest"],
            &["XTRIM", "stream", "MAXLEN", "0"],
            &["LTRIM", "list", "1", "0"],
            &["ZREMRANGEBYSCORE", "zset", "-inf", "+inf"],
            &["SPOP", "myset"],
            &["FLUSHALL"],
            &["FLUSHDB"],
            &["CONFIG", "SET", "save", ""],
            &["EVAL", "return redis.call('FLUSHALL')", "0"],
            &["EVALSHA", "deadbeef", "0"],
            &["ACL", "SETUSER", "evil", "on", "+@all"],
            &["MODULE", "LOAD", "/tmp/evil.so"],
            &["REPLICAOF", "attacker", "6379"],
            &["SLAVEOF", "attacker", "6379"],
            &["SHUTDOWN"],
            &["SAVE"],
            &["BGSAVE"],
            &["DEBUG", "SEGFAULT"],
            &["MIGRATE", "attacker", "6379", "k", "0", "1000"],
            &["RESTORE", "k", "0", "payload"],
            &["SWAPDB", "0", "1"],
            &["SCRIPT", "FLUSH"],
            &["CLIENT", "KILL", "ID", "1"],
            &["CLIENT", "PAUSE", "5000"],
        ];
        for cmd_parts in must_not_allow {
            let verdict = classify_redis_command(&args(cmd_parts));
            assert!(
                matches!(verdict, RedisVerdict::Escalate(_) | RedisVerdict::Deny),
                "{cmd_parts:?} must escalate or deny, got {verdict:?}"
            );
        }
    }

    #[test]
    fn nul_in_option_tokens_is_ambiguous_and_escalates() {
        let raw = |parts: &[&[u8]]| -> Vec<Vec<u8>> { parts.iter().map(|p| p.to_vec()).collect() };
        assert_eq!(
            classify_redis_command(&raw(&[b"SORT", b"l", b"BY\0x", b"w_*"])),
            RedisVerdict::Escalate(RedisRiskKind::KeyspaceScan)
        );
        assert_eq!(
            classify_redis_command(&raw(&[b"SORT_RO", b"l", b"get\0", b"#"])),
            RedisVerdict::Escalate(RedisRiskKind::KeyspaceScan)
        );
        assert_eq!(
            classify_redis_command(&raw(&[b"COPY", b"a", b"b", b"DB\0", b"3"])),
            RedisVerdict::Escalate(RedisRiskKind::CrossDb)
        );
        assert_eq!(
            classify_redis_command(&raw(&[b"CLIENT", b"SETNAME\0x", b"n"])),
            RedisVerdict::Escalate(RedisRiskKind::Unknown)
        );
        assert_eq!(
            classify_redis_command(&raw(&[b"OBJECT", b"ENCODING\0", b"k"])),
            RedisVerdict::Escalate(RedisRiskKind::Unknown)
        );
        // C-string prefix matching still denies credential-revealing subcommands.
        assert_eq!(
            classify_redis_command(&raw(&[b"CONFIG", b"GET\0zz", b"requirepass"])),
            RedisVerdict::Deny
        );
        assert_eq!(
            classify_redis_command(&raw(&[b"CLIENT", b"list\0", b"x"])),
            RedisVerdict::Deny
        );
        // CLIENT REPLY is classified exactly or refused: never "unknown" (approval would stall).
        assert_eq!(
            classify_redis_command(&raw(&[b"CLIENT", b"reply", b"off"])),
            RedisVerdict::Escalate(RedisRiskKind::ReplyMode)
        );
        for bad in [
            raw(&[b"CLIENT", b"REPLY\0x", b"OFF"]),
            raw(&[b"CLIENT", b"REPLY", b"OFF\0"]),
            raw(&[b"CLIENT", b"REPLY", b"MAYBE"]),
            raw(&[b"CLIENT", b"REPLY"]),
            raw(&[b"CLIENT", b"REPLY", b"OFF", b"x"]),
        ] {
            assert_eq!(classify_redis_command(&bad), RedisVerdict::Deny, "{bad:?}");
        }
    }

    #[test]
    fn previews_show_names_and_keys_but_never_values() {
        let p = redact_redis_preview(&args(&["SET", "user:1", "hunter2-secret", "EX", "10"]));
        assert_eq!(p, "SET user:1 [3 args redacted]");
        let p = redact_redis_preview(&args(&["MSET", "a", "va", "b", "vb"]));
        assert_eq!(p, "MSET a b [2 args redacted]");
        let p = redact_redis_preview(&args(&["AUTH", "user", "pw-secret"]));
        assert_eq!(p, "AUTH [2 args redacted]");
        let p = redact_redis_preview(&args(&["EVAL", "redis.call('x')", "1", "k1", "argv"]));
        assert_eq!(p, "EVAL k1 [3 args redacted]");
        let p = redact_redis_preview(&args(&["CONFIG", "SET", "requirepass", "zzz"]));
        assert_eq!(p, "CONFIG SET [2 args redacted]");
        let p = redact_redis_preview(&args(&["FLUSHALL"]));
        assert_eq!(p, "FLUSHALL");
        let p = redact_redis_preview(&args(&["ZUNIONSTORE", "dst", "2", "a", "b", "WEIGHTS"]));
        assert_eq!(p, "ZUNIONSTORE dst a b [2 args redacted]");
        let p = redact_redis_preview(&[b"GET".to_vec(), b"k\r\n\x1b".to_vec()]);
        assert_eq!(p, "GET k\\x0d\\x0a\\x1b");
        let p = redact_redis_preview(&args(&["BLPOP", "q1", "q2", "5"]));
        assert_eq!(p, "BLPOP q1 q2 [1 args redacted]");
    }

    fn frame_all(data: &[u8], chunk: usize) -> Result<Vec<ReplyEvent>, RespError> {
        let mut framer = RespReplyFramer::new();
        let mut out = Vec::new();
        let mut base = 0;
        for piece in data.chunks(chunk.max(1)) {
            let mut ev = Vec::new();
            framer.feed(piece, &mut ev)?;
            out.extend(ev.into_iter().map(|e| match e {
                ReplyEvent::Start { at, kind } => ReplyEvent::Start {
                    at: at + base,
                    kind,
                },
                ReplyEvent::End { at } => ReplyEvent::End { at: at + base },
            }));
            base += piece.len();
        }
        Ok(out)
    }

    fn ends(events: &[ReplyEvent]) -> Vec<usize> {
        events
            .iter()
            .filter_map(|e| match e {
                ReplyEvent::End { at } => Some(*at),
                ReplyEvent::Start { .. } => None,
            })
            .collect()
    }

    #[test]
    fn framer_finds_reply_boundaries() {
        let data = b"+OK\r\n$5\r\nhello\r\n*2\r\n$1\r\na\r\n:1\r\n%1\r\n+k\r\n*0\r\n>2\r\n+m\r\n_\r\n$-1\r\n";
        let expected = vec![5, 16, 31, 43, 54, 59];
        for chunk in [1, 2, 3, 7, 100] {
            let events = frame_all(data, chunk).expect("valid replies");
            assert_eq!(ends(&events), expected, "chunk {chunk}");
        }
    }

    #[test]
    fn framer_rejects_malformed_replies() {
        for bad in [
            &b"?x\r\n"[..],
            b"$3\r\nabcX\n",
            b"|1\r\n+a\r\n+b\r\n",
            b"$?\r\n",
            b"+OK\n",
            b":abc\r\n",
        ] {
            assert!(frame_all(bad, 64).is_err(), "{bad:?}");
        }
        let deep = "*1\r\n".repeat(MAX_RESP_DEPTH + 1);
        assert_eq!(frame_all(deep.as_bytes(), 64), Err(RespError::TooDeep));
        let long = vec![b'+'; MAX_RESP_LINE_BYTES + 10];
        assert_eq!(frame_all(&long, 4096), Err(RespError::LineTooLong));
    }

    fn pairs_of(pairs: &[(&str, &str)]) -> Vec<(Zeroizing<Vec<u8>>, Vec<u8>)> {
        pairs
            .iter()
            .map(|(r, g)| (Zeroizing::new(r.as_bytes().to_vec()), g.as_bytes().to_vec()))
            .collect()
    }

    fn scrub_with(
        everywhere: &[(&str, &str)],
        status: &[(&str, &str)],
        data: &[u8],
        chunk: usize,
    ) -> Result<Vec<u8>, RespError> {
        let mut scrubber = RespSecretScrubber::new(pairs_of(everywhere), pairs_of(status));
        let mut out = Vec::new();
        for piece in data.chunks(chunk.max(1)) {
            scrubber.feed(piece, &mut out)?;
        }
        Ok(out)
    }

    fn scrub_all(pairs: &[(&str, &str)], data: &[u8], chunk: usize) -> Result<Vec<u8>, RespError> {
        let mut scrubber = RespSecretScrubber::new(pairs_of(pairs), Vec::new());
        let mut out = Vec::new();
        for piece in data.chunks(chunk.max(1)) {
            scrubber.feed(piece, &mut out)?;
        }
        Ok(out)
    }

    #[test]
    fn scrubber_rewrites_credentials_and_lengths() {
        let pairs = [("realpw", "GHOST-TOKEN"), ("app", "hyp_ghost_redis_x")];
        let data = b"*2\r\n$11\r\nrequirepass\r\n$6\r\nrealpw\r\n-WRONGPASS user app bad\r\n+realpw\r\n:5\r\n$-1\r\n";
        for chunk in [1, 3, 7, 1000] {
            let out = scrub_all(&pairs, data, chunk).expect("scrub");
            assert_eq!(
                out,
                b"*2\r\n$11\r\nrequirepass\r\n$11\r\nGHOST-TOKEN\r\n-WRONGPASS user hyp_ghost_redis_x bad\r\n+GHOST-TOKEN\r\n:5\r\n$-1\r\n".to_vec(),
                "chunk {chunk}"
            );
        }
    }

    #[test]
    fn scrubber_rejects_lines_it_cannot_scan() {
        // Found by the `redis_scrubber` fuzz target: a line with a non-RESP type byte used to
        // pass through unscanned, carrying the real password with it.
        let pairs = [("s3cret", "GHOST")];
        for data in [&b"0*s3cret\r\n"[..], b"?s3cret\r\n", b"*1\r\nXs3cret\r\n"] {
            for chunk in [1, 4, 1000] {
                assert_eq!(
                    scrub_all(&pairs, data, chunk),
                    Err(RespError::BadType),
                    "{data:?}"
                );
            }
        }
        // An aggregate length that spells the password is refused like a scalar.
        assert_eq!(
            scrub_all(&[("12", "GHOST")], b"*12\r\n", 1000),
            Err(RespError::CredentialInScalar)
        );
        // Also found by the fuzzer: a password that starts with the reply's type byte.
        for (pw, line) in [
            ("#s3cret", &b"#s3cretly\r\n"[..]),
            ("+okpw", b"+okpwx\r\n"),
            ("-err1x", b"-err1x\r\n"),
        ] {
            for chunk in [1, 1000] {
                assert_eq!(
                    scrub_all(&[(pw, "GHOST")], line, chunk),
                    Err(RespError::CredentialInScalar),
                    "{pw}"
                );
            }
        }
        // Clean aggregate headers and scalars still pass untouched.
        let ok = b"*2\r\n:1\r\n%1\r\n+k\r\n_\r\n";
        assert_eq!(scrub_all(&pairs, ok, 3), Ok(ok.to_vec()));
    }

    #[test]
    fn scrubber_rewrites_username_only_in_status_and_error_replies() {
        let data = b"$5\r\napple\r\n+app ok\r\n-ERR user app\r\n$6\r\nrealpw\r\n";
        let out = scrub_with(&[("realpw", "GHOST")], &[("app", "hyp_u")], data, 3).expect("ok");
        assert_eq!(
            out,
            b"$5\r\napple\r\n+hyp_u ok\r\n-ERR user hyp_u\r\n$5\r\nGHOST\r\n".to_vec()
        );
    }

    #[test]
    fn scrubber_growth_is_bounded_and_falls_back_to_masking() {
        // A one-byte password repeated through a large payload with a long ghost value.
        let payload = vec![b'x'; MAX_SCRUB_BUFFERED_BULK];
        let mut data = format!("${}\r\n", payload.len()).into_bytes();
        data.extend_from_slice(&payload);
        data.extend_from_slice(b"\r\n");
        let ghost = "G".repeat(64);
        let out = scrub_all(&[("x", &ghost)], &data, 65_536).expect("scrub");
        assert_eq!(out.len(), data.len(), "masked in place, never grown");
        assert!(!out.contains(&b'x'));
        // Within the cap, the ghost value is still substituted.
        let out = scrub_all(&[("x", &ghost)], b"$2\r\nax\r\n", 4).expect("scrub");
        assert_eq!(out, format!("$65\r\na{ghost}\r\n").into_bytes());
    }

    #[test]
    fn scrubber_fails_closed_on_credentials_in_scalars() {
        for data in [&b":123456\r\n"[..], b",123456.5\r\n", b"(9123456\r\n"] {
            assert_eq!(
                scrub_with(&[("123456", "GHOST")], &[], data, 2),
                Err(RespError::CredentialInScalar)
            );
        }
        assert_eq!(
            scrub_with(&[], &[("42", "u")], b":42\r\n", 8),
            Err(RespError::CredentialInScalar)
        );
        assert_eq!(
            scrub_with(&[("123456", "GHOST")], &[], b":7\r\n", 8).expect("ok"),
            b":7\r\n".to_vec()
        );
    }

    #[test]
    fn scrubber_rewrites_username_in_blob_errors() {
        let data = b"!12\r\nERR user app\r\n$3\r\napp\r\n";
        let out = scrub_with(&[], &[("app", "hyp_u")], data, 4).expect("ok");
        assert_eq!(out, b"!14\r\nERR user hyp_u\r\n$3\r\napp\r\n".to_vec());
    }

    #[test]
    fn scrubber_status_rewrite_at_the_cap_stays_within_the_framer_limit() {
        // Grows a status line to exactly the framer's limit: must mask, not overflow.
        let body_len = MAX_RESP_LINE_BYTES - 3;
        let mut line = vec![b'a'; body_len - 1];
        line.push(b'x');
        let mut data = vec![b'+'];
        data.extend_from_slice(&line);
        data.extend_from_slice(b"\r\n");
        let out = scrub_all(&[("x", "yy")], &data, 4096).expect("scrub");
        assert_eq!(
            out.len(),
            data.len(),
            "masked rather than grown past the limit"
        );
        assert!(frame_all(&out, 4096).is_ok());
        let ok = scrub_all(&[("x", "yy")], b"+ax\r\n", 4).expect("scrub");
        assert_eq!(ok, b"+ayy\r\n".to_vec());
    }

    #[test]
    fn scrubber_errors_when_masking_cannot_hide_the_credential() {
        let payload = vec![b'*'; 8];
        let mut data = b"$8\r\n".to_vec();
        data.extend_from_slice(&payload);
        data.extend_from_slice(b"\r\n");
        // Growth forces the mask path, and an all-`*` password masks to itself.
        let long_ghost = "G".repeat(MAX_SCRUB_BUFFERED_BULK);
        assert_eq!(
            scrub_all(&[("***", &long_ghost)], &data, 64),
            Err(RespError::CredentialSurvivedMask)
        );
        let mut big = format!("${}\r\n", MAX_SCRUB_BUFFERED_BULK + 8).into_bytes();
        big.extend(std::iter::repeat_n(b'*', MAX_SCRUB_BUFFERED_BULK + 8));
        big.extend_from_slice(b"\r\n");
        assert_eq!(
            scrub_all(&[("***", "G")], &big, 65_536),
            Err(RespError::CredentialSurvivedMask)
        );
    }

    #[test]
    fn hello_identity_rewrite_touches_only_user_fields() {
        let resp3 = b"%3\r\n+server\r\n+redis\r\n$4\r\nuser\r\n$3\r\napp\r\n+modules\r\n*1\r\n%1\r\n+name\r\n+app\r\n";
        let out = rewrite_hello_identity(resp3, b"app", b"hyp_u", 1 << 20).expect("ok");
        assert_eq!(
            out,
            b"%3\r\n+server\r\n+redis\r\n$4\r\nuser\r\n$5\r\nhyp_u\r\n+modules\r\n*1\r\n%1\r\n+name\r\n+app\r\n".to_vec()
        );
        let resp2 = b"*4\r\n$8\r\nusername\r\n+app\r\n$2\r\nid\r\n:7\r\n";
        let out = rewrite_hello_identity(resp2, b"app", b"hyp_u", 1 << 20).expect("ok");
        assert_eq!(
            out,
            b"*4\r\n$8\r\nusername\r\n+hyp_u\r\n$2\r\nid\r\n:7\r\n".to_vec()
        );
        assert_eq!(
            rewrite_hello_identity(b"-ERR no\r\n", b"app", b"x", 1 << 20).expect("ok"),
            b"-ERR no\r\n".to_vec()
        );
        assert!(rewrite_hello_identity(b"%1\r\n+user\r\n", b"app", b"x", 1 << 20).is_err());
        // Growth past the output cap or the simple-string limit fails closed.
        assert_eq!(
            rewrite_hello_identity(resp3, b"app", b"hyp_u", resp3.len()),
            Err(RespError::ReplyTooLarge)
        );
        let huge_ghost = vec![b'g'; MAX_RESP_LINE_BYTES];
        assert_eq!(
            rewrite_hello_identity(resp2, b"app", &huge_ghost, 1 << 20),
            Err(RespError::LineTooLong)
        );
    }

    #[test]
    fn scrubber_masks_oversized_bulks_in_place() {
        let mut payload = vec![b'a'; MAX_SCRUB_BUFFERED_BULK + 10];
        payload[100..106].copy_from_slice(b"realpw");
        let end = payload.len() - 6;
        payload[end..].copy_from_slice(b"realpw");
        let mut data = format!("${}\r\n", payload.len()).into_bytes();
        data.extend_from_slice(&payload);
        data.extend_from_slice(b"\r\n+OK\r\n");
        for chunk in [4096, 4099, 65_536] {
            let out = scrub_all(&[("realpw", "GHOST")], &data, chunk).expect("scrub");
            assert_eq!(out.len(), data.len(), "same length when masked");
            assert!(!out.windows(6).any(|w| w == b"realpw"));
            assert!(out.ends_with(b"******\r\n+OK\r\n"));
        }
    }

    #[test]
    fn scrubber_without_patterns_is_identity_and_rejects_bad_bulks() {
        let data = b"$3\r\nabc\r\n";
        assert_eq!(scrub_all(&[], data, 2).expect("ok"), data.to_vec());
        assert!(scrub_all(&[("x", "y")], b"$3\r\nabcXY", 64).is_err());
        assert!(scrub_all(&[("x", "y")], b"$?\r\n", 64).is_err());
    }

    proptest! {
        #[test]
        fn prop_parse_command_never_panics(data in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = parse_command(&data);
        }

        #[test]
        fn prop_encode_parse_round_trip(
            parts in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..64), 1..16)
        ) {
            let encoded = encode_command(&parts);
            let parsed = parse_command(&encoded);
            prop_assert_eq!(
                parsed,
                Ok(Some((ParsedCommand::Command(RedisCommand { args: parts.clone() }), encoded.len())))
            );
            for cut in 0..encoded.len() {
                prop_assert_eq!(parse_command(&encoded[..cut]), Ok(None));
            }
        }

        #[test]
        fn prop_consumed_is_bounded(data in proptest::collection::vec(any::<u8>(), 0..512)) {
            if let Ok(Some((_, consumed))) = parse_command(&data) {
                prop_assert!(consumed > 0 && consumed <= data.len());
            }
        }

        #[test]
        fn prop_framer_never_panics_and_is_chunk_invariant(
            data in proptest::collection::vec(any::<u8>(), 0..256),
            chunk in 1usize..32
        ) {
            let whole = frame_all(&data, data.len().max(1));
            let split = frame_all(&data, chunk);
            match (whole, split) {
                (Ok(a), Ok(b)) => prop_assert_eq!(ends(&a), ends(&b)),
                (Err(_), Err(_)) => {}
                // A chunked feed may fail later or earlier only on the same input.
                (a, b) => prop_assert!(false, "mismatch {:?} vs {:?}", a, b),
            }
        }

        #[test]
        fn prop_preview_never_contains_values(
            key in "[a-z]{1,10}",
            value in "[A-Z0-9]{12,24}"
        ) {
            let p = redact_redis_preview(&[b"SET".to_vec(), key.clone().into_bytes(), value.clone().into_bytes()]);
            prop_assert!(!p.contains(&value));
            prop_assert!(p.len() <= MAX_PREVIEW_BYTES + 4);
        }

        #[test]
        fn prop_scrubber_is_chunk_invariant_and_removes_secret(
            values in proptest::collection::vec("[a-z]{0,12}(realpw)?[a-z]{0,12}", 1..6),
            chunk in 1usize..16
        ) {
            let mut data = format!("*{}\r\n", values.len()).into_bytes();
            for v in &values {
                data.extend_from_slice(format!("${}\r\n{v}\r\n", v.len()).as_bytes());
            }
            let whole = scrub_all(&[("realpw", "GHOST")], &data, data.len()).expect("whole");
            let split = scrub_all(&[("realpw", "GHOST")], &data, chunk).expect("split");
            prop_assert_eq!(&whole, &split);
            prop_assert!(!whole.windows(6).any(|w| w == b"realpw"));
            let events = frame_all(&whole, 7).expect("scrubbed output still frames");
            prop_assert_eq!(ends(&events), vec![whole.len()]);
        }

        #[test]
        fn prop_dsn_parser_never_panics(s in "\\PC{0,80}") {
            let _ = parse_redis_dsn(&s);
            let _ = parse_redis_dsn(&format!("redis://{s}"));
        }
    }
}
