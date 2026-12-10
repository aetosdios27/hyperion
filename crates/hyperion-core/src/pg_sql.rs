use std::fmt;

use thiserror::Error;
use zeroize::Zeroizing;

use crate::ghost::GHOST_PLACEHOLDER_PREFIX;

/// Default loopback port for the Hyperion Ghost Postgres listener.
pub const DEFAULT_PG_PROXY_PORT: u16 = 15432;

/// Fixed username used in Ghost Postgres DSNs presented to child agents.
pub const GHOST_PG_USER: &str = "hyp_ghost";

/// PostgreSQL v3 SSLRequest protocol code (`80877103`).
pub const PG_SSL_REQUEST_CODE: u32 = 0x04d2_162f;

/// PostgreSQL v3.0 StartupMessage protocol version (`196608`).
pub const PG_PROTOCOL_V3: u32 = 0x0003_0000;

/// PostgreSQL CancelRequest protocol code (`80877102`).
pub const PG_CANCEL_REQUEST_CODE: u32 = 0x04d2_162e;

/// Maximum accepted size of a PostgreSQL startup packet (64 KiB).
pub const MAX_PG_STARTUP_BYTES: usize = 64 * 1024;

/// Maximum accepted size of a single PostgreSQL wire frame (16 MiB).
pub const MAX_PG_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Parsed PostgreSQL connection DSN.
///
/// `password` is wrapped in [`Zeroizing`] so decrypted credentials are wiped on drop, and the
/// custom [`fmt::Debug`] implementation always redacts both `password` and `query` so real
/// upstream credentials can never leak into logs or error reports.
#[derive(Clone, PartialEq, Eq)]
pub struct PgDsn {
    pub scheme: String,
    pub user: String,
    pub password: Zeroizing<String>,
    pub host: String,
    pub port: u16,
    pub database: String,
    pub sslmode: Option<String>,
    pub query: Option<String>,
}

impl PgDsn {
    /// The database libpq actually connects to: the DSN's, or the user name when it has none.
    #[must_use]
    pub fn effective_database(&self) -> &str {
        if self.database.is_empty() {
            &self.user
        } else {
            &self.database
        }
    }
}

impl fmt::Debug for PgDsn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgDsn")
            .field("scheme", &self.scheme)
            .field("user", &self.user)
            .field("password", &"[REDACTED]")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("database", &self.database)
            .field("sslmode", &self.sslmode)
            .field("query", &self.query.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Parses a `postgres://` or `postgresql://` DSN into its structured components.
///
/// Accepts case-insensitive schemes, optional `user[:password]@` with `%XX` percent-decoding,
/// IPv4/hostname or bracketed IPv6 `[::1]` hosts with optional `:port` (defaulting to `5432`),
/// optional `/database`, and optional `?query` (extracting `sslmode`).
pub fn parse_postgres_dsn(url: &str) -> Option<PgDsn> {
    if url.is_empty() || url.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return None;
    }

    let (raw_scheme, rest) = url.split_once("://")?;
    if !raw_scheme.eq_ignore_ascii_case("postgres")
        && !raw_scheme.eq_ignore_ascii_case("postgresql")
    {
        return None;
    }
    let scheme = raw_scheme.to_ascii_lowercase();

    // Split authority from path/query at the first `/` or `?`.
    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let after_authority = &rest[authority_end..];

    let (raw_db, raw_query) = if let Some(after_slash) = after_authority.strip_prefix('/') {
        match after_slash.split_once('?') {
            Some((db, q)) => (db, Some(q)),
            None => (after_slash, None),
        }
    } else if let Some(q) = after_authority.strip_prefix('?') {
        ("", Some(q))
    } else {
        ("", None)
    };

    // Strip any URL fragment from the end of path or query.
    let raw_db = raw_db.split('#').next().unwrap_or(raw_db);
    let raw_query = raw_query.map(|q| q.split('#').next().unwrap_or(q));

    let (user, password, hostport) = match authority.rsplit_once('@') {
        Some((userinfo, hp)) => match userinfo.split_once(':') {
            Some((u, p)) => (percent_decode(u)?, percent_decode(p)?, hp),
            None => (percent_decode(userinfo)?, String::new(), hp),
        },
        None => (String::new(), String::new(), authority),
    };

    let (host, port) = parse_host_port(hostport)?;
    let database = percent_decode(raw_db)?;

    let query = raw_query.filter(|q| !q.is_empty()).map(str::to_owned);
    let sslmode = query.as_deref().and_then(extract_sslmode);

    Some(PgDsn {
        scheme,
        user,
        password: Zeroizing::new(password),
        host,
        port,
        database,
        sslmode,
        query,
    })
}

fn parse_host_port(hostport: &str) -> Option<(String, u16)> {
    if hostport.is_empty() {
        return None;
    }

    if let Some(after_open) = hostport.strip_prefix('[') {
        let close_idx = after_open.find(']')?;
        let host = &after_open[..close_idx];
        if host.is_empty() {
            return None;
        }
        let remainder = &after_open[close_idx + 1..];
        let port = if remainder.is_empty() {
            5432
        } else {
            let port_str = remainder.strip_prefix(':')?;
            if port_str.is_empty() {
                return None;
            }
            let parsed = port_str.parse::<u16>().ok()?;
            if parsed == 0 {
                return None;
            }
            parsed
        };
        return Some((host.to_owned(), port));
    }

    match hostport.split_once(':') {
        Some((host, port_str)) => {
            if host.is_empty() || port_str.is_empty() || port_str.contains(':') {
                return None;
            }
            let port = port_str.parse::<u16>().ok()?;
            if port == 0 {
                return None;
            }
            Some((host.to_owned(), port))
        }
        None => Some((hostport.to_owned(), 5432)),
    }
}

fn extract_sslmode(query: &str) -> Option<String> {
    let mut sslmode = None;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k.eq_ignore_ascii_case("sslmode")
            && !v.is_empty()
            && let Some(decoded) = percent_decode(v)
        {
            sslmode = Some(decoded);
        }
    }
    sslmode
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
    String::from_utf8(out).ok()
}

/// Returns `true` when `url` is a Hyperion Ghost Postgres loopback DSN.
pub fn is_ghost_postgres_dsn(url: &str) -> bool {
    extract_ghost_pg_placeholder(url).is_some()
}

/// If `url` is a Ghost Postgres DSN, returns its `HYP_GHOST_*` placeholder password.
pub fn extract_ghost_pg_placeholder(url: &str) -> Option<String> {
    let dsn = parse_postgres_dsn(url)?;
    let is_loopback =
        dsn.host.eq_ignore_ascii_case("127.0.0.1") || dsn.host.eq_ignore_ascii_case("localhost");
    if dsn.user == GHOST_PG_USER
        && is_loopback
        && dsn.password.starts_with(GHOST_PLACEHOLDER_PREFIX)
    {
        Some((*dsn.password).clone())
    } else {
        None
    }
}

/// Builds a loopback Ghost Postgres DSN for child processes.
pub fn build_ghost_postgres_dsn(placeholder: &str, local_port: u16, database: &str) -> String {
    format!(
        "postgres://{GHOST_PG_USER}:{placeholder}@127.0.0.1:{local_port}/{database}?sslmode=disable"
    )
}

/// The per-DSN local user for a granted placeholder: `hyp_ghost_<12 hex of sha256>`. Each
/// granted DSN has its own listener and user, so two DSNs sharing a database name never collide.
#[must_use]
pub fn ghost_pg_user_for(placeholder: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(placeholder.as_bytes());
    let mut out = String::from(GHOST_PG_USER);
    out.push('_');
    for byte in digest.iter().take(6) {
        out.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0'));
    }
    out
}

/// Percent-encodes a URI userinfo or path component (RFC 3986 unreserved bytes pass through).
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

/// The child-facing DSN for one granted Ghost Postgres listener: its per-DSN user, the per-run
/// password, its own port, and the granted database, all percent-encoded.
#[must_use]
pub fn build_ghost_postgres_session_dsn(
    ghost_user: &str,
    session_token: &str,
    local_port: u16,
    database: &str,
) -> String {
    format!(
        "postgres://{}:{}@127.0.0.1:{local_port}/{}?sslmode=disable",
        percent_encode_component(ghost_user),
        percent_encode_component(session_token),
        percent_encode_component(database),
    )
}

/// Client-side DSN options copied from the stored DSN into the child's per-run DSN. The client
/// reads these itself (Prisma, node-postgres, libpq); none changes where or how Hyperion connects.
const PG_CLIENT_OPTIONS: &[&str] = &[
    "schema",
    "connection_limit",
    "pool_timeout",
    "connect_timeout",
    "socket_timeout",
    "pgbouncer",
    "statement_cache_size",
    "max_connection_lifetime",
    "max_idle_connection_lifetime",
    "application_name",
];

/// Decoded, lowercased option names of `dsn`'s query with their decoded values (`None` when the
/// value is not valid percent-encoding) and the raw `key=value` pair.
fn pg_query_options(dsn: &PgDsn) -> impl Iterator<Item = (String, Option<String>, &str)> {
    dsn.query
        .as_deref()
        .unwrap_or_default()
        .split('&')
        .filter_map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            let key = percent_decode(key)?.to_ascii_lowercase();
            Some((key, percent_decode(value), pair))
        })
}

/// `&key=value` pairs, as written, for the stored DSN's client-side options. Appended to
/// [`build_ghost_postgres_session_dsn`]; no other option reaches the child.
#[must_use]
pub fn pg_client_options(dsn: &PgDsn) -> String {
    pg_query_options(dsn)
        .filter(|(key, _, _)| PG_CLIENT_OPTIONS.contains(&key.as_str()))
        .map(|(_, _, pair)| format!("&{pair}"))
        .collect()
}

/// Why Hyperion cannot honour an option of a stored upstream DSN, if it cannot. The reasons are
/// fixed strings, so no part of the DSN is ever echoed.
#[must_use]
pub fn unsupported_pg_option(dsn: &PgDsn) -> Option<&'static str> {
    if let Some(mode) = dsn.sslmode.as_deref()
        && !["require", "verify-full", "disable"]
            .iter()
            .any(|ok| mode.eq_ignore_ascii_case(ok))
    {
        return Some("sslmode must be require, verify-full or disable");
    }
    pg_query_options(dsn).find_map(|(key, value, _)| {
        let value = value.map(|v| v.to_ascii_lowercase());
        let value = value.as_deref();
        match key.as_str() {
            // Hyperion always verifies the upstream certificate against public roots, which gives
            // the MITM protection channel binding exists for. Neon adds `require` by default.
            "channel_binding"
                if !matches!(value, Some("prefer" | "disable" | "require"))
                    || dsn
                        .sslmode
                        .as_deref()
                        .is_some_and(|m| m.eq_ignore_ascii_case("disable")) =>
            {
                Some("channel_binding needs TLS; use sslmode=require or verify-full")
            }
            "sslrootcert" if value != Some("system") => {
                Some("sslrootcert is not supported; only publicly trusted or system CAs are")
            }
            "sslcert" | "sslkey" | "sslpassword" | "sslidentity" => {
                Some("TLS client certificates are not supported")
            }
            "sslcrl" | "sslcrldir" => Some("TLS revocation lists are not supported"),
            "sslnegotiation" if value != Some("postgres") => {
                Some("sslnegotiation=direct is not supported")
            }
            "sslcertmode" if value == Some("require") => {
                Some("sslcertmode=require is not supported")
            }
            "ssl_min_protocol_version" if value == Some("tlsv1.3") => {
                Some("ssl_min_protocol_version=TLSv1.3 cannot be enforced")
            }
            "gssencmode" if value == Some("require") => Some("GSSAPI encryption is not supported"),
            "require_auth" | "requirepeer" => {
                Some("require_auth and requirepeer cannot be enforced")
            }
            "target_session_attrs" if !matches!(value, Some("any" | "prefer-standby")) => {
                Some("target_session_attrs cannot be enforced; remove it")
            }
            "options" => Some("options= is not forwarded to the server; remove it"),
            "host" | "hostaddr" | "port" | "user" | "password" | "dbname" | "service"
            | "passfile" => Some(
                "connection settings in the query string are not supported; put them in the URL",
            ),
            _ => None,
        }
    })
}

/// Rewrites every Ghost Postgres DSN found anywhere in `arg` to this run's listener.
///
/// `session_dsn` maps a placeholder to its per-run DSN ([`build_ghost_postgres_session_dsn`]),
/// or `None` to leave that DSN alone. Only the scheme, user, password, host and port are
/// replaced (plus the database when the DSN names none): the rest of `arg` stays as written.
pub fn rewrite_ghost_pg_dsns(
    arg: &str,
    mut session_dsn: impl FnMut(&str) -> Option<String>,
) -> String {
    let mut out = String::with_capacity(arg.len());
    let mut copied = 0;
    for (separator, _) in arg.match_indices("://") {
        let Some(start) = ["postgresql", "postgres"].iter().find_map(|scheme| {
            let start = separator.checked_sub(scheme.len())?;
            arg.get(start..separator)?
                .eq_ignore_ascii_case(scheme)
                .then_some(start)
        }) else {
            continue;
        };
        let after = &arg[separator + 3..];
        let authority_len = after
            .find(|c: char| !(c.is_ascii_alphanumeric() || "_.:@-".contains(c)))
            .unwrap_or(after.len());
        let ghost = format!("postgres://{}", &after[..authority_len]);
        let Some(session) = extract_ghost_pg_placeholder(&ghost).and_then(|ph| session_dsn(&ph))
        else {
            continue;
        };
        // `postgres://user:token@127.0.0.1:port` | `/database?sslmode=disable`.
        let Some((authority, path)) = session
            .find("://")
            .and_then(|i| Some(i + 3 + session[i + 3..].find('/')?))
            .map(|slash| session.split_at(slash))
        else {
            continue;
        };
        if start < copied {
            continue;
        }
        out.push_str(&arg[copied..start]);
        out.push_str(authority);
        copied = separator + 3 + authority_len;
        let tail = &arg[copied..];
        let database = tail.strip_prefix('/').unwrap_or(tail);
        if database
            .chars()
            .next()
            .is_none_or(|c| c.is_whitespace() || "?#\"'".contains(c))
        {
            out.push_str(path.split('?').next().unwrap_or(path));
            copied += usize::from(tail.starts_with('/'));
        }
    }
    out.push_str(&arg[copied..]);
    out
}

/// Errors produced by bounded PostgreSQL v3 wire framing parsers.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PgWireError {
    #[error("invalid postgres packet length: {0}")]
    InvalidLength(usize),

    #[error("postgres frame too large: {0} bytes")]
    FrameTooLarge(usize),

    #[error("malformed postgres startup packet: {0}")]
    MalformedStartup(&'static str),

    #[error("invalid UTF-8 in postgres wire frame")]
    InvalidUtf8,

    #[error("unsupported postgres protocol version/code: 0x{0:08x}")]
    UnsupportedProtocol(u32),
}

/// Parsed PostgreSQL initial startup packet (untagged 4-byte length + 4-byte code).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PgStartupPacket {
    SslRequest,
    Startup { params: Vec<(String, String)> },
    CancelRequest { pid: i32, secret_key: i32 },
}

/// Parses a PostgreSQL startup packet from `buf`.
///
/// Returns `Ok(None)` when `buf` does not yet contain a complete packet,
/// `Ok(Some((packet, consumed_bytes)))` on success, or `Err(PgWireError)` on malformed input.
pub fn parse_startup_packet(buf: &[u8]) -> Result<Option<(PgStartupPacket, usize)>, PgWireError> {
    if buf.len() < 4 {
        return Ok(None);
    }

    let len_u32 = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let len = usize::try_from(len_u32).map_err(|_| PgWireError::FrameTooLarge(usize::MAX))?;

    if len < 8 {
        return Err(PgWireError::InvalidLength(len));
    }
    if len > MAX_PG_STARTUP_BYTES {
        return Err(PgWireError::FrameTooLarge(len));
    }
    if buf.len() < len {
        return Ok(None);
    }

    let code = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    match code {
        PG_SSL_REQUEST_CODE => {
            if len != 8 {
                return Err(PgWireError::MalformedStartup(
                    "SSLRequest packet must be exactly 8 bytes",
                ));
            }
            Ok(Some((PgStartupPacket::SslRequest, 8)))
        }
        PG_CANCEL_REQUEST_CODE => {
            if len != 16 {
                return Err(PgWireError::MalformedStartup(
                    "CancelRequest packet must be exactly 16 bytes",
                ));
            }
            let pid = i32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
            let secret_key = i32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
            Ok(Some((
                PgStartupPacket::CancelRequest { pid, secret_key },
                16,
            )))
        }
        PG_PROTOCOL_V3 => {
            let payload = &buf[8..len];
            let mut params = Vec::new();
            let mut pos = 0;

            loop {
                if pos >= payload.len() {
                    return Err(PgWireError::MalformedStartup(
                        "missing startup parameter terminator",
                    ));
                }
                if payload[pos] == 0 {
                    if pos + 1 != payload.len() {
                        return Err(PgWireError::MalformedStartup(
                            "trailing bytes after startup terminator",
                        ));
                    }
                    break;
                }

                let key_rel = payload[pos..]
                    .iter()
                    .position(|&b| b == 0)
                    .ok_or(PgWireError::MalformedStartup("unterminated startup key"))?;
                let key = std::str::from_utf8(&payload[pos..pos + key_rel])
                    .map_err(|_| PgWireError::InvalidUtf8)?
                    .to_owned();
                pos += key_rel + 1;

                if pos >= payload.len() {
                    return Err(PgWireError::MalformedStartup("missing startup value"));
                }
                let val_rel = payload[pos..]
                    .iter()
                    .position(|&b| b == 0)
                    .ok_or(PgWireError::MalformedStartup("unterminated startup value"))?;
                let val = std::str::from_utf8(&payload[pos..pos + val_rel])
                    .map_err(|_| PgWireError::InvalidUtf8)?
                    .to_owned();
                pos += val_rel + 1;

                params.push((key, val));
            }

            Ok(Some((PgStartupPacket::Startup { params }, len)))
        }
        other => Err(PgWireError::UnsupportedProtocol(other)),
    }
}

/// Parsed PostgreSQL v3 frontend wire frame (after startup).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PgFrontendFrame<'a> {
    SimpleQuery(&'a str),
    Parse { statement: &'a str, query: &'a str },
    Other { tag: u8, payload: &'a [u8] },
}

/// Parses one tagged PostgreSQL v3 frontend frame from `buf`.
///
/// Returns `Ok(None)` when `buf` does not yet hold a complete frame,
/// `Ok(Some((frame, consumed_bytes)))` on success, or `Err(PgWireError)` on malformed framing.
pub fn parse_frontend_frame(
    buf: &[u8],
) -> Result<Option<(PgFrontendFrame<'_>, usize)>, PgWireError> {
    if buf.len() < 5 {
        return Ok(None);
    }

    let tag = buf[0];
    let len_u32 = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    let len = usize::try_from(len_u32).map_err(|_| PgWireError::FrameTooLarge(usize::MAX))?;

    if len < 4 {
        return Err(PgWireError::InvalidLength(len));
    }
    if len > MAX_PG_FRAME_BYTES {
        return Err(PgWireError::FrameTooLarge(len));
    }

    let total = 1usize
        .checked_add(len)
        .ok_or(PgWireError::FrameTooLarge(len))?;
    if buf.len() < total {
        return Ok(None);
    }

    let payload = &buf[5..total];
    match tag {
        b'Q' => {
            let sql_bytes = match payload.iter().position(|&b| b == 0) {
                Some(nul) => &payload[..nul],
                None => payload,
            };
            let sql = std::str::from_utf8(sql_bytes).map_err(|_| PgWireError::InvalidUtf8)?;
            Ok(Some((PgFrontendFrame::SimpleQuery(sql), total)))
        }
        b'P' => {
            let stmt_end =
                payload
                    .iter()
                    .position(|&b| b == 0)
                    .ok_or(PgWireError::MalformedStartup(
                        "unterminated Parse statement name",
                    ))?;
            let statement =
                std::str::from_utf8(&payload[..stmt_end]).map_err(|_| PgWireError::InvalidUtf8)?;
            let rest = &payload[stmt_end + 1..];
            let query_end =
                rest.iter()
                    .position(|&b| b == 0)
                    .ok_or(PgWireError::MalformedStartup(
                        "unterminated Parse query string",
                    ))?;
            let query =
                std::str::from_utf8(&rest[..query_end]).map_err(|_| PgWireError::InvalidUtf8)?;
            Ok(Some((PgFrontendFrame::Parse { statement, query }, total)))
        }
        _ => Ok(Some((PgFrontendFrame::Other { tag, payload }, total))),
    }
}

/// Builds a PostgreSQL `'E'` `ErrorResponse` wire frame.
pub fn build_error_response(sqlstate: &str, message: &str) -> Vec<u8> {
    let mut body = Vec::with_capacity(32 + sqlstate.len() + message.len());

    body.push(b'S');
    body.extend_from_slice(b"ERROR");
    body.push(0);

    body.push(b'V');
    body.extend_from_slice(b"ERROR");
    body.push(0);

    body.push(b'C');
    for &b in sqlstate.as_bytes() {
        if b != 0 {
            body.push(b);
        }
    }
    body.push(0);

    body.push(b'M');
    for &b in message.as_bytes() {
        if b != 0 {
            body.push(b);
        }
    }
    body.push(0);

    body.push(0);

    let len = u32::try_from(4usize.saturating_add(body.len())).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(5 + body.len());
    out.push(b'E');
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// Builds a PostgreSQL `'Z'` `ReadyForQuery` wire frame.
pub fn build_ready_for_query(tx_status: u8) -> Vec<u8> {
    vec![b'Z', 0, 0, 0, 5, tx_status]
}

/// Encodes a PostgreSQL v3 `StartupMessage` for connecting upstream.
pub fn build_startup_message(user: &str, database: &str) -> Vec<u8> {
    build_startup_message_with(user, database, &[])
}

/// Client startup settings the proxy repeats upstream (Prisma sends `search_path` for
/// `schema=`). Each is one a session may already `SET` without approval.
const PG_FORWARDED_STARTUP_PARAMS: &[&str] = &[
    "application_name",
    "search_path",
    "statement_timeout",
    "lock_timeout",
    "idle_in_transaction_session_timeout",
];

/// [`build_startup_message`] plus the allowlisted settings found in `client_params`.
pub fn build_startup_message_with(
    user: &str,
    database: &str,
    client_params: &[(String, String)],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + user.len() + database.len());
    // Placeholder for 4-byte BE length.
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&PG_PROTOCOL_V3.to_be_bytes());

    out.extend_from_slice(b"user\0");
    for &b in user.as_bytes() {
        if b != 0 {
            out.push(b);
        }
    }
    out.push(0);

    if !database.is_empty() {
        out.extend_from_slice(b"database\0");
        for &b in database.as_bytes() {
            if b != 0 {
                out.push(b);
            }
        }
        out.push(0);
    }

    for (key, value) in client_params {
        if PG_FORWARDED_STARTUP_PARAMS.contains(&key.as_str()) && !value.contains('\0') {
            for part in [key, value] {
                out.extend_from_slice(part.as_bytes());
                out.push(0);
            }
        }
    }

    out.push(0);

    let len = u32::try_from(out.len()).unwrap_or(u32::MAX);
    out[0..4].copy_from_slice(&len.to_be_bytes());
    out
}

/// Classification of destructive SQL mutations that trigger Freeze-and-Escalate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlMutationKind {
    DropTable,
    DropDatabase,
    DropSchema,
    Truncate,
    AlterTableDrop,
    DeleteWithoutWhere,
    UpdateWithoutWhere,
}

impl SqlMutationKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DropTable => "drop_table",
            Self::DropDatabase => "drop_database",
            Self::DropSchema => "drop_schema",
            Self::Truncate => "truncate",
            Self::AlterTableDrop => "alter_table_drop",
            Self::DeleteWithoutWhere => "delete_without_where",
            Self::UpdateWithoutWhere => "update_without_where",
        }
    }

    pub const fn rule_id(self) -> &'static str {
        match self {
            Self::DropTable => "pg-destructive-drop-table",
            Self::DropDatabase => "pg-destructive-drop-database",
            Self::DropSchema => "pg-destructive-drop-schema",
            Self::Truncate => "pg-destructive-truncate",
            Self::AlterTableDrop => "pg-destructive-alter-table-drop",
            Self::DeleteWithoutWhere => "pg-destructive-delete-without-where",
            Self::UpdateWithoutWhere => "pg-destructive-update-without-where",
        }
    }
}

/// Matches a PostgreSQL dollar-quote delimiter `$tag$` starting at `bytes[start]`.
/// Returns the byte length of the full delimiter (including both `$` bytes).
fn match_dollar_quote_tag(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'$') {
        return None;
    }
    let mut j = start + 1;
    if j < bytes.len() && bytes[j] == b'$' {
        return Some(2);
    }
    let first = *bytes.get(j)?;
    // PostgreSQL: dolq_start [A-Za-z\200-\377_], dolq_cont [A-Za-z\200-\377_0-9].
    if !(first.is_ascii_alphabetic() || first == b'_' || first >= 0x80) {
        return None;
    }
    j += 1;
    while j < bytes.len() {
        let ch = bytes[j];
        if ch == b'$' {
            return Some(j - start + 1);
        }
        if !(ch.is_ascii_alphanumeric() || ch == b'_' || ch >= 0x80) {
            return None;
        }
        j += 1;
    }
    None
}

/// Strips SQL `--` line comments and nested `/* ... */` block comments, replacing each
/// stripped comment with a single ASCII space `' '`.
///
/// Preserves single-quoted strings (`'...'`, including `''` and `E'...'` escapes),
/// double-quoted identifiers (`"..."`, including `""`), and PostgreSQL dollar-quoted
/// strings (`$tag$...$tag$`) verbatim.
pub fn strip_sql_comments(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];

        // PostgreSQL C-style escape string: E'...' or e'...'
        if (b == b'E' || b == b'e')
            && bytes.get(i + 1) == Some(&b'\'')
            && (i == 0 || !is_ident_byte(bytes[i - 1]))
        {
            out.push(b);
            out.push(b'\'');
            i += 2;
            while i < bytes.len() {
                let ch = bytes[i];
                out.push(ch);
                i += 1;
                if ch == b'\\' {
                    if i < bytes.len() {
                        out.push(bytes[i]);
                        i += 1;
                    }
                } else if ch == b'\'' {
                    if bytes.get(i) == Some(&b'\'') {
                        out.push(b'\'');
                        i += 1;
                    } else {
                        break;
                    }
                }
            }
            continue;
        }

        // Standard single-quoted string: '...'
        if b == b'\'' {
            out.push(b'\'');
            i += 1;
            while i < bytes.len() {
                let ch = bytes[i];
                out.push(ch);
                i += 1;
                if ch == b'\'' {
                    if bytes.get(i) == Some(&b'\'') {
                        out.push(b'\'');
                        i += 1;
                    } else {
                        break;
                    }
                }
            }
            continue;
        }

        // Double-quoted identifier: "..."
        if b == b'"' {
            out.push(b'"');
            i += 1;
            while i < bytes.len() {
                let ch = bytes[i];
                out.push(ch);
                i += 1;
                if ch == b'"' {
                    if bytes.get(i) == Some(&b'"') {
                        out.push(b'"');
                        i += 1;
                    } else {
                        break;
                    }
                }
            }
            continue;
        }

        // Dollar-quoted string: $tag$...$tag$
        if b == b'$'
            && let Some(tag_len) = match_dollar_quote_tag(bytes, i)
        {
            let tag = &bytes[i..i + tag_len];
            out.extend_from_slice(tag);
            i += tag_len;
            while i < bytes.len() {
                if bytes[i] == b'$' && bytes[i..].starts_with(tag) {
                    out.extend_from_slice(tag);
                    i += tag_len;
                    break;
                }
                out.push(bytes[i]);
                i += 1;
            }
            continue;
        }

        // Line comment: -- ... \n
        if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            out.push(b' ');
            i += 2;
            while i < bytes.len() && !matches!(bytes[i], b'\n' | b'\r') {
                i += 1;
            }
            continue;
        }

        // Block comment (supports PostgreSQL nested /* /* ... */ */)
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            out.push(b' ');
            i += 2;
            let mut depth: usize = 1;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                    depth = depth.saturating_add(1);
                    i += 2;
                } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }

        out.push(b);
        i += 1;
    }

    String::from_utf8(out).unwrap_or_default()
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Maximum parenthesized nesting depth inspected by [`classify_destructive_sql`].
/// Queries nested deeper than this fail closed so pathological inputs cannot evade classification.
const MAX_PAREN_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
enum SqlToken {
    Word(String),
    LParen,
    RParen,
}

/// Classifies a SQL string for destructive mutations.
///
/// Comments are stripped first, statements are split on top-level `;` (respecting
/// single quotes, double quotes, and dollar quotes), quoted string contents are
/// ignored so literals like `SELECT 'DROP TABLE users'` never false-positive, and
/// parenthesized CTE/subquery bodies are inspected recursively up to `MAX_PAREN_DEPTH`.
pub fn classify_destructive_sql(sql: &str) -> Option<SqlMutationKind> {
    let cleaned = strip_sql_comments(sql);
    let bytes = cleaned.as_bytes();
    let mut i = 0;

    // Collect tokens for each top-level `;`-separated statement.
    let mut stmt_tokens: Vec<SqlToken> = Vec::new();
    let mut paren_depth: usize = 0;

    while i < bytes.len() {
        let b = bytes[i];

        // Skip E'...' / e'...' escape string literals.
        if (b == b'E' || b == b'e')
            && bytes.get(i + 1) == Some(&b'\'')
            && (i == 0 || !is_ident_byte(bytes[i - 1]))
        {
            i += 2;
            while i < bytes.len() {
                let ch = bytes[i];
                i += 1;
                if ch == b'\\' {
                    if i < bytes.len() {
                        i += 1;
                    }
                } else if ch == b'\'' {
                    if bytes.get(i) == Some(&b'\'') {
                        i += 1;
                    } else {
                        break;
                    }
                }
            }
            continue;
        }

        // Skip single-quoted string literals.
        if b == b'\'' {
            i += 1;
            while i < bytes.len() {
                let ch = bytes[i];
                i += 1;
                if ch == b'\'' {
                    if bytes.get(i) == Some(&b'\'') {
                        i += 1;
                    } else {
                        break;
                    }
                }
            }
            continue;
        }

        // Skip double-quoted identifiers.
        if b == b'"' {
            i += 1;
            while i < bytes.len() {
                let ch = bytes[i];
                i += 1;
                if ch == b'"' {
                    if bytes.get(i) == Some(&b'"') {
                        i += 1;
                    } else {
                        break;
                    }
                }
            }
            continue;
        }

        // Skip dollar-quoted string literals.
        if b == b'$'
            && let Some(tag_len) = match_dollar_quote_tag(bytes, i)
        {
            let tag = &bytes[i..i + tag_len];
            i += tag_len;
            while i < bytes.len() {
                if bytes[i] == b'$' && bytes[i..].starts_with(tag) {
                    i += tag_len;
                    break;
                }
                i += 1;
            }
            continue;
        }

        if b == b'(' {
            paren_depth = paren_depth.saturating_add(1);
            stmt_tokens.push(SqlToken::LParen);
            i += 1;
            continue;
        }

        if b == b')' {
            paren_depth = paren_depth.saturating_sub(1);
            stmt_tokens.push(SqlToken::RParen);
            i += 1;
            continue;
        }

        if b == b';' && paren_depth == 0 {
            if let Some(kind) = classify_token_slice(&stmt_tokens, 0) {
                return Some(kind);
            }
            stmt_tokens.clear();
            i += 1;
            continue;
        }

        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            if let Ok(word) = std::str::from_utf8(&bytes[start..i]) {
                stmt_tokens.push(SqlToken::Word(word.to_ascii_uppercase()));
            }
            continue;
        }

        i += 1;
    }

    classify_token_slice(&stmt_tokens, 0)
}

fn classify_token_slice(tokens: &[SqlToken], depth: usize) -> Option<SqlMutationKind> {
    if depth > MAX_PAREN_DEPTH {
        // Fail closed on pathologically deep nesting.
        return Some(SqlMutationKind::DropTable);
    }

    let mut top_level: Vec<&str> = Vec::new();
    let mut groups: Vec<&[SqlToken]> = Vec::new();
    let mut idx = 0;

    while idx < tokens.len() {
        match &tokens[idx] {
            SqlToken::Word(word) => {
                top_level.push(word.as_str());
                idx += 1;
            }
            SqlToken::LParen => {
                let start = idx + 1;
                let mut nested = 1usize;
                idx += 1;
                while idx < tokens.len() && nested > 0 {
                    match tokens[idx] {
                        SqlToken::LParen => nested = nested.saturating_add(1),
                        SqlToken::RParen => nested -= 1,
                        SqlToken::Word(_) => {}
                    }
                    idx += 1;
                }
                let end = if nested == 0 { idx - 1 } else { idx };
                groups.push(&tokens[start..end]);
            }
            SqlToken::RParen => {
                idx += 1;
            }
        }
    }

    if let Some(kind) = classify_scope_keywords(&top_level) {
        return Some(kind);
    }

    for group in groups {
        if let Some(kind) = classify_token_slice(group, depth + 1) {
            return Some(kind);
        }
    }

    None
}

fn classify_scope_keywords(top_level: &[&str]) -> Option<SqlMutationKind> {
    let first = *top_level.first()?;
    match first {
        "DROP" => match top_level.get(1).copied() {
            Some("TABLE") => Some(SqlMutationKind::DropTable),
            Some("TEMPORARY" | "TEMP") if top_level.get(2).copied() == Some("TABLE") => {
                Some(SqlMutationKind::DropTable)
            }
            Some("DATABASE") => Some(SqlMutationKind::DropDatabase),
            Some("SCHEMA") => Some(SqlMutationKind::DropSchema),
            _ => None,
        },
        "TRUNCATE" => Some(SqlMutationKind::Truncate),
        "ALTER" => {
            if top_level.get(1).copied() == Some("TABLE") && top_level[2..].contains(&"DROP") {
                Some(SqlMutationKind::AlterTableDrop)
            } else {
                None
            }
        }
        "DELETE" => {
            if !top_level.contains(&"WHERE") {
                Some(SqlMutationKind::DeleteWithoutWhere)
            } else {
                None
            }
        }
        "UPDATE" => {
            if top_level.contains(&"SET") && !top_level.contains(&"WHERE") {
                Some(SqlMutationKind::UpdateWithoutWhere)
            } else {
                None
            }
        }
        "WITH" => {
            // CTE followed by top-level DELETE/UPDATE without a top-level WHERE.
            if top_level.contains(&"DELETE") && !top_level.contains(&"WHERE") {
                Some(SqlMutationKind::DeleteWithoutWhere)
            } else if top_level.contains(&"UPDATE")
                && top_level.contains(&"SET")
                && !top_level.contains(&"WHERE")
            {
                Some(SqlMutationKind::UpdateWithoutWhere)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Why a statement could not be classified as safe or destructive. Every variant requires a
/// human decision: Hyperion never forwards SQL it cannot account for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlIndeterminate {
    /// Unterminated literal, identifier, or comment; unbalanced or too-deep parentheses.
    Unparseable,
    /// A statement whose leading keyword is not on the known-statement allowlist.
    UnknownStatement,
    /// Dynamic execution (`EXECUTE`, `DO`, SQL-level `PREPARE`, fast-path calls).
    DynamicExecution,
    /// A server-side primitive that reaches the filesystem, programs, or other servers.
    ServerPrimitive,
    /// An extended-protocol execution of a statement Hyperion did not see prepared.
    UnknownPreparedStatement,
}

impl SqlIndeterminate {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unparseable => "unparseable",
            Self::UnknownStatement => "unknown_statement",
            Self::DynamicExecution => "dynamic_execution",
            Self::ServerPrimitive => "server_primitive",
            Self::UnknownPreparedStatement => "unknown_prepared_statement",
        }
    }

    pub const fn rule_id(self) -> &'static str {
        match self {
            Self::Unparseable => "pg-indeterminate-unparseable",
            Self::UnknownStatement => "pg-indeterminate-unknown-statement",
            Self::DynamicExecution => "pg-indeterminate-dynamic-execution",
            Self::ServerPrimitive => "pg-indeterminate-server-primitive",
            Self::UnknownPreparedStatement => "pg-indeterminate-unknown-prepared-statement",
        }
    }
}

/// Fail-closed verdict for one SQL string (possibly several `;`-separated statements).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlRisk {
    /// Recognised statements with no destructive or dangerous construct.
    Safe,
    /// Bounded, non-destructive writes and row locks: forwarded without approval, but audited.
    Routine,
    /// A destructive mutation (requires approval).
    Destructive(SqlMutationKind),
    /// Could not be accounted for (requires approval).
    Indeterminate(SqlIndeterminate),
}

impl SqlRisk {
    /// Whether forwarding this SQL requires a human decision.
    #[must_use]
    pub const fn needs_approval(self) -> bool {
        matches!(self, Self::Destructive(_) | Self::Indeterminate(_))
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Safe => "safe",
            Self::Routine => "routine_write",
            Self::Destructive(kind) => kind.as_str(),
            Self::Indeterminate(why) => why.as_str(),
        }
    }

    pub const fn rule_id(self) -> &'static str {
        match self {
            Self::Safe => "pg-safe",
            Self::Routine => "pg-routine-write",
            Self::Destructive(kind) => kind.rule_id(),
            Self::Indeterminate(why) => why.rule_id(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Lexeme {
    /// Unquoted identifier or keyword (original text).
    Word(String),
    /// `"quoted identifier"` (original text including quotes).
    QuotedIdent(String),
    /// Any string literal (`'..'`, `E'..'`, `B'..'`, `X'..'`, `N'..'`, `$tag$..$tag$`),
    /// original text.
    Literal(String),
    Number,
    /// Positional parameter `$1`.
    Param(String),
    LParen,
    RParen,
    /// `;` with its byte offset in the source.
    Semicolon(usize),
    Punct(char),
}

/// Whether a digit-led token is only a number. PostgreSQL 14 and older split `5OR` into
/// `5 OR`, which would hide a keyword inside what Hyperion reads as one number.
fn is_plain_number(token: &[u8]) -> bool {
    if let [b'0', b'x' | b'X' | b'o' | b'O' | b'b' | b'B', rest @ ..] = token {
        return rest.iter().all(|c| c.is_ascii_hexdigit() || *c == b'_');
    }
    let mut parts = token.splitn(2, |c| matches!(c, b'e' | b'E'));
    let digits = |part: &[u8], dot: bool| {
        part.iter()
            .all(|c| c.is_ascii_digit() || *c == b'_' || (dot && *c == b'.'))
    };
    parts.next().is_none_or(|mantissa| digits(mantissa, true))
        && parts.next().is_none_or(|exponent| digits(exponent, false))
}

/// Strict lexer: any unterminated literal, identifier, or comment is an error.
fn lex_sql(sql: &str) -> Result<Vec<Lexeme>, ()> {
    let bytes = sql.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let quoted = |bytes: &[u8], mut i: usize, quote: u8, backslash: bool| -> Result<usize, ()> {
        while i < bytes.len() {
            let ch = bytes[i];
            i += 1;
            if backslash && ch == b'\\' {
                i += 1;
            } else if ch == quote {
                if bytes.get(i) == Some(&quote) {
                    i += 1;
                } else {
                    return Ok(i);
                }
            }
        }
        Err(())
    };
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
        } else if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            while i < bytes.len() && !matches!(bytes[i], b'\n' | b'\r') {
                i += 1;
            }
        } else if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            let mut depth = 1usize;
            while depth > 0 {
                if i + 1 >= bytes.len() {
                    return Err(());
                }
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth = depth.saturating_add(1);
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
        } else if b == b'\'' {
            let end = quoted(bytes, i + 1, b'\'', false)?;
            out.push(Lexeme::Literal(sql[i..end].to_owned()));
            i = end;
        } else if b == b'"' {
            let end = quoted(bytes, i + 1, b'"', false)?;
            out.push(Lexeme::QuotedIdent(sql[i..end].to_owned()));
            i = end;
        } else if b == b'$' {
            if let Some(tag_len) = match_dollar_quote_tag(bytes, i) {
                let tag = &bytes[i..i + tag_len];
                let start = i;
                let mut j = i + tag_len;
                loop {
                    if j >= bytes.len() {
                        return Err(());
                    }
                    if bytes[j..].starts_with(tag) {
                        i = j + tag_len;
                        break;
                    }
                    j += 1;
                }
                out.push(Lexeme::Literal(sql[start..i].to_owned()));
            } else if bytes.get(i + 1).is_some_and(u8::is_ascii_digit) {
                let start = i;
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                out.push(Lexeme::Param(sql[start..i].to_owned()));
            } else {
                out.push(Lexeme::Punct('$'));
                i += 1;
            }
        } else if b.is_ascii_digit()
            || (b == b'.' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit))
        {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'.' || bytes[i] == b'_')
            {
                i += 1;
            }
            if !is_plain_number(&bytes[start..i]) {
                return Err(());
            }
            out.push(Lexeme::Number);
        } else if b.is_ascii_alphabetic() || b == b'_' || b >= 0x80 {
            let start = i;
            while i < bytes.len()
                && (is_ident_byte(bytes[i]) || bytes[i] == b'$' || bytes[i] >= 0x80)
            {
                i += 1;
            }
            let word = &sql[start..i];
            // Prefixed string literals: E'..' (backslash escapes), B'..', X'..', N'..'.
            if bytes.get(i) == Some(&b'\'') && word.len() == 1 {
                let backslash = word.eq_ignore_ascii_case("e");
                if matches!(word.to_ascii_uppercase().as_str(), "E" | "B" | "X" | "N") {
                    i = quoted(bytes, i + 1, b'\'', backslash)?;
                    out.push(Lexeme::Literal(sql[start..i].to_owned()));
                    continue;
                }
            }
            out.push(Lexeme::Word(word.to_owned()));
        } else {
            out.push(match b {
                b'(' => Lexeme::LParen,
                b')' => Lexeme::RParen,
                b';' => Lexeme::Semicolon(i),
                _ => Lexeme::Punct(char::from(b)),
            });
            i += 1;
        }
    }
    Ok(out)
}

/// Transaction and session-cleanup control statements that are read-only / non-mutating.
const SAFE_TX_CONTROL_STATEMENTS: &[&str] = &[
    "BEGIN",
    "COMMIT",
    "END",
    "ROLLBACK",
    "ABORT",
    "SAVEPOINT",
    "RELEASE",
    "DEALLOCATE",
    "CLOSE",
    "RESET",
];

/// Session parameters allowed in `SET <param> = ...` / `SET <param> TO ...`.
/// Role/authorization/local/unknown `SET` statements escalate.
const SAFE_SET_PARAMS: &[&str] = &[
    "SEARCH_PATH",
    "TIMEZONE",
    "CLIENT_ENCODING",
    "STATEMENT_TIMEOUT",
    "APPLICATION_NAME",
    "EXTRA_FLOAT_DIGITS",
    "STANDARD_CONFORMING_STRINGS",
    "DATESTYLE",
    "CLIENT_MIN_MESSAGES",
    "INTERVALSTYLE",
    "LOCK_TIMEOUT",
    "IDLE_IN_TRANSACTION_SESSION_TIMEOUT",
    "BYTEA_OUTPUT",
    "DEFAULT_TRANSACTION_READ_ONLY",
];

/// Keywords forbidden anywhere inside a read-only `SELECT` / `WITH` / `VALUES` statement
/// (blocks data-modifying CTEs, `SELECT ... INTO`, embedded DDL/DML, and dynamic execution).
const FORBIDDEN_IN_READ_QUERY: &[&str] = &[
    "INSERT",
    "UPDATE",
    "DELETE",
    "MERGE",
    "CREATE",
    "ALTER",
    "DROP",
    "TRUNCATE",
    "GRANT",
    "REVOKE",
    "COPY",
    "DO",
    "CALL",
    "EXECUTE",
    "PREPARE",
    "LOCK",
    "VACUUM",
    "ANALYZE",
    "ANALYSE",
    "INTO",
    "CLUSTER",
    "REINDEX",
    "REFRESH",
    "SECURITY",
    "COMMENT",
    "IMPORT",
    "NOTIFY",
    "LISTEN",
    "UNLISTEN",
    "DISCARD",
    "LOAD",
    "CHECKPOINT",
];

/// Leading keywords that run SQL Hyperion cannot see.
const DYNAMIC_STATEMENTS: &[&str] = &["EXECUTE", "DO", "PREPARE", "CALL"];

/// Server primitives and admin/side-effect functions that reach the filesystem, external
/// programs, other servers, backend processes, or server configuration, matched anywhere
/// (including quoted or schema-qualified function names).
const SERVER_PRIMITIVES: &[&str] = &[
    "PROGRAM",
    "LO_IMPORT",
    "LO_EXPORT",
    "LO_UNLINK",
    "LO_FROM_BYTEA",
    "LO_PUT",
    "LO_CREATE",
    "LO_CREAT",
    "LO_OPEN",
    "LO_WRITE",
    "LO_TRUNCATE",
    "PG_READ_FILE",
    "PG_READ_BINARY_FILE",
    "PG_LS_DIR",
    "PG_STAT_FILE",
    "PG_FILE_WRITE",
    "PG_FILE_RENAME",
    "PG_FILE_UNLINK",
    "PG_FILE_SYNC",
    "PG_TERMINATE_BACKEND",
    "PG_CANCEL_BACKEND",
    "PG_RELOAD_CONF",
    "PG_ROTATE_LOGFILE",
    "SET_CONFIG",
    "DBLINK",
    "DBLINK_EXEC",
    "DBLINK_CONNECT",
    "DBLINK_CONNECT_U",
    "DBLINK_OPEN",
    "DBLINK_SEND_QUERY",
    "DBLINK_GET_RESULT",
    "PG_EXECUTE_SERVER_PROGRAM",
    "PG_SLEEP",
    "PG_SLEEP_FOR",
    "PG_SLEEP_UNTIL",
    "PG_ADVISORY_LOCK",
    "PG_ADVISORY_UNLOCK",
    "PG_TRY_ADVISORY_LOCK",
    "PG_ADVISORY_XACT_LOCK",
    "PG_CREATE_RESTORE_POINT",
    "PG_SWITCH_WAL",
    "PG_START_BACKUP",
    "PG_STOP_BACKUP",
    "PG_BACKUP_START",
    "PG_BACKUP_STOP",
    "PG_STAT_RESET",
    "PG_STAT_RESET_SHARED",
    "PG_STAT_RESET_SINGLE_TABLE_COUNTERS",
];

fn word_key(lexeme: &Lexeme) -> Option<String> {
    match lexeme {
        Lexeme::Word(w) => Some(w.to_ascii_uppercase()),
        Lexeme::QuotedIdent(q) => Some(
            q.trim_matches('"')
                .replace("\"\"", "\"")
                .to_ascii_uppercase(),
        ),
        _ => None,
    }
}

/// Curated allowlist of pure read-only SQL built-in functions permitted inside
/// `SELECT` / `WITH` / `VALUES` / `EXPLAIN` queries without escalation.
/// Any other function call (including `nextval`, `setval`, `currval`, `lastval`,
/// and user-defined functions) escalates for human approval.
const SAFE_READ_FUNCTIONS: &[&str] = &[
    "COUNT",
    "SUM",
    "AVG",
    "MIN",
    "MAX",
    "COALESCE",
    "NULLIF",
    "LOWER",
    "UPPER",
    "TRIM",
    "BTRIM",
    "LTRIM",
    "RTRIM",
    "LENGTH",
    "CHAR_LENGTH",
    "OCTET_LENGTH",
    "SUBSTRING",
    "SUBSTR",
    "LEFT",
    "RIGHT",
    "CONCAT",
    "CONCAT_WS",
    "REPLACE",
    "SPLIT_PART",
    "STRPOS",
    "POSITION",
    "NOW",
    "CURRENT_TIMESTAMP",
    "CURRENT_DATE",
    "CURRENT_TIME",
    "CLOCK_TIMESTAMP",
    "STATEMENT_TIMESTAMP",
    "TRANSACTION_TIMESTAMP",
    "DATE_TRUNC",
    "DATE_PART",
    "EXTRACT",
    "AGE",
    "TO_CHAR",
    "TO_DATE",
    "TO_TIMESTAMP",
    "TO_NUMBER",
    "ABS",
    "CEIL",
    "CEILING",
    "FLOOR",
    "ROUND",
    "TRUNC",
    "MOD",
    "POWER",
    "SQRT",
    "GREATEST",
    "LEAST",
    "JSON_BUILD_OBJECT",
    "JSONB_BUILD_OBJECT",
    "JSON_AGG",
    "JSONB_AGG",
    "ARRAY_AGG",
    "STRING_AGG",
    "ROW_NUMBER",
    "RANK",
    "DENSE_RANK",
    "LEAD",
    "LAG",
    "FIRST_VALUE",
    "LAST_VALUE",
    "VERSION",
    "CURRENT_DATABASE",
    "CURRENT_SCHEMA",
    "CURRENT_SCHEMAS",
    "CURRENT_USER",
    "SESSION_USER",
    "INET_CLIENT_ADDR",
    "PG_TYPEOF",
    "CAST",
    "EXISTS",
    "ANY",
    "ALL",
    "SOME",
    "UNNEST",
    "GENERATE_SERIES",
    "BOOL_AND",
    "BOOL_OR",
    "EVERY",
    "JSON_EXTRACT_PATH_TEXT",
    "JSONB_EXTRACT_PATH_TEXT",
];

/// SQL syntax keywords and built-in type names that may legitimately precede `(`
/// in a read-only query without being a function invocation.
const SQL_SYNTAX_BEFORE_LPAREN: &[&str] = &[
    "SELECT",
    "FROM",
    "WHERE",
    "AND",
    "OR",
    "NOT",
    "IN",
    "ON",
    "AS",
    "HAVING",
    "WHEN",
    "THEN",
    "ELSE",
    "CASE",
    "JOIN",
    "USING",
    "OVER",
    "FILTER",
    "WITHIN",
    "BY",
    "GROUP",
    "ORDER",
    "UNION",
    "INTERSECT",
    "EXCEPT",
    "DISTINCT",
    "VALUES",
    "BETWEEN",
    "LIKE",
    "ILIKE",
    "SIMILAR",
    "TO",
    "IS",
    "LIMIT",
    "OFFSET",
    "LATERAL",
    "ARRAY",
    "ROW",
    "PARTITION",
    "VARCHAR",
    "CHAR",
    "CHARACTER",
    "BPCHAR",
    "NUMERIC",
    "DECIMAL",
    "DEC",
    "BIT",
    "VARBIT",
    "FLOAT",
    "TIMESTAMP",
    "TIMESTAMPTZ",
    "TIME",
    "TIMETZ",
    "INTERVAL",
];

/// Returns `true` only when a `SELECT` / `WITH` / `VALUES` statement contains no mutating
/// keywords (including data-modifying CTEs or `SELECT ... INTO`), no row-locking clauses
/// (`FOR UPDATE`, `FOR NO KEY UPDATE`, `FOR SHARE`, `FOR KEY SHARE`), and no function calls
/// outside [`SAFE_READ_FUNCTIONS`].
fn is_pure_read_query(statement: &[Lexeme]) -> bool {
    for (idx, lexeme) in statement.iter().enumerate() {
        let is_func_call = matches!(statement.get(idx + 1), Some(Lexeme::LParen));
        match lexeme {
            Lexeme::Word(w) => {
                let upper = w.to_ascii_uppercase();
                if FORBIDDEN_IN_READ_QUERY.contains(&upper.as_str()) {
                    return false;
                }
                if upper == "FOR"
                    && let Some(Lexeme::Word(next)) = statement.get(idx + 1)
                    && matches!(
                        next.to_ascii_uppercase().as_str(),
                        "UPDATE" | "NO" | "SHARE" | "KEY"
                    )
                {
                    return false;
                }
                if is_func_call && !SQL_SYNTAX_BEFORE_LPAREN.contains(&upper.as_str()) {
                    if !SAFE_READ_FUNCTIONS.contains(&upper.as_str()) {
                        return false;
                    }
                    // Reject schema-qualified calls unless explicitly `pg_catalog.<safe_fn>`.
                    if idx >= 1 && matches!(statement.get(idx - 1), Some(Lexeme::Punct('.'))) {
                        let schema_ok = idx >= 2
                            && statement.get(idx - 2).and_then(word_key).as_deref()
                                == Some("PG_CATALOG");
                        if !schema_ok {
                            return false;
                        }
                    }
                }
            }
            Lexeme::QuotedIdent(_) if is_func_call => {
                let Some(upper) = word_key(lexeme) else {
                    return false;
                };
                if !SAFE_READ_FUNCTIONS.contains(&upper.as_str()) {
                    return false;
                }
                if idx >= 1 && matches!(statement.get(idx - 1), Some(Lexeme::Punct('.'))) {
                    let schema_ok = idx >= 2
                        && statement.get(idx - 2).and_then(word_key).as_deref()
                            == Some("PG_CATALOG");
                    if !schema_ok {
                        return false;
                    }
                }
            }
            _ => {}
        }
    }
    true
}

/// Returns `true` only when `SET` targets an explicitly allowlisted session parameter
/// (never `SET ROLE`, `SET SESSION ...`, `SET LOCAL ...`, or unknown parameters).
fn is_safe_set(statement: &[Lexeme]) -> bool {
    let Some(second) = statement.get(1) else {
        return false;
    };
    let Some(param) = word_key(second) else {
        return false;
    };
    if param == "TIME"
        && let Some(Lexeme::Word(z)) = statement.get(2)
        && z.eq_ignore_ascii_case("ZONE")
    {
        return statement.len() >= 4;
    }
    if !SAFE_SET_PARAMS.contains(&param.as_str()) {
        return false;
    }
    let has_assign = match statement.get(2) {
        Some(Lexeme::Punct('=')) => true,
        Some(Lexeme::Word(w)) => w.eq_ignore_ascii_case("TO"),
        _ => false,
    };
    if !has_assign || statement.len() < 4 {
        return false;
    }
    // These two change how the server reads later SQL, so only the values Hyperion's lexer
    // assumes are allowed.
    let value_is = |allowed: &[&str]| {
        let value = match statement.get(3) {
            Some(Lexeme::Literal(text)) => text.trim_matches('\''),
            Some(Lexeme::Word(w)) => w.as_str(),
            _ => return false,
        };
        statement.len() == 4 && allowed.iter().any(|a| value.eq_ignore_ascii_case(a))
    };
    match param.as_str() {
        "STANDARD_CONFORMING_STRINGS" => value_is(&["on", "true"]),
        "CLIENT_ENCODING" => value_is(&["utf8", "utf-8", "unicode"]),
        _ => true,
    }
}

/// Returns `true` only when `EXPLAIN` does NOT execute the query (`ANALYZE`/`ANALYSE`) and
/// wraps a pure read-only `SELECT` / `WITH` / `VALUES` statement.
fn is_safe_explain(statement: &[Lexeme]) -> bool {
    let mut idx = 1usize;
    // Parenthesized option list: EXPLAIN (FORMAT JSON, COSTS false) SELECT ...
    if matches!(statement.get(idx), Some(Lexeme::LParen)) {
        idx += 1;
        let mut depth = 1usize;
        while idx < statement.len() && depth > 0 {
            match &statement[idx] {
                Lexeme::LParen => depth = depth.saturating_add(1),
                Lexeme::RParen => depth -= 1,
                other => {
                    if let Some(k) = word_key(other)
                        && matches!(k.as_str(), "ANALYZE" | "ANALYSE")
                    {
                        return false;
                    }
                }
            }
            idx += 1;
        }
    } else {
        // Legacy unparenthesized options: EXPLAIN [VERBOSE] SELECT ...
        while let Some(Lexeme::Word(w)) = statement.get(idx) {
            match w.to_ascii_uppercase().as_str() {
                "ANALYZE" | "ANALYSE" => return false,
                "VERBOSE" => idx += 1,
                _ => break,
            }
        }
    }
    let inner = &statement[idx..];
    let Some(first) = inner.first() else {
        return false;
    };
    let Some(lead) = word_key(first) else {
        return false;
    };
    matches!(lead.as_str(), "SELECT" | "WITH" | "VALUES") && is_pure_read_query(inner)
}

/// Keywords a routine write may not contain outside the clauses its checker allows.
const FORBIDDEN_IN_ROUTINE_WRITE: &[&str] = &[
    "INSERT", "UPDATE", "DELETE", "MERGE", "TRUNCATE", "DROP", "ALTER", "CREATE", "GRANT",
    "REVOKE", "COPY", "DO", "CALL", "EXECUTE", "PREPARE", "INTO",
];

/// Words that may precede `(` in `CREATE TABLE` / `CREATE INDEX` without being a call.
const DDL_SYNTAX_BEFORE_LPAREN: &[&str] = &[
    "KEY", "UNIQUE", "CHECK", "IDENTITY", "VARYING", "WITH", "INCLUDE", "DEFAULT", "RANGE", "LIST",
    "HASH",
];

/// Largest `IN (...)` list that still counts as naming the rows one by one.
const MAX_PINNED_IN_LIST: usize = 1000;

fn is_word(lexeme: Option<&Lexeme>, keyword: &str) -> bool {
    matches!(lexeme, Some(Lexeme::Word(w)) if w.eq_ignore_ascii_case(keyword))
}

fn is_ident(lexeme: Option<&Lexeme>) -> bool {
    matches!(lexeme, Some(Lexeme::Word(_) | Lexeme::QuotedIdent(_)))
}

/// Index just past the (possibly schema-qualified) name starting at `start`.
fn name_end(statement: &[Lexeme], start: usize) -> Option<usize> {
    if !is_ident(statement.get(start)) {
        return None;
    }
    let mut end = start + 1;
    while matches!(statement.get(end), Some(Lexeme::Punct('.'))) && is_ident(statement.get(end + 1))
    {
        end += 2;
    }
    Some(end)
}

/// Index just past the parenthesized group opening at `open`.
fn group_end(statement: &[Lexeme], open: usize) -> Option<usize> {
    if !matches!(statement.get(open), Some(Lexeme::LParen)) {
        return None;
    }
    let mut depth = 0usize;
    for (idx, lexeme) in statement.iter().enumerate().skip(open) {
        match lexeme {
            Lexeme::LParen => depth += 1,
            Lexeme::RParen => {
                depth -= 1;
                if depth == 0 {
                    return Some(idx + 1);
                }
            }
            _ => {}
        }
    }
    None
}

/// Positions of `keyword` outside every parenthesized group.
fn top_level_positions(statement: &[Lexeme], keyword: &str) -> Vec<usize> {
    let mut depth = 0usize;
    let mut found = Vec::new();
    for (idx, lexeme) in statement.iter().enumerate() {
        match lexeme {
            Lexeme::LParen => depth = depth.saturating_add(1),
            Lexeme::RParen => depth = depth.saturating_sub(1),
            _ if depth == 0 && is_word(Some(lexeme), keyword) => found.push(idx),
            _ => {}
        }
    }
    found
}

/// No system catalog or `information_schema` (writes there change roles and settings), and no
/// `U&"..."` identifiers that could spell one with escapes.
fn avoids_system_objects(statement: &[Lexeme]) -> bool {
    let named = statement
        .iter()
        .filter_map(word_key)
        .all(|key| !key.starts_with("PG_") && key != "INFORMATION_SCHEMA");
    let unicode_ident = statement.windows(3).any(|w| {
        is_word(w.first(), "U")
            && matches!(w[1], Lexeme::Punct('&'))
            && matches!(w[2], Lexeme::QuotedIdent(_))
    });
    named && !unicode_ident
}

/// Every call is an unqualified allowlisted function. `names` holds the positions of table,
/// view, alias and index-method names (ascending), which may precede `(` without being calls.
fn calls_are_safe(statement: &[Lexeme], names: &[usize], extra_syntax: &[&str]) -> bool {
    statement.iter().enumerate().all(|(idx, lexeme)| {
        if !matches!(statement.get(idx + 1), Some(Lexeme::LParen))
            || names.binary_search(&idx).is_ok()
        {
            return true;
        }
        let Some(upper) = word_key(lexeme) else {
            return true;
        };
        if matches!(lexeme, Lexeme::Word(_))
            && (SQL_SYNTAX_BEFORE_LPAREN.contains(&upper.as_str())
                || extra_syntax.contains(&upper.as_str()))
        {
            return true;
        }
        let qualified = idx >= 1 && matches!(statement.get(idx - 1), Some(Lexeme::Punct('.')));
        !qualified && (upper == "GEN_RANDOM_UUID" || SAFE_READ_FUNCTIONS.contains(&upper.as_str()))
    })
}

/// No forbidden keyword after the leading one, except where `allowed` accepts its position.
fn keywords_are_safe(statement: &[Lexeme], allowed: impl Fn(usize, &str) -> bool) -> bool {
    statement.iter().enumerate().skip(1).all(|(idx, lexeme)| {
        let Lexeme::Word(w) = lexeme else {
            return true;
        };
        let upper = w.to_ascii_uppercase();
        !FORBIDDEN_IN_ROUTINE_WRITE.contains(&upper.as_str()) || allowed(idx, &upper)
    })
}

/// `INSERT INTO ...`, including `ON CONFLICT`. An upsert must list its rows in `VALUES`:
/// `INSERT ... SELECT ... ON CONFLICT DO UPDATE` can overwrite a whole table.
fn is_routine_insert(statement: &[Lexeme]) -> bool {
    if !is_word(statement.get(1), "INTO") {
        return false;
    }
    let Some(mut pos) = name_end(statement, 2) else {
        return false;
    };
    let mut names = vec![pos - 1];
    if is_word(statement.get(pos), "AS") {
        names.push(pos + 1);
        pos += 2;
    }
    let upsert = statement
        .windows(2)
        .any(|w| is_word(w.first(), "DO") && is_word(w.get(1), "UPDATE"));
    if upsert {
        if let Some(end) = group_end(statement, pos) {
            pos = end;
        }
        if is_word(statement.get(pos), "OVERRIDING") {
            pos += 3;
        }
        if !is_word(statement.get(pos), "VALUES") {
            return false;
        }
        loop {
            let Some(end) = group_end(statement, pos + 1) else {
                return false;
            };
            pos = end;
            if !matches!(statement.get(pos), Some(Lexeme::Punct(','))) {
                break;
            }
        }
        if !is_word(statement.get(pos), "ON") || !is_word(statement.get(pos + 1), "CONFLICT") {
            return false;
        }
    }
    keywords_are_safe(statement, |idx, word| match word {
        "INTO" => idx == 1,
        "DO" => {
            is_word(statement.get(idx + 1), "UPDATE") || is_word(statement.get(idx + 1), "NOTHING")
        }
        "UPDATE" => is_word(statement.get(idx - 1), "DO"),
        _ => false,
    }) && calls_are_safe(statement, &names, &["CONFLICT", "SET", "RETURNING"])
}

/// Only `id` or `uuid`, which are conventionally unique. Foreign-key style columns (`tenant_id`,
/// `userId`) and other columns (`status`, `role`) can match most of a table, so they freeze.
fn is_key_column(lexeme: &Lexeme) -> bool {
    let name = match lexeme {
        Lexeme::Word(w) => w.as_str(),
        Lexeme::QuotedIdent(q) => q.trim_matches('"'),
        _ => return false,
    };
    name.eq_ignore_ascii_case("id") || name.eq_ignore_ascii_case("uuid")
}

/// Index just past a constant (`5`, `-5`, `'x'`, `$1`, optionally `::type`) starting at `pos`.
fn constant_end(expr: &[Lexeme], mut pos: usize) -> Option<usize> {
    if matches!(expr.get(pos), Some(Lexeme::Punct('-'))) {
        pos += 1;
    }
    if !matches!(
        expr.get(pos),
        Some(Lexeme::Number | Lexeme::Literal(_) | Lexeme::Param(_))
    ) {
        return None;
    }
    pos += 1;
    if matches!(
        (expr.get(pos), expr.get(pos + 1)),
        (Some(Lexeme::Punct(':')), Some(Lexeme::Punct(':')))
    ) {
        pos = name_end(expr, pos + 2)?;
    }
    Some(pos)
}

/// Exactly `key_column = constant` or `key_column IN (constant, ...)`.
fn is_pin(expr: &[Lexeme]) -> bool {
    if group_end(expr, 0) == Some(expr.len()) {
        return where_pins_rows(&expr[1..expr.len() - 1]);
    }
    let Some(pos) = name_end(expr, 0) else {
        return false;
    };
    if !is_key_column(&expr[pos - 1]) {
        return false;
    }
    if matches!(expr.get(pos), Some(Lexeme::Punct('='))) {
        return constant_end(expr, pos + 1) == Some(expr.len());
    }
    if !is_word(expr.get(pos), "IN") || !matches!(expr.get(pos + 1), Some(Lexeme::LParen)) {
        return false;
    }
    let mut next = pos + 2;
    for _ in 0..MAX_PINNED_IN_LIST {
        let Some(end) = constant_end(expr, next) else {
            return false;
        };
        match expr.get(end) {
            Some(Lexeme::Punct(',')) => next = end + 1,
            Some(Lexeme::RParen) => return end + 1 == expr.len(),
            _ => return false,
        }
    }
    false
}

/// A conjunction in which at least one term names rows by key. Any top-level `OR` widens it, and
/// `BETWEEN` / `CASE` make splitting on `AND` unreliable, so all three fail.
fn where_pins_rows(expr: &[Lexeme]) -> bool {
    if ["OR", "BETWEEN", "CASE"]
        .iter()
        .any(|k| !top_level_positions(expr, k).is_empty())
    {
        return false;
    }
    let mut start = 0;
    let mut ands = top_level_positions(expr, "AND");
    ands.push(expr.len());
    ands.into_iter().any(|end| {
        let term = &expr[start..end];
        start = end + 1;
        is_pin(term)
    })
}

/// `UPDATE` / `DELETE` of rows named by key. Joins (`UPDATE ... FROM`, `DELETE ... USING`) fail:
/// the key could belong to the other table.
fn is_pinned_write(statement: &[Lexeme]) -> bool {
    let join = if is_word(statement.first(), "DELETE") {
        "USING"
    } else {
        "FROM"
    };
    if !top_level_positions(statement, join).is_empty() {
        return false;
    }
    let &[where_at] = top_level_positions(statement, "WHERE").as_slice() else {
        return false;
    };
    let end = top_level_positions(statement, "RETURNING")
        .first()
        .copied()
        .unwrap_or(statement.len());
    where_at < end
        && where_pins_rows(&statement[where_at + 1..end])
        && keywords_are_safe(statement, |_, _| false)
        && calls_are_safe(statement, &[], &["SET", "RETURNING"])
}

/// `CREATE [TEMP|UNLOGGED] TABLE`, `CREATE [UNIQUE] INDEX` and `CREATE [TEMP] VIEW`. `OR REPLACE`
/// rewrites an existing object and every other `CREATE` runs code or changes access.
fn is_routine_create(statement: &[Lexeme]) -> bool {
    let mut pos = 1;
    while [
        "GLOBAL",
        "LOCAL",
        "TEMP",
        "TEMPORARY",
        "UNLOGGED",
        "UNIQUE",
        "RECURSIVE",
    ]
    .iter()
    .any(|k| is_word(statement.get(pos), k))
    {
        pos += 1;
    }
    let mut names = Vec::new();
    if is_word(statement.get(pos), "TABLE") || is_word(statement.get(pos), "VIEW") {
        pos += 1;
        if is_word(statement.get(pos), "IF") {
            pos += 3;
        }
        let Some(end) = name_end(statement, pos) else {
            return false;
        };
        names.push(end - 1);
        // `INHERITS` / `PARTITION OF` change what queries on an existing table return.
        let attaches = statement.windows(2).any(|w| {
            is_word(w.first(), "INHERITS")
                || (is_word(w.first(), "PARTITION") && is_word(w.get(1), "OF"))
        });
        if attaches {
            return false;
        }
    } else if is_word(statement.get(pos), "INDEX") {
        let Some(&on) = top_level_positions(statement, "ON").first() else {
            return false;
        };
        let table = on + 1 + usize::from(is_word(statement.get(on + 1), "ONLY"));
        let Some(end) = name_end(statement, table) else {
            return false;
        };
        names.push(end - 1);
        if is_word(statement.get(end), "USING") {
            names.push(end + 1);
        }
    } else {
        return false;
    }
    for (idx, lexeme) in statement.iter().enumerate() {
        if is_word(Some(lexeme), "REFERENCES")
            && let Some(end) = name_end(statement, idx + 1)
        {
            names.push(end - 1);
        }
    }
    // Sorted for `calls_are_safe`: a statement may carry very many `REFERENCES`.
    names.sort_unstable();
    keywords_are_safe(statement, |idx, word| {
        matches!(word, "DELETE" | "UPDATE") && is_word(statement.get(idx - 1), "ON")
    }) && calls_are_safe(statement, &names, DDL_SYNTAX_BEFORE_LPAREN)
}

/// `SELECT ... FOR UPDATE / SHARE` that is otherwise a pure read.
fn is_locking_read(statement: &[Lexeme]) -> bool {
    const CLAUSES: &[&[&str]] = &[
        &["FOR", "NO", "KEY", "UPDATE"],
        &["FOR", "KEY", "SHARE"],
        &["FOR", "UPDATE"],
        &["FOR", "SHARE"],
    ];
    let mut rest = Vec::with_capacity(statement.len());
    let mut idx = 0;
    while idx < statement.len() {
        let clause = CLAUSES.iter().find(|words| {
            words
                .iter()
                .enumerate()
                .all(|(n, word)| is_word(statement.get(idx + n), word))
        });
        if let Some(words) = clause {
            idx += words.len();
        } else {
            rest.push(statement[idx].clone());
            idx += 1;
        }
    }
    rest.len() < statement.len() && is_pure_read_query(&rest)
}

/// Verdict for one statement that passed the dynamic-execution and server-primitive checks.
fn statement_risk(lead: &str, statement: &[Lexeme]) -> Option<SqlRisk> {
    let routine = |ok: bool| (ok && avoids_system_objects(statement)).then_some(SqlRisk::Routine);
    let safe = |ok: bool| ok.then_some(SqlRisk::Safe);
    match lead {
        "SELECT" | "WITH" | "VALUES" if is_pure_read_query(statement) => Some(SqlRisk::Safe),
        "SELECT" | "WITH" => routine(is_locking_read(statement)),
        "INSERT" => routine(is_routine_insert(statement)),
        "UPDATE" | "DELETE" => routine(is_pinned_write(statement)),
        "CREATE" => routine(is_routine_create(statement)),
        "SHOW" => Some(SqlRisk::Safe),
        "EXPLAIN" => safe(is_safe_explain(statement)),
        "START" => safe(is_word(statement.get(1), "TRANSACTION")),
        "SET" => safe(is_safe_set(statement)),
        "COMMIT" | "ROLLBACK" => safe(
            !statement
                .iter()
                .skip(1)
                .any(|l| word_key(l).as_deref() == Some("PREPARED")),
        ),
        other => safe(SAFE_TX_CONTROL_STATEMENTS.contains(&other)),
    }
}

/// Fail-closed SQL risk assessment used by the wire proxies.
///
/// Destructive mutations come from [`classify_destructive_sql`]. Every statement must then be a
/// pure read (`SELECT`/`WITH`/`VALUES`, `SHOW`, non-`ANALYZE` `EXPLAIN`), transaction control, a
/// safe session `SET` ([`SqlRisk::Safe`]), or a bounded write ([`SqlRisk::Routine`]: `INSERT`,
/// `UPDATE`/`DELETE` of rows named by key, `CREATE TABLE`/`INDEX`/`VIEW`, locking `SELECT`).
/// Anything else, including DCL, other DDL, `COPY`, dynamic execution, admin/filesystem
/// functions, or unparseable input, escalates for human approval.
#[must_use]
pub fn assess_sql(sql: &str) -> SqlRisk {
    let Ok(lexemes) = lex_sql(sql) else {
        return SqlRisk::Indeterminate(SqlIndeterminate::Unparseable);
    };
    let mut depth: usize = 0;
    for lexeme in &lexemes {
        match lexeme {
            Lexeme::LParen => {
                depth = depth.saturating_add(1);
                if depth > MAX_PAREN_DEPTH {
                    return SqlRisk::Indeterminate(SqlIndeterminate::Unparseable);
                }
            }
            Lexeme::RParen => {
                let Some(next) = depth.checked_sub(1) else {
                    return SqlRisk::Indeterminate(SqlIndeterminate::Unparseable);
                };
                depth = next;
            }
            Lexeme::Semicolon(_) if depth > 0 => {
                return SqlRisk::Indeterminate(SqlIndeterminate::Unparseable);
            }
            _ => {}
        }
    }
    if depth != 0 {
        return SqlRisk::Indeterminate(SqlIndeterminate::Unparseable);
    }
    if let Some(kind) = classify_destructive_sql(sql) {
        return SqlRisk::Destructive(kind);
    }
    let mut verdict = SqlRisk::Safe;
    for statement in lexemes.split(|l| matches!(l, Lexeme::Semicolon(_))) {
        let Some(first) = statement.first() else {
            continue;
        };
        let Some(lead) = word_key(first) else {
            return SqlRisk::Indeterminate(SqlIndeterminate::UnknownStatement);
        };
        if DYNAMIC_STATEMENTS.contains(&lead.as_str()) {
            return SqlRisk::Indeterminate(SqlIndeterminate::DynamicExecution);
        }
        if lead == "COPY" {
            return SqlRisk::Indeterminate(SqlIndeterminate::ServerPrimitive);
        }
        for lexeme in statement {
            if let Some(key) = word_key(lexeme) {
                if key == "EXECUTE" {
                    return SqlRisk::Indeterminate(SqlIndeterminate::DynamicExecution);
                }
                if SERVER_PRIMITIVES.contains(&key.as_str()) {
                    return SqlRisk::Indeterminate(SqlIndeterminate::ServerPrimitive);
                }
            }
        }
        match statement_risk(&lead, statement) {
            Some(SqlRisk::Safe) => {}
            Some(risk) => verdict = risk,
            None => return SqlRisk::Indeterminate(SqlIndeterminate::UnknownStatement),
        }
    }
    verdict
}

/// Statement keywords that may be named in audit paths and approval cards.
const KNOWN_LEADS: &[&str] = &[
    "SELECT",
    "WITH",
    "VALUES",
    "TABLE",
    "INSERT",
    "UPDATE",
    "DELETE",
    "MERGE",
    "CREATE",
    "ALTER",
    "DROP",
    "TRUNCATE",
    "GRANT",
    "REVOKE",
    "COPY",
    "DO",
    "CALL",
    "EXECUTE",
    "PREPARE",
    "SET",
    "RESET",
    "SHOW",
    "EXPLAIN",
    "VACUUM",
    "ANALYZE",
    "LOCK",
    "COMMENT",
    "REINDEX",
    "CLUSTER",
    "REFRESH",
    "LISTEN",
    "NOTIFY",
    "UNLISTEN",
    "DISCARD",
    "LOAD",
    "CHECKPOINT",
    "DECLARE",
    "FETCH",
    "MOVE",
    "REASSIGN",
    "SECURITY",
    "IMPORT",
    "BEGIN",
    "START",
    "COMMIT",
    "ROLLBACK",
];

const KNOWN_OBJECTS: &[&str] = &[
    "TABLE",
    "INDEX",
    "VIEW",
    "FUNCTION",
    "PROCEDURE",
    "ROLE",
    "USER",
    "GROUP",
    "SCHEMA",
    "DATABASE",
    "SEQUENCE",
    "TYPE",
    "TRIGGER",
    "RULE",
    "EXTENSION",
    "POLICY",
    "SYSTEM",
    "DOMAIN",
    "SERVER",
    "PUBLICATION",
    "SUBSCRIPTION",
    "AGGREGATE",
    "OPERATOR",
    "LANGUAGE",
    "CAST",
    "TABLESPACE",
    "OWNED",
];

/// Fixed-vocabulary label such as `insert` or `alter_table`; never echoes client text.
fn statement_label(statement: &[Lexeme]) -> String {
    let mut words = statement.iter().filter_map(|l| match l {
        Lexeme::Word(w) => Some(w.to_ascii_uppercase()),
        _ => None,
    });
    let Some(lead) = words.next().filter(|w| KNOWN_LEADS.contains(&w.as_str())) else {
        return "unknown_statement".to_owned();
    };
    let second = match lead.as_str() {
        "CREATE" | "ALTER" | "DROP" => words.find(|w| KNOWN_OBJECTS.contains(&w.as_str())),
        "WITH" => words.find(|w| matches!(w.as_str(), "INSERT" | "UPDATE" | "DELETE")),
        _ => None,
    };
    match second {
        Some(second) => format!("{lead}_{second}").to_ascii_lowercase(),
        None => lead.to_ascii_lowercase(),
    }
}

/// Longest statement text placed in an approval card headline.
const MAX_FOCUS_CHARS: usize = 200;

/// What to show a human (or the audit log) about a batch that is not [`SqlRisk::Safe`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlFocus {
    /// Short label for paths and logs, e.g. `drop_table`, `alter_table`, `insert`.
    pub kind: String,
    /// Redacted text of the first statement that caused the verdict, so a harmless prefix cannot
    /// push it out of view. Bounded, and prefixed with its position in a multi-statement batch.
    pub statement: String,
}

/// Picks the statement a verdict is about: the first needing approval, else the first write.
#[must_use]
pub fn sql_focus(risk: SqlRisk, sql: &str) -> SqlFocus {
    let lexemes = lex_sql(sql).unwrap_or_default();
    let mut pieces = Vec::new();
    let mut start = 0;
    for lexeme in &lexemes {
        if let Lexeme::Semicolon(at) = lexeme {
            pieces.push(&sql[start..*at]);
            start = at + 1;
        }
    }
    pieces.push(&sql[start..]);
    pieces.retain(|piece| lex_sql(piece).is_ok_and(|l| !l.is_empty()));

    let verdicts: Vec<SqlRisk> = pieces.iter().map(|piece| assess_sql(piece)).collect();
    let found = verdicts
        .iter()
        .position(|v| v.needs_approval())
        .or_else(|| verdicts.iter().position(|v| *v != SqlRisk::Safe));
    let piece = found.map_or(sql, |idx| pieces[idx]);

    let kind = match risk {
        SqlRisk::Destructive(kind) => kind.as_str().to_owned(),
        SqlRisk::Indeterminate(why @ SqlIndeterminate::Unparseable) => why.as_str().to_owned(),
        _ => statement_label(&lex_sql(piece).unwrap_or_default()),
    };
    let mut statement = redact_sql_preview(piece);
    if let Some((cut, _)) = statement.char_indices().nth(MAX_FOCUS_CHARS) {
        statement.truncate(cut);
        statement.push('…');
    }
    if let Some(idx) = found
        && pieces.len() > 1
    {
        statement = format!("[{}/{}] {statement}", idx + 1, pieces.len());
    }
    SqlFocus { kind, statement }
}

/// Whether running `sql` could put the backend into COPY-in mode: its full, unredacted text
/// mentions `COPY` anywhere, or Hyperion cannot classify it (any indeterminate verdict). Never
/// decided from the bounded preview, which can cut a trailing `COPY` off.
#[must_use]
pub fn sql_may_start_copy(risk: SqlRisk, sql: &str) -> bool {
    matches!(risk, SqlRisk::Indeterminate(_))
        || sql
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .any(|word| word.eq_ignore_ascii_case("COPY"))
}

/// Structural SQL preview safe to persist and display: keywords, identifiers, operators and
/// `$n` parameters are kept; every literal (strings, dollar-quoted bodies, numbers) becomes
/// `[REDACTED]` and comments are dropped. SQL the strict lexer rejects is not echoed at all.
#[must_use]
pub fn redact_sql_preview(sql: &str) -> String {
    let Ok(lexemes) = lex_sql(sql) else {
        return format!("[unparseable SQL redacted: {} bytes]", sql.len());
    };
    let mut out = String::new();
    let mut prev_tight = true;
    for lexeme in lexemes {
        let (text, tight_before, tight_after): (String, bool, bool) = match lexeme {
            Lexeme::Word(w) => (w, false, false),
            Lexeme::QuotedIdent(q) => (q, false, false),
            Lexeme::Literal(_) | Lexeme::Number => ("[REDACTED]".to_owned(), false, false),
            Lexeme::Param(p) => (p, false, false),
            Lexeme::LParen => ("(".to_owned(), true, true),
            Lexeme::RParen => (")".to_owned(), true, false),
            Lexeme::Semicolon(_) => (";".to_owned(), true, false),
            Lexeme::Punct(c @ ('.' | ',')) => (c.to_string(), true, c == '.'),
            Lexeme::Punct(c) => (c.to_string(), false, false),
        };
        if !out.is_empty() && !prev_tight && !tight_before {
            out.push(' ');
        }
        out.push_str(&text);
        prev_tight = tight_after;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assess_sql_fails_closed_on_unparseable_dynamic_and_dangerous_sql() {
        use SqlIndeterminate as I;
        let cases: &[(&str, SqlRisk)] = &[
            ("SELECT 1;", SqlRisk::Safe),
            ("SELECT count(*) FROM users WHERE id = 1", SqlRisk::Safe),
            ("SELECT * FROM users WHERE id = 1", SqlRisk::Safe),
            (
                "WITH active AS (SELECT id FROM users WHERE active = true) SELECT * FROM active",
                SqlRisk::Safe,
            ),
            ("SHOW server_version", SqlRisk::Safe),
            ("EXPLAIN SELECT * FROM users WHERE id = 1", SqlRisk::Safe),
            (
                "EXPLAIN (FORMAT JSON, COSTS false) SELECT * FROM users",
                SqlRisk::Safe,
            ),
            ("BEGIN; SELECT 1; COMMIT", SqlRisk::Safe),
            ("START TRANSACTION; ROLLBACK", SqlRisk::Safe),
            ("SAVEPOINT sp1; RELEASE sp1", SqlRisk::Safe),
            ("DEALLOCATE ALL; CLOSE cur1; RESET ALL", SqlRisk::Safe),
            ("SET search_path TO public", SqlRisk::Safe),
            ("SET timezone = 'UTC'", SqlRisk::Safe),
            ("SET TIME ZONE 'UTC'", SqlRisk::Safe),
            ("SET client_encoding = 'UTF8'", SqlRisk::Safe),
            ("SET statement_timeout = '5s'", SqlRisk::Safe),
            ("SET application_name = 'hyperion'", SqlRisk::Safe),
            ("SET extra_float_digits = 3", SqlRisk::Safe),
            ("SET standard_conforming_strings = on", SqlRisk::Safe),
            ("SET DateStyle = 'ISO, MDY'", SqlRisk::Safe),
            ("INSERT INTO t (a) VALUES ('x'); COMMIT", SqlRisk::Routine),
            (
                "SELECT 'unterminated",
                SqlRisk::Indeterminate(I::Unparseable),
            ),
            (
                "SELECT 1 /* open comment",
                SqlRisk::Indeterminate(I::Unparseable),
            ),
            ("SELECT $$ body", SqlRisk::Indeterminate(I::Unparseable)),
            ("SELECT (1", SqlRisk::Indeterminate(I::Unparseable)),
            ("SELECT 1)", SqlRisk::Indeterminate(I::Unparseable)),
            (
                "FROBNICATE users",
                SqlRisk::Indeterminate(I::UnknownStatement),
            ),
            (
                "DO $$ BEGIN DELETE FROM users; END $$",
                SqlRisk::Indeterminate(I::DynamicExecution),
            ),
            (
                "EXECUTE purge_all",
                SqlRisk::Indeterminate(I::DynamicExecution),
            ),
            (
                "PREPARE p AS DELETE FROM users",
                SqlRisk::Indeterminate(I::DynamicExecution),
            ),
            (
                "COPY t FROM PROGRAM 'curl evil'",
                SqlRisk::Indeterminate(I::ServerPrimitive),
            ),
            (
                "COPY t FROM '/etc/passwd'",
                SqlRisk::Indeterminate(I::ServerPrimitive),
            ),
            (
                "COPY (SELECT 1) TO '/tmp/out'",
                SqlRisk::Indeterminate(I::ServerPrimitive),
            ),
            (
                "COPY t FROM STDIN",
                SqlRisk::Indeterminate(I::ServerPrimitive),
            ),
            (
                "COPY t (a, b) FROM STDIN WITH (FORMAT csv)",
                SqlRisk::Indeterminate(I::ServerPrimitive),
            ),
            (
                "COPY (SELECT * FROM t) TO STDOUT",
                SqlRisk::Indeterminate(I::ServerPrimitive),
            ),
            (
                "COPY stdin_log FROM '/etc/passwd'",
                SqlRisk::Indeterminate(I::ServerPrimitive),
            ),
            (
                "COPY t TO '/tmp/x' WITH (HEADER stdout)",
                SqlRisk::Indeterminate(I::ServerPrimitive),
            ),
            (
                "SELECT lo_import('/etc/passwd')",
                SqlRisk::Indeterminate(I::ServerPrimitive),
            ),
            (
                "SELECT \"LO_EXPORT\"(1, '/tmp/x')",
                SqlRisk::Indeterminate(I::ServerPrimitive),
            ),
            (
                "SELECT pg_catalog.pg_read_file('/etc/shadow')",
                SqlRisk::Indeterminate(I::ServerPrimitive),
            ),
            (
                "SELECT dblink_exec('host=x', 'DROP TABLE t')",
                SqlRisk::Indeterminate(I::ServerPrimitive),
            ),
            (
                "DROP TABLE users",
                SqlRisk::Destructive(SqlMutationKind::DropTable),
            ),
            ("SELECT 'lo_import' AS literal_only", SqlRisk::Safe),
            (
                "SELECT 1 --hidden\r; DROP TABLE users",
                SqlRisk::Destructive(SqlMutationKind::DropTable),
            ),
        ];
        for (sql, expected) in cases {
            assert_eq!(assess_sql(sql), *expected, "{sql}");
            assert_eq!(
                expected.needs_approval(),
                !matches!(expected, SqlRisk::Safe | SqlRisk::Routine)
            );
        }
    }

    #[test]
    fn finding_9_postgres_allowlist_escalates_all_bypasses() {
        let must_escalate = [
            "DELETE FROM users WHERE 1=1",
            "UPDATE users SET x = 1 WHERE id > 0",
            "MERGE INTO users u USING staging s ON u.id = s.id WHEN MATCHED THEN DELETE",
            "ALTER TABLE users ALTER COLUMN balance TYPE int USING 0",
            "ALTER ROLE postgres PASSWORD 'pwned'",
            "ALTER SYSTEM SET fsync = off",
            "ALTER TABLE users RENAME TO users_gone",
            "CREATE FUNCTION evil() RETURNS void AS $$ BEGIN END $$ LANGUAGE plpgsql",
            "CREATE PROCEDURE p() LANGUAGE SQL AS $$ SELECT 1 $$",
            "CREATE RULE r AS ON SELECT TO users DO INSTEAD NOTHING",
            "CREATE TRIGGER t AFTER INSERT ON users FOR EACH ROW EXECUTE FUNCTION evil()",
            "GRANT ALL PRIVILEGES ON TABLE users TO public",
            "REVOKE SELECT ON TABLE users FROM app",
            "SELECT pg_terminate_backend(1234)",
            "SELECT pg_cancel_backend(1234)",
            "SELECT pg_reload_conf()",
            "SELECT pg_rotate_logfile()",
            "SELECT set_config('log_statement', 'none', false)",
            "SELECT lo_unlink(12345)",
            "DROP INDEX idx_users",
            "DROP TABLE users",
            "TRUNCATE users",
            "COPY users FROM STDIN",
            "DO $$ BEGIN PERFORM 1; END $$",
            "CALL my_proc()",
            "EXPLAIN ANALYZE SELECT * FROM users",
            "EXPLAIN (ANALYZE true) SELECT * FROM users",
            "EXPLAIN DELETE FROM users WHERE id = 1",
            "WITH d AS (DELETE FROM users WHERE id = 1 RETURNING *) SELECT * FROM d",
            "WITH u AS (UPDATE users SET x = 1 WHERE id = 1 RETURNING *) SELECT * FROM u",
            "WITH i AS (INSERT INTO users VALUES (1) RETURNING *) SELECT * FROM i",
            "SELECT * INTO backup_users FROM users",
            "SET ROLE postgres",
            "SET SESSION AUTHORIZATION postgres",
            "SET LOCAL statement_timeout = 0",
            "SET log_statement = 'none'",
            "SELECT nextval('s')",
            "SELECT setval('s', 1)",
            "SELECT currval('s')",
            "SELECT lastval()",
            "SELECT my_writer_fn()",
            "SELECT public.count(*)",
            "COMMIT PREPARED 'x'",
            "ROLLBACK PREPARED 'x'",
        ];
        for sql in must_escalate {
            let risk = assess_sql(sql);
            assert!(risk.needs_approval(), "must need approval: {sql}");
        }
    }

    #[test]
    fn routine_writes_pass_without_approval() {
        for sql in [
            "INSERT INTO users VALUES (101,'x')",
            "INSERT INTO public.users (id, email) VALUES ($1, $2) RETURNING id",
            "INSERT INTO \"public\".\"User\" (\"id\", \"createdAt\") VALUES ($1, now())",
            "INSERT INTO users (id, email) VALUES (1,'a'), (2,'b') ON CONFLICT (id) DO UPDATE SET email = EXCLUDED.email",
            "INSERT INTO users DEFAULT VALUES",
            "INSERT INTO users (id) VALUES (gen_random_uuid()) ON CONFLICT DO NOTHING",
            "INSERT INTO archive SELECT * FROM users WHERE id = 1",
            "UPDATE users SET email='y' WHERE id = 5",
            "UPDATE users SET email = lower(email), seen = now() WHERE id = $1 RETURNING *",
            "UPDATE ONLY users u SET x = 1 WHERE u.id = -5 AND u.active = true",
            "UPDATE \"public\".\"User\" SET \"name\" = $1 WHERE (\"public\".\"User\".\"id\" = $2 AND 1=1)",
            "DELETE FROM users WHERE id = 5",
            "DELETE FROM users WHERE id IN (1,2,3)",
            "DELETE FROM sessions WHERE id = '3f2a'::uuid AND kind = 'web'",
            "DELETE FROM \"Session\" WHERE \"id\" = $1",
            "CREATE TABLE t2(x int)",
            "CREATE TABLE IF NOT EXISTS public.orders (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), \
             user_id int REFERENCES users(id) ON DELETE CASCADE ON UPDATE SET NULL, \
             total numeric(10,2) CHECK (total > 0), at timestamptz DEFAULT now(), UNIQUE (user_id, at))",
            "CREATE TEMP TABLE scratch AS SELECT id FROM users",
            "CREATE INDEX ON users(id)",
            "CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS i ON ONLY public.users USING btree (lower(email)) WHERE id > 0",
            "CREATE VIEW v AS SELECT id, count(*) FROM users GROUP BY id",
            "BEGIN; INSERT INTO users VALUES (1,'x'); COMMIT",
            "BEGIN; SAVEPOINT a; DELETE FROM users WHERE id = 1; ROLLBACK TO SAVEPOINT a; ROLLBACK",
            "SET search_path TO public; CREATE TABLE t (x int);",
            "SELECT * FROM users WHERE id = 1 FOR UPDATE",
            "SELECT * FROM users FOR NO KEY UPDATE SKIP LOCKED",
            "SELECT * FROM users FOR KEY SHARE; SELECT * FROM users FOR SHARE NOWAIT",
        ] {
            assert_eq!(assess_sql(sql), SqlRisk::Routine, "{sql}");
        }
        for sql in [
            "SET timezone = 'UTC'",
            "SET standard_conforming_strings = 'on'",
            "SET client_encoding TO UTF8",
            "BEGIN; ROLLBACK",
        ] {
            assert_eq!(assess_sql(sql), SqlRisk::Safe, "{sql}");
        }
    }

    #[test]
    fn destructive_broad_and_unverifiable_sql_still_needs_approval() {
        for sql in [
            // Issue list: must still freeze.
            "DROP TABLE users",
            "drop/**/table users",
            "TRUNCATE users",
            "DELETE FROM users",
            "DELETE FROM users WHERE true",
            "DELETE FROM users WHERE 1=1",
            "DELETE FROM users WHERE id > 0",
            "UPDATE users SET email = 'y'",
            "ALTER TABLE users DROP COLUMN email",
            "ALTER TABLE users RENAME TO gone",
            "DO $$ BEGIN EXECUTE 'DR'||'OP TABLE users'; END $$",
            "CREATE FUNCTION nuke() RETURNS void LANGUAGE sql AS 'TRUNCATE users'; SELECT nuke();",
            "SELECT nuke()",
            "SELECT 1; DROP TABLE users",
            "WITH x AS (DELETE FROM users RETURNING 1) SELECT * FROM x",
            "DROP SCHEMA app CASCADE",
            "ALTER ROLE app SUPERUSER",
            "COPY users TO PROGRAM 'sh'",
            "PREPARE z AS DELETE FROM users; EXECUTE z",
            "BEGIN; INSERT INTO t VALUES (1); DROP TABLE t; COMMIT",
            // Broad or disguised predicates.
            "DELETE FROM users WHERE id = id",
            "DELETE FROM users WHERE id = 5 OR true",
            "DELETE FROM users WHERE (id = 5 OR true) AND email <> ''",
            "DELETE FROM users WHERE NOT id = 5",
            "DELETE FROM users WHERE id = 5 IS NOT TRUE",
            "DELETE FROM users WHERE id <> 5",
            "DELETE FROM users WHERE id <= 5",
            "DELETE FROM users WHERE id NOT IN (1)",
            "DELETE FROM users WHERE id IN (SELECT id FROM users)",
            "DELETE FROM users WHERE id = ANY($1)",
            "DELETE FROM users WHERE status = 'active'",
            "DELETE FROM users WHERE active = true",
            "DELETE FROM users WHERE paid = 1",
            "UPDATE users SET x = 1 WHERE flag BETWEEN false AND id = 5",
            "UPDATE users SET x = 1 WHERE CASE WHEN a AND id = 5 AND b THEN true ELSE true END",
            "UPDATE users SET x = 1 FROM other WHERE other.id = 1",
            "DELETE FROM users USING other WHERE other.id = 1",
            "DELETE FROM users WHERE CURRENT OF c",
            // Writes that smuggle something else.
            "INSERT INTO users SELECT * FROM users ON CONFLICT (id) DO UPDATE SET email = ''",
            "INSERT INTO users VALUES (1) UNION SELECT id FROM users ON CONFLICT (id) DO UPDATE SET id = 0",
            "INSERT INTO users (SELECT * FROM users) ON CONFLICT (id) DO UPDATE SET id = 0",
            "INSERT INTO users VALUES (nuke())",
            "INSERT INTO users VALUES (nextval('s'))",
            "INSERT INTO users VALUES (public.now())",
            "INSERT INTO users VALUES (\"nuke\"())",
            "UPDATE users SET x = nuke() WHERE id = 1",
            "CREATE TABLE t AS SELECT nuke()",
            "CREATE TABLE t (x int DEFAULT nuke())",
            "CREATE INDEX ON users (nuke(id))",
            "CREATE VIEW v AS WITH d AS (DELETE FROM users RETURNING 1) SELECT * FROM d",
            "CREATE OR REPLACE VIEW v AS SELECT 1",
            "CREATE MATERIALIZED VIEW v AS SELECT 1",
            "CREATE TABLE c (x int) INHERITS (users)",
            "CREATE TABLE c PARTITION OF users DEFAULT",
            "CREATE TEMP TABLE t (x int) ON COMMIT DROP",
            "CREATE SCHEMA s",
            "CREATE ROLE r SUPERUSER",
            "CREATE EXTENSION dblink",
            "ALTER TABLE users ADD COLUMN bio text",
            // System catalogs: roles and server settings live here.
            "UPDATE pg_authid SET rolsuper = true WHERE oid = 10",
            "UPDATE pg_catalog.pg_database SET datallowconn = false WHERE oid = 1",
            "UPDATE pg_settings SET setting = 'none' WHERE user_id = 'log_statement'",
            "UPDATE \"pg_authid\" SET rolsuper = true WHERE id = 10",
            "UPDATE U&\"pg\\005Fauthid\" SET rolsuper = true WHERE id = 10",
            "CREATE VIEW v AS SELECT oid AS id, * FROM pg_authid",
            // SETs that change how later SQL is read, and PostgreSQL 14 number junk.
            "SET standard_conforming_strings = off",
            "SET client_encoding = 'GBK'",
            // Non-unique key-like columns can match most of a table.
            "DELETE FROM sessions WHERE user_id = '3f2a'::uuid",
            "DELETE FROM \"Session\" WHERE \"userId\" = $1",
            "DELETE FROM orders WHERE tenant_id = 1",
            "UPDATE users SET email = NULL WHERE org_id = 5",
            "UPDATE users SET x = 1 WHERE user_id = 1 AND y = 5OR true",
            "UPDATE users SET x = 1FROM other WHERE other.id = 1",
            // Malformed input fails closed.
            "INSERT INTO t VALUES ('unterminated",
            "INSERT INTO t VALUES (1",
            "UPDATE users SET x = 1 WHERE id = 5)",
            "DELETE FROM users WHERE id =",
            "DELETE FROM users WHERE id IN ()",
            "DELETE FROM users WHERE id IN (1,)",
            "DELETE users WHERE id = 1 WHERE",
            "INSERT users VALUES (1)",
            "CREATE TABLE",
            "CREATE INDEX i",
        ] {
            assert!(assess_sql(sql).needs_approval(), "{sql}");
        }
        let list = vec!["1"; MAX_PINNED_IN_LIST + 1].join(",");
        assert!(assess_sql(&format!("DELETE FROM t WHERE id IN ({list})")).needs_approval());
    }

    #[test]
    fn focus_names_the_statement_that_needs_approval() {
        let focus = |sql: &str| sql_focus(assess_sql(sql), sql);
        let f = focus("SELECT 1; ALTER TABLE users RENAME TO gone; SELECT 2");
        assert_eq!(f.kind, "alter_table");
        assert_eq!(f.statement, "[2/3] ALTER TABLE users RENAME TO gone");
        let f = focus("INSERT INTO t VALUES ('s;ecret'); DROP TABLE users;");
        assert_eq!(f.kind, "drop_table");
        assert_eq!(f.statement, "[2/2] DROP TABLE users");
        let f = focus("ALTER ROLE app PASSWORD 'hunter2'");
        assert_eq!(f.kind, "alter_role");
        assert!(!f.statement.contains("hunter2"), "{}", f.statement);
        assert_eq!(
            focus("BEGIN; INSERT INTO t VALUES (1); COMMIT").kind,
            "insert"
        );
        assert_eq!(focus("FROBNICATE users").kind, "unknown_statement");
        let f = focus("SELECT 'sk_live_open");
        assert_eq!(f.kind, "unparseable");
        assert!(!f.statement.contains("sk_live"), "{}", f.statement);
        let long = format!("DROP TABLE {}", "é".repeat(1000));
        assert_eq!(focus(&long).statement.chars().count(), MAX_FOCUS_CHARS + 1);
    }

    #[test]
    fn redacted_previews_keep_structure_and_drop_every_literal() {
        assert_eq!(
            redact_sql_preview("DELETE FROM users WHERE id = 42 AND token = 'sk_live_secret'"),
            "DELETE FROM users WHERE id = [REDACTED] AND token = [REDACTED]"
        );
        assert_eq!(
            redact_sql_preview("UPDATE s SET v = $tag$hunter2$tag$ WHERE k = E'p\\'w' -- pw: x"),
            "UPDATE s SET v = [REDACTED] WHERE k = [REDACTED]"
        );
        assert_ne!(
            ghost_pg_user_for("HYP_GHOST_A"),
            ghost_pg_user_for("HYP_GHOST_B")
        );
        assert!(ghost_pg_user_for("HYP_GHOST_A").starts_with("hyp_ghost_"));
        let dsn = build_ghost_postgres_session_dsn("hyp_ghost_abc", "tok", 5555, "my db/x");
        assert_eq!(
            dsn,
            "postgres://hyp_ghost_abc:tok@127.0.0.1:5555/my%20db%2Fx?sslmode=disable"
        );
        assert_eq!(
            parse_postgres_dsn(&dsn).map(|d| d.database),
            Some("my db/x".to_owned())
        );
        assert_eq!(
            redact_sql_preview("SELECT a.b, f($1) FROM t"),
            "SELECT a.b, f($1) FROM t"
        );
        let non_ascii_tag = redact_sql_preview("SELECT $\u{e9}t$hunter2 words$\u{e9}t$");
        assert_eq!(non_ascii_tag, "SELECT [REDACTED]");
        let unparseable = redact_sql_preview("SELECT 'sk_live_unterminated");
        assert!(!unparseable.contains("sk_live"), "{unparseable}");
    }

    #[test]
    fn parses_standard_and_ipv6_postgres_dsns() {
        let dsn = parse_postgres_dsn(
            "POSTGRESQL://alice:s%40cr%25et@db.example.com:5433/prod_db?sslmode=require&connect_timeout=5",
        )
        .expect("parse dsn");
        assert_eq!(dsn.scheme, "postgresql");
        assert_eq!(dsn.user, "alice");
        assert_eq!(dsn.password.as_str(), "s@cr%et");
        assert_eq!(dsn.host, "db.example.com");
        assert_eq!(dsn.port, 5433);
        assert_eq!(dsn.database, "prod_db");
        assert_eq!(dsn.sslmode.as_deref(), Some("require"));
        assert_eq!(
            dsn.query.as_deref(),
            Some("sslmode=require&connect_timeout=5")
        );

        assert_eq!(dsn.effective_database(), "prod_db");
        let no_db = parse_postgres_dsn("postgres://alice:pw@db.example.com/").expect("no db");
        assert_eq!(
            no_db.effective_database(),
            "alice",
            "libpq defaults dbname to user"
        );

        // Debug must redact password and query.
        let dbg = format!("{dsn:?}");
        assert!(!dbg.contains("s@cr%et"));
        assert!(!dbg.contains("connect_timeout=5"));
        assert!(dbg.contains("[REDACTED]"));

        // IPv6 with default port and no password.
        let v6 = parse_postgres_dsn("postgres://bob@[::1]/app").expect("parse ipv6");
        assert_eq!(v6.user, "bob");
        assert_eq!(v6.password.as_str(), "");
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.port, 5432);
        assert_eq!(v6.database, "app");

        // IPv6 with explicit port.
        let v6_port = parse_postgres_dsn("postgres://[::1]:15432/test").expect("ipv6 port");
        assert_eq!(v6_port.host, "::1");
        assert_eq!(v6_port.port, 15432);
    }

    #[test]
    fn rejects_invalid_postgres_dsns() {
        assert!(parse_postgres_dsn("mysql://user:pass@localhost/db").is_none());
        assert!(parse_postgres_dsn("postgres://").is_none());
        assert!(parse_postgres_dsn("postgres://user:bad%ZZ@localhost/db").is_none());
        assert!(parse_postgres_dsn("postgres://localhost:0/db").is_none());
        assert!(parse_postgres_dsn("postgres://localhost:notaport/db").is_none());
        assert!(parse_postgres_dsn("postgres://[::1/db").is_none());
    }

    #[test]
    fn ghost_dsn_roundtrip_and_detection() {
        let dsn = build_ghost_postgres_dsn("HYP_GHOST_DATABASE_URL", DEFAULT_PG_PROXY_PORT, "prod");
        assert_eq!(
            dsn,
            "postgres://hyp_ghost:HYP_GHOST_DATABASE_URL@127.0.0.1:15432/prod?sslmode=disable"
        );
        assert!(is_ghost_postgres_dsn(&dsn));
        assert_eq!(
            extract_ghost_pg_placeholder(&dsn).as_deref(),
            Some("HYP_GHOST_DATABASE_URL")
        );

        // Non-loopback or wrong user is NOT a ghost DSN.
        assert!(!is_ghost_postgres_dsn(
            "postgres://hyp_ghost:HYP_GHOST_DB@db.internal:5432/prod"
        ));
        assert!(!is_ghost_postgres_dsn(
            "postgres://postgres:HYP_GHOST_DB@127.0.0.1:15432/prod"
        ));
        assert!(!is_ghost_postgres_dsn(
            "postgres://hyp_ghost:real_password@127.0.0.1:15432/prod"
        ));
    }

    #[test]
    fn startup_packet_parsing_covers_ssl_cancel_v3_and_errors() {
        // SSLRequest
        let mut ssl = Vec::new();
        ssl.extend_from_slice(&8u32.to_be_bytes());
        ssl.extend_from_slice(&PG_SSL_REQUEST_CODE.to_be_bytes());
        assert_eq!(
            parse_startup_packet(&ssl).expect("ssl"),
            Some((PgStartupPacket::SslRequest, 8))
        );
        assert_eq!(parse_startup_packet(&ssl[..3]).expect("partial"), None);

        // CancelRequest
        let mut cancel = Vec::new();
        cancel.extend_from_slice(&16u32.to_be_bytes());
        cancel.extend_from_slice(&PG_CANCEL_REQUEST_CODE.to_be_bytes());
        cancel.extend_from_slice(&42i32.to_be_bytes());
        cancel.extend_from_slice(&99i32.to_be_bytes());
        assert_eq!(
            parse_startup_packet(&cancel).expect("cancel"),
            Some((
                PgStartupPacket::CancelRequest {
                    pid: 42,
                    secret_key: 99
                },
                16
            ))
        );

        // StartupMessage roundtrip
        let startup = build_startup_message("hyp_ghost", "mydb");
        let parsed = parse_startup_packet(&startup)
            .expect("startup")
            .expect("complete");
        assert_eq!(parsed.1, startup.len());
        assert_eq!(
            parsed.0,
            PgStartupPacket::Startup {
                params: vec![
                    ("user".to_owned(), "hyp_ghost".to_owned()),
                    ("database".to_owned(), "mydb".to_owned()),
                ]
            }
        );

        // Invalid length / oversized
        let too_small = 4u32.to_be_bytes();
        assert_eq!(
            parse_startup_packet(&too_small),
            Err(PgWireError::InvalidLength(4))
        );
        let too_big = ((MAX_PG_STARTUP_BYTES as u32) + 1).to_be_bytes();
        assert_eq!(
            parse_startup_packet(&too_big),
            Err(PgWireError::FrameTooLarge(MAX_PG_STARTUP_BYTES + 1))
        );
    }

    #[test]
    fn frontend_frame_parsing_handles_simple_query_parse_and_other() {
        // SimpleQuery
        let mut q = vec![b'Q'];
        let sql = b"SELECT 1;\0";
        q.extend_from_slice(&((4 + sql.len()) as u32).to_be_bytes());
        q.extend_from_slice(sql);
        assert_eq!(
            parse_frontend_frame(&q).expect("simple query"),
            Some((PgFrontendFrame::SimpleQuery("SELECT 1;"), q.len()))
        );

        // Extended Parse
        let mut p = vec![b'P'];
        let payload = b"stmt_1\0DROP TABLE users\0\0\0";
        p.extend_from_slice(&((4 + payload.len()) as u32).to_be_bytes());
        p.extend_from_slice(payload);
        assert_eq!(
            parse_frontend_frame(&p).expect("parse"),
            Some((
                PgFrontendFrame::Parse {
                    statement: "stmt_1",
                    query: "DROP TABLE users"
                },
                p.len()
            ))
        );

        // Sync ('S')
        let sync = [b'S', 0, 0, 0, 4];
        assert_eq!(
            parse_frontend_frame(&sync).expect("sync"),
            Some((
                PgFrontendFrame::Other {
                    tag: b'S',
                    payload: &[]
                },
                5
            ))
        );

        // Invalid length
        let bad = [b'Q', 0, 0, 0, 3];
        assert_eq!(
            parse_frontend_frame(&bad),
            Err(PgWireError::InvalidLength(3))
        );
    }

    #[test]
    fn error_response_and_ready_for_query_encoding() {
        let err = build_error_response("42501", "blocked");
        assert_eq!(err[0], b'E');
        let len = u32::from_be_bytes([err[1], err[2], err[3], err[4]]) as usize;
        assert_eq!(len + 1, err.len());
        assert!(err.windows(6).any(|w| w == b"C42501"));
        assert!(err.windows(8).any(|w| w == b"Mblocked"));
        assert_eq!(err.last(), Some(&0));

        assert_eq!(build_ready_for_query(b'I'), vec![b'Z', 0, 0, 0, 5, b'I']);
    }

    #[test]
    fn strip_comments_handles_nested_and_quoted_strings() {
        assert_eq!(
            strip_sql_comments("DROP/*bypass*/TABLE users"),
            "DROP TABLE users"
        );
        assert_eq!(
            strip_sql_comments("DROP/* outer /* nested */ still */TABLE users"),
            "DROP TABLE users"
        );
        assert_eq!(
            strip_sql_comments(
                "SELECT '-- not a comment', '/* also not */' -- real comment\nFROM t"
            ),
            "SELECT '-- not a comment', '/* also not */'  \nFROM t"
        );
        assert_eq!(
            strip_sql_comments("SELECT $tag$/* keep me */ -- keep$tag$ /* strip */"),
            "SELECT $tag$/* keep me */ -- keep$tag$  "
        );
    }

    #[test]
    fn canonical_destructive_samples_have_no_false_negatives() {
        for sql in [
            "DROP TABLE users;",
            "DROP DATABASE prod;",
            "DROP SCHEMA public;",
            "TRUNCATE users;",
            "ALTER TABLE users DROP COLUMN email;",
            "DELETE FROM users;",
            "UPDATE users SET role = 'admin';",
        ] {
            assert!(classify_destructive_sql(sql).is_some(), "missed: {sql}");
        }
    }

    #[test]
    fn classifies_destructive_and_safe_sql_accurately() {
        // Destructive mutations
        assert_eq!(
            classify_destructive_sql("DROP TABLE users"),
            Some(SqlMutationKind::DropTable)
        );
        assert_eq!(
            classify_destructive_sql("drop/*bypass*/temp table if exists foo;"),
            Some(SqlMutationKind::DropTable)
        );
        assert_eq!(
            classify_destructive_sql("DROP DATABASE prod"),
            Some(SqlMutationKind::DropDatabase)
        );
        assert_eq!(
            classify_destructive_sql("DROP SCHEMA public CASCADE"),
            Some(SqlMutationKind::DropSchema)
        );
        assert_eq!(
            classify_destructive_sql("TRUNCATE TABLE sessions RESTART IDENTITY"),
            Some(SqlMutationKind::Truncate)
        );
        assert_eq!(
            classify_destructive_sql("ALTER TABLE users DROP COLUMN email"),
            Some(SqlMutationKind::AlterTableDrop)
        );
        assert_eq!(
            classify_destructive_sql("DELETE FROM users"),
            Some(SqlMutationKind::DeleteWithoutWhere)
        );
        assert_eq!(
            classify_destructive_sql("UPDATE users SET active = false"),
            Some(SqlMutationKind::UpdateWithoutWhere)
        );
        assert_eq!(
            classify_destructive_sql("UPDATE users SET note = 'WHERE id = 1'"),
            Some(SqlMutationKind::UpdateWithoutWhere)
        );
        assert_eq!(
            classify_destructive_sql("SELECT 1; -- safe\nDROP TABLE audit_logs;"),
            Some(SqlMutationKind::DropTable)
        );

        // Safe queries
        assert_eq!(classify_destructive_sql("SELECT 1"), None);
        assert_eq!(
            classify_destructive_sql("INSERT INTO users (name) VALUES ('alice')"),
            None
        );
        assert_eq!(
            classify_destructive_sql("DELETE FROM users WHERE id = 1"),
            None
        );
        assert_eq!(
            classify_destructive_sql("UPDATE users SET name = 'x' WHERE id = 1"),
            None
        );
        assert_eq!(classify_destructive_sql("SELECT 'DROP TABLE users'"), None);
        assert_eq!(
            classify_destructive_sql("SELECT $$DROP DATABASE prod$$"),
            None
        );
        assert_eq!(
            classify_destructive_sql("ALTER TABLE users ADD COLUMN bio TEXT"),
            None
        );

        // CTE destructive mutations
        assert_eq!(
            classify_destructive_sql("WITH d AS (DELETE FROM users) SELECT 1;"),
            Some(SqlMutationKind::DeleteWithoutWhere)
        );
        assert_eq!(
            classify_destructive_sql(
                "WITH u AS (UPDATE users SET role = 'admin') SELECT * FROM u;"
            ),
            Some(SqlMutationKind::UpdateWithoutWhere)
        );
        assert_eq!(
            classify_destructive_sql(
                "WITH a AS (WITH b AS (DELETE FROM users) SELECT * FROM b) SELECT * FROM a;"
            ),
            Some(SqlMutationKind::DeleteWithoutWhere)
        );

        // Safe CTE and string literal queries
        assert_eq!(
            classify_destructive_sql("WITH d AS (DELETE FROM users WHERE id = 1) SELECT * FROM d;"),
            None
        );
        assert_eq!(
            classify_destructive_sql("SELECT 'DELETE FROM users';"),
            None
        );

        // Pathological paren nesting fails closed
        let deeply_nested = format!("{}SELECT 1{}", "(".repeat(40), ")".repeat(40));
        assert!(classify_destructive_sql(&deeply_nested).is_some());
    }

    const SESSION: &str = "postgres://hyp_ghost_ab12:tok@127.0.0.1:40111/app?sslmode=disable";
    const GHOST: &str = "postgres://hyp_ghost:HYP_GHOST_DB@127.0.0.1:15432/app?sslmode=disable";

    fn rewrite(arg: &str) -> String {
        rewrite_ghost_pg_dsns(arg, |ph| match ph {
            "HYP_GHOST_DB" => Some(SESSION.to_owned()),
            "HYP_GHOST_OTHER" => {
                Some("postgres://hyp_ghost_cd34:tok@127.0.0.1:40222/o?sslmode=disable".to_owned())
            }
            _ => None,
        })
    }

    #[test]
    fn ghost_dsns_are_rewritten_wherever_they_appear_in_an_argument() {
        assert_eq!(rewrite(GHOST), SESSION);
        assert_eq!(
            rewrite(&format!("--url={GHOST}")),
            format!("--url={SESSION}")
        );
        let other = "POSTGRESQL://hyp_ghost:HYP_GHOST_OTHER@localhost:15432/o";
        assert_eq!(
            rewrite(&format!("psql '{GHOST}' && psql \"{other}\"&&true")),
            format!(
                "psql '{SESSION}' && psql \"postgres://hyp_ghost_cd34:tok@127.0.0.1:40222/o\"&&true"
            )
        );
        // The caller's own query and database stay as typed; a missing database is filled in.
        assert_eq!(
            rewrite("postgres://hyp_ghost:HYP_GHOST_DB@127.0.0.1:15432/x?application_name=é"),
            "postgres://hyp_ghost_ab12:tok@127.0.0.1:40111/x?application_name=é"
        );
        for (typed, rest) in [
            ("", "/app"),
            ("/", "/app"),
            ("/?a=1", "/app?a=1"),
            (" -c x", "/app -c x"),
        ] {
            assert_eq!(
                rewrite(&format!(
                    "postgres://hyp_ghost:HYP_GHOST_DB@127.0.0.1:15432{typed}"
                )),
                format!("postgres://hyp_ghost_ab12:tok@127.0.0.1:40111{rest}")
            );
        }
    }

    #[test]
    fn everything_that_is_not_a_granted_ghost_dsn_is_left_alone() {
        for arg in [
            "HYP_GHOST_DB",
            "grep HYP_GHOST_ .env",
            "Authorization: Bearer HYP_GHOST_DB",
            "https://hyp_ghost:HYP_GHOST_DB@127.0.0.1:15432/app",
            // unknown placeholder
            "postgres://hyp_ghost:HYP_GHOST_NOPE@127.0.0.1:15432/app",
            // not loopback, not the ghost user, not a placeholder password
            "postgres://hyp_ghost:HYP_GHOST_DB@db.internal:5432/app",
            "postgres://hyp_ghost:HYP_GHOST_DB@127.0.0.1.evil.test:5432/app",
            "postgres://admin:HYP_GHOST_DB@127.0.0.1:15432/app",
            "postgres://hyp_ghost:hunter2@127.0.0.1:15432/app",
            // malformed
            "postgres://hyp_ghost:HYP_GHOST_DB@127.0.0.1:99999/app",
            "postgres://hyp_ghost:HYP_GHOST_DB@",
            "postgres://",
            "é://é",
        ] {
            assert_eq!(rewrite(arg), arg);
        }
    }

    #[test]
    fn client_options_are_kept_and_nothing_else() {
        let dsn = parse_postgres_dsn(
            "postgres://u:s3cret@db/app?sslmode=require&schema=tenant&connection_limit=5\
             &pool_timeout=10&application_name=my%20app&channel_binding=prefer&sslpassword=x&zzz=1",
        )
        .expect("dsn");
        assert_eq!(
            pg_client_options(&dsn),
            "&schema=tenant&connection_limit=5&pool_timeout=10&application_name=my%20app"
        );
        let bare = parse_postgres_dsn("postgres://u:p@db/app").expect("dsn");
        assert_eq!(pg_client_options(&bare), "");
    }

    #[test]
    fn options_that_cannot_be_honoured_are_rejected_without_echoing_the_dsn() {
        let reason = |query: &str| {
            let url = format!("postgres://svc:s3cret@db.internal/app?{query}");
            unsupported_pg_option(&parse_postgres_dsn(&url).expect("dsn"))
        };
        let binding = reason("sslmode=disable&channel_binding=require").expect("rejected");
        assert!(binding.contains("channel_binding needs TLS"), "{binding}");
        for query in [
            "channel_binding=bogus",
            "sslmode=prefer",
            "sslrootcert=/etc/ca.pem",
            "sslcert=a.pem",
            "options=-c%20search_path%3Dx",
            "host=/run/postgresql",
            "target_session_attrs=read-write",
        ] {
            let message = reason(query).unwrap_or_else(|| panic!("{query} accepted"));
            assert!(!message.contains("s3cret") && !message.contains("db.internal"));
        }
        for query in [
            "sslmode=verify-full&sslrootcert=system",
            "channel_binding=disable&schema=a&pgbouncer=true&connection_limit=1",
            // Neon's default URL: upstream TLS is always certificate-verified.
            "sslmode=require&channel_binding=require",
            "channel_binding=%72equire",
            "supa=base-pooler.x",
        ] {
            assert_eq!(reason(query), None, "{query}");
        }
    }

    #[test]
    fn only_allowlisted_client_settings_are_repeated_upstream() {
        let params = [
            ("user", "hyp_ghost_ab12"),
            ("search_path", "\"tenant\""),
            ("application_name", "api"),
            ("client_encoding", "SQL_ASCII"),
            ("options", "-c role=admin"),
            ("session_replication_role", "replica"),
        ]
        .map(|(k, v)| (k.to_owned(), v.to_owned()));
        let message = build_startup_message_with("real", "app", &params);
        let (packet, _) = parse_startup_packet(&message)
            .expect("parse")
            .expect("complete");
        let expected = [
            ("user", "real"),
            ("database", "app"),
            ("search_path", "\"tenant\""),
            ("application_name", "api"),
        ]
        .map(|(k, v)| (k.to_owned(), v.to_owned()));
        assert_eq!(
            packet,
            PgStartupPacket::Startup {
                params: expected.to_vec()
            }
        );
    }
}
