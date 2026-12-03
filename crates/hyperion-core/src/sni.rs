use globset::GlobBuilder;

use crate::ghost::{default_allowed_hosts_for_placeholder, host_matches_pattern};
use crate::policy::{HyperionConfig, normalize_host};
use crate::protocol::PolicyAction;

/// Maximum TLS ClientHello handshake body size accepted during SNI peeking (16 KiB).
pub const MAX_TLS_CLIENT_HELLO_BYTES: usize = 16 * 1024;

/// Maximum number of TLS handshake records reassembled while peeking a ClientHello.
pub const MAX_TLS_RECORDS_PER_HELLO: usize = 32;

const TLS_RECORD_HEADER_LEN: usize = 5;
const TLS_HANDSHAKE_HEADER_LEN: usize = 4;
const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
const TLS_VERSION_MAJOR: u8 = 0x03;
const TLS_VERSION_MINOR_MAX: u8 = 0x04;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const TLS_EXT_SERVER_NAME: u16 = 0x0000;
const TLS_SNI_HOST_NAME_TYPE: u8 = 0x00;
const MAX_SNI_HOSTNAME_LEN: usize = 253;

/// Result of non-destructively peeking a TLS ClientHello for its SNI hostname.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SniParseStatus {
    /// A valid ASCII SNI `host_name` was extracted (lowercased).
    Found(String),
    /// The buffer is a valid prefix of a TLS ClientHello, but more bytes are needed.
    NeedMoreData,
    /// The ClientHello completed without an SNI `host_name` extension.
    NoSni,
    /// The initial bytes do not look like a TLS Handshake record.
    NotTls,
    /// The TLS record or ClientHello structure is malformed or exceeds bounds.
    Malformed(&'static str),
}

/// Whether the proxy should terminate/inspect TLS (MITM) or splice the raw TCP stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniDecision {
    Mitm,
    Splice,
    /// Close the connection: the SNI disagrees with the CONNECT authority, or is missing for
    /// a host that a policy rule or Ghost secret is bound to.
    Reject,
}

/// Pure, bounds-checked byte cursor with zero panicking slice operations.
struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    const fn is_empty(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn read_u8(&mut self) -> Option<u8> {
        let byte = *self.bytes.get(self.pos)?;
        self.pos = self.pos.saturating_add(1);
        Some(byte)
    }

    fn read_u16(&mut self) -> Option<u16> {
        let end = self.pos.checked_add(2)?;
        let slice = self.bytes.get(self.pos..end)?;
        let b0 = *slice.first()?;
        let b1 = *slice.get(1)?;
        self.pos = end;
        Some(u16::from_be_bytes([b0, b1]))
    }

    fn read_bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }
}

/// Non-destructively parses a raw TCP byte prefix for a TLS ClientHello SNI hostname.
///
/// Handles fragmented TLS Handshake records across multiple TCP reads while enforcing
/// strict byte (`MAX_TLS_CLIENT_HELLO_BYTES`) and record (`MAX_TLS_RECORDS_PER_HELLO`)
/// bounds. Never panics on arbitrary or truncated inputs.
pub fn parse_client_hello_sni(buf: &[u8]) -> SniParseStatus {
    if buf.is_empty() {
        return SniParseStatus::NeedMoreData;
    }

    if let Some(status) = validate_partial_record_header(buf, 0, true) {
        return status;
    }

    let max_reassembled_len = TLS_HANDSHAKE_HEADER_LEN.saturating_add(MAX_TLS_CLIENT_HELLO_BYTES);
    let mut handshake_buf: Vec<u8> = Vec::new();
    let mut expected_total_len: Option<usize> = None;
    let mut offset: usize = 0;
    let mut records_seen: usize = 0;

    while offset < buf.len() {
        if records_seen >= MAX_TLS_RECORDS_PER_HELLO {
            return SniParseStatus::Malformed("ClientHello spans too many TLS records");
        }

        let remaining = buf.len().saturating_sub(offset);
        if remaining < TLS_RECORD_HEADER_LEN {
            if let Some(status) = validate_partial_record_header(buf, offset, records_seen == 0) {
                return status;
            }
            return SniParseStatus::NeedMoreData;
        }

        let Some(header) = buf.get(offset..offset.saturating_add(TLS_RECORD_HEADER_LEN)) else {
            return SniParseStatus::NeedMoreData;
        };
        let Some(&content_type) = header.first() else {
            return SniParseStatus::NeedMoreData;
        };
        let Some(&ver_major) = header.get(1) else {
            return SniParseStatus::NeedMoreData;
        };
        let Some(&ver_minor) = header.get(2) else {
            return SniParseStatus::NeedMoreData;
        };
        let Some(&len_hi) = header.get(3) else {
            return SniParseStatus::NeedMoreData;
        };
        let Some(&len_lo) = header.get(4) else {
            return SniParseStatus::NeedMoreData;
        };

        if content_type != TLS_CONTENT_TYPE_HANDSHAKE {
            return if records_seen == 0 {
                SniParseStatus::NotTls
            } else {
                SniParseStatus::Malformed("unexpected non-handshake TLS record")
            };
        }
        if ver_major != TLS_VERSION_MAJOR || ver_minor > TLS_VERSION_MINOR_MAX {
            return if records_seen == 0 {
                SniParseStatus::NotTls
            } else {
                SniParseStatus::Malformed("invalid TLS record legacy version")
            };
        }

        let record_len = u16::from_be_bytes([len_hi, len_lo]) as usize;
        if record_len == 0 {
            return SniParseStatus::Malformed("empty TLS handshake record");
        }
        if record_len > MAX_TLS_CLIENT_HELLO_BYTES {
            return SniParseStatus::Malformed("TLS record exceeds maximum size");
        }

        let payload_start = offset.saturating_add(TLS_RECORD_HEADER_LEN);
        let available = buf.len().saturating_sub(payload_start);
        let take_len = available.min(record_len);
        let Some(payload_chunk) = buf.get(payload_start..payload_start.saturating_add(take_len))
        else {
            return SniParseStatus::NeedMoreData;
        };

        let room = max_reassembled_len.saturating_sub(handshake_buf.len());
        let copy_len = payload_chunk.len().min(room);
        if let Some(to_copy) = payload_chunk.get(..copy_len) {
            handshake_buf.extend_from_slice(to_copy);
        }

        if expected_total_len.is_none() && handshake_buf.len() >= TLS_HANDSHAKE_HEADER_LEN {
            match parse_handshake_header(&handshake_buf) {
                Ok(body_len) => {
                    expected_total_len = Some(TLS_HANDSHAKE_HEADER_LEN.saturating_add(body_len));
                }
                Err(reason) => return SniParseStatus::Malformed(reason),
            }
        }

        if available < record_len {
            return SniParseStatus::NeedMoreData;
        }

        records_seen = records_seen.saturating_add(1);
        offset = payload_start.saturating_add(record_len);

        if let Some(total_len) = expected_total_len
            && handshake_buf.len() >= total_len
        {
            let Some(body) = handshake_buf.get(TLS_HANDSHAKE_HEADER_LEN..total_len) else {
                return SniParseStatus::Malformed("truncated ClientHello body");
            };
            return parse_client_hello_body(body);
        }
    }

    if records_seen >= MAX_TLS_RECORDS_PER_HELLO {
        return SniParseStatus::Malformed("ClientHello spans too many TLS records");
    }

    SniParseStatus::NeedMoreData
}

fn validate_partial_record_header(
    buf: &[u8],
    offset: usize,
    is_first_record: bool,
) -> Option<SniParseStatus> {
    if let Some(&ct) = buf.get(offset)
        && ct != TLS_CONTENT_TYPE_HANDSHAKE
    {
        return Some(if is_first_record {
            SniParseStatus::NotTls
        } else {
            SniParseStatus::Malformed("unexpected non-handshake TLS record")
        });
    }
    if let Some(&maj) = buf.get(offset.saturating_add(1))
        && maj != TLS_VERSION_MAJOR
    {
        return Some(if is_first_record {
            SniParseStatus::NotTls
        } else {
            SniParseStatus::Malformed("invalid TLS record legacy version")
        });
    }
    if let Some(&min) = buf.get(offset.saturating_add(2))
        && min > TLS_VERSION_MINOR_MAX
    {
        return Some(if is_first_record {
            SniParseStatus::NotTls
        } else {
            SniParseStatus::Malformed("invalid TLS record legacy version")
        });
    }
    None
}

fn parse_handshake_header(buf: &[u8]) -> Result<usize, &'static str> {
    let Some(&hs_type) = buf.first() else {
        return Err("truncated handshake header");
    };
    if hs_type != TLS_HANDSHAKE_CLIENT_HELLO {
        return Err("not a TLS ClientHello");
    }
    let Some(&b1) = buf.get(1) else {
        return Err("truncated handshake length");
    };
    let Some(&b2) = buf.get(2) else {
        return Err("truncated handshake length");
    };
    let Some(&b3) = buf.get(3) else {
        return Err("truncated handshake length");
    };
    let body_len = ((b1 as usize) << 16) | ((b2 as usize) << 8) | (b3 as usize);
    if body_len > MAX_TLS_CLIENT_HELLO_BYTES {
        return Err("ClientHello exceeds maximum size");
    }
    Ok(body_len)
}

fn parse_client_hello_body(body: &[u8]) -> SniParseStatus {
    let mut cursor = Cursor::new(body);

    // client_version (2 bytes) + random (32 bytes)
    if cursor.read_bytes(2).is_none() {
        return SniParseStatus::Malformed("truncated ClientHello version");
    }
    if cursor.read_bytes(32).is_none() {
        return SniParseStatus::Malformed("truncated ClientHello random");
    }

    // session_id (1-byte length + payload)
    let Some(session_id_len) = cursor.read_u8().map(usize::from) else {
        return SniParseStatus::Malformed("truncated ClientHello session_id length");
    };
    if cursor.read_bytes(session_id_len).is_none() {
        return SniParseStatus::Malformed("truncated ClientHello session_id");
    }

    // cipher_suites (2-byte length + payload; must be non-empty and even)
    let Some(cipher_suites_len) = cursor.read_u16().map(usize::from) else {
        return SniParseStatus::Malformed("truncated ClientHello cipher_suites length");
    };
    if cipher_suites_len == 0 || (cipher_suites_len & 1) != 0 {
        return SniParseStatus::Malformed("invalid ClientHello cipher_suites length");
    }
    if cursor.read_bytes(cipher_suites_len).is_none() {
        return SniParseStatus::Malformed("truncated ClientHello cipher_suites");
    }

    // compression_methods (1-byte length + payload; must be non-empty)
    let Some(compression_len) = cursor.read_u8().map(usize::from) else {
        return SniParseStatus::Malformed("truncated ClientHello compression_methods length");
    };
    if compression_len == 0 {
        return SniParseStatus::Malformed("empty ClientHello compression_methods");
    }
    if cursor.read_bytes(compression_len).is_none() {
        return SniParseStatus::Malformed("truncated ClientHello compression_methods");
    }

    // Extensions are optional in older TLS versions.
    if cursor.is_empty() {
        return SniParseStatus::NoSni;
    }

    let Some(extensions_len) = cursor.read_u16().map(usize::from) else {
        return SniParseStatus::Malformed("truncated ClientHello extensions length");
    };
    let Some(extensions_bytes) = cursor.read_bytes(extensions_len) else {
        return SniParseStatus::Malformed("truncated ClientHello extensions");
    };
    if !cursor.is_empty() {
        return SniParseStatus::Malformed("trailing bytes after ClientHello extensions");
    }

    let mut ext_cursor = Cursor::new(extensions_bytes);
    while !ext_cursor.is_empty() {
        let Some(ext_type) = ext_cursor.read_u16() else {
            return SniParseStatus::Malformed("truncated TLS extension type");
        };
        let Some(ext_len) = ext_cursor.read_u16().map(usize::from) else {
            return SniParseStatus::Malformed("truncated TLS extension length");
        };
        let Some(ext_data) = ext_cursor.read_bytes(ext_len) else {
            return SniParseStatus::Malformed("truncated TLS extension data");
        };

        if ext_type == TLS_EXT_SERVER_NAME {
            return parse_server_name_extension(ext_data);
        }
    }

    SniParseStatus::NoSni
}

fn parse_server_name_extension(ext_data: &[u8]) -> SniParseStatus {
    let mut sni_cursor = Cursor::new(ext_data);
    let Some(list_len) = sni_cursor.read_u16().map(usize::from) else {
        return SniParseStatus::Malformed("truncated SNI server_name_list length");
    };
    let Some(list_bytes) = sni_cursor.read_bytes(list_len) else {
        return SniParseStatus::Malformed("truncated SNI server_name_list");
    };
    if !sni_cursor.is_empty() {
        return SniParseStatus::Malformed("trailing bytes in SNI extension");
    }

    let mut list_cursor = Cursor::new(list_bytes);
    let mut found_host: Option<String> = None;
    while !list_cursor.is_empty() {
        let Some(name_type) = list_cursor.read_u8() else {
            return SniParseStatus::Malformed("truncated SNI entry type");
        };
        let Some(name_len) = list_cursor.read_u16().map(usize::from) else {
            return SniParseStatus::Malformed("truncated SNI host_name length");
        };
        let Some(name_bytes) = list_cursor.read_bytes(name_len) else {
            return SniParseStatus::Malformed("truncated SNI host_name");
        };

        if name_type == TLS_SNI_HOST_NAME_TYPE {
            if found_host.is_some() {
                return SniParseStatus::Malformed("duplicate SNI host_name");
            }
            match validate_and_lowercase_sni_host(name_bytes) {
                Some(host) => found_host = Some(host),
                None => return SniParseStatus::Malformed("invalid SNI hostname"),
            }
        }
    }

    match found_host {
        Some(host) => SniParseStatus::Found(host),
        None => SniParseStatus::NoSni,
    }
}

fn validate_and_lowercase_sni_host(name_bytes: &[u8]) -> Option<String> {
    if name_bytes.is_empty() || name_bytes.len() > MAX_SNI_HOSTNAME_LEN {
        return None;
    }
    if name_bytes.starts_with(b".") {
        return None;
    }

    let mut prev_dot = false;
    let mut has_alnum = false;
    let mut out = String::with_capacity(name_bytes.len());

    for &b in name_bytes {
        let valid = b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_';
        if !valid {
            return None;
        }
        if b == b'.' {
            if prev_dot {
                return None;
            }
            prev_dot = true;
        } else {
            prev_dot = false;
            if b.is_ascii_alphanumeric() {
                has_alnum = true;
            }
        }
        out.push(b.to_ascii_lowercase() as char);
    }

    if !has_alnum {
        return None;
    }

    Some(out)
}

/// Decides whether a TLS connection with optional `sni` should be MITM-inspected or
/// transparently spliced at the TCP layer.
///
/// Fails closed toward `SniDecision::Mitm` whenever capability leases are active,
/// default unmatched policy is not `Allow`, or the SNI matches any vault secret host
/// or explicit policy host pattern.
pub fn decide_sni_action(
    sni: Option<&str>,
    vault_placeholders: &[String],
    config: &HyperionConfig,
    policy_hosts: &[String],
    has_active_lease: bool,
) -> SniDecision {
    if has_active_lease {
        return SniDecision::Mitm;
    }

    if config.defaults.unmatched_action != PolicyAction::Allow {
        return SniDecision::Mitm;
    }

    let Some(raw_sni) = sni else {
        return SniDecision::Splice;
    };

    let normalized = normalize_host(raw_sni);
    if normalized.is_empty() {
        return SniDecision::Splice;
    }

    // 1. Built-in default allowed hosts for any ghost credential present in the vault.
    for placeholder in vault_placeholders {
        if let Some(default_hosts) = default_allowed_hosts_for_placeholder(placeholder)
            && default_hosts
                .iter()
                .any(|pattern| host_matches_pattern(&normalized, pattern))
        {
            return SniDecision::Mitm;
        }
    }

    // 2. Explicitly configured [secrets.<NAME>] host patterns.
    for scope in config.secrets.values() {
        if scope
            .hosts
            .iter()
            .any(|pattern| host_matches_pattern(&normalized, pattern))
        {
            return SniDecision::Mitm;
        }
    }

    // 3. Explicit policy host patterns (including catch-all "*" or globs).
    if policy_hosts
        .iter()
        .any(|pattern| policy_host_matches(&normalized, pattern))
    {
        return SniDecision::Mitm;
    }

    SniDecision::Splice
}

fn policy_host_matches(normalized_host: &str, pattern: &str) -> bool {
    let trimmed = pattern.trim().to_ascii_lowercase();
    let trimmed = trimmed.trim_end_matches('.');
    if trimmed.is_empty() {
        return false;
    }
    if trimmed == "*" {
        return true;
    }
    if host_matches_pattern(normalized_host, trimmed) {
        return true;
    }
    if trimmed.contains('*') || trimmed.contains('?') || trimmed.contains('[') {
        return match GlobBuilder::new(trimmed).literal_separator(false).build() {
            Ok(glob) => glob.compile_matcher().is_match(normalized_host),
            // Fail closed on unparseable glob patterns.
            Err(_) => true,
        };
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::parse_config_toml;

    fn build_sni_extension(hostname: &[u8]) -> Vec<u8> {
        let mut entry = Vec::new();
        entry.push(TLS_SNI_HOST_NAME_TYPE);
        entry.extend_from_slice(&(hostname.len() as u16).to_be_bytes());
        entry.extend_from_slice(hostname);

        let mut ext_data = Vec::new();
        ext_data.extend_from_slice(&(entry.len() as u16).to_be_bytes());
        ext_data.extend_from_slice(&entry);

        let mut ext = Vec::new();
        ext.extend_from_slice(&TLS_EXT_SERVER_NAME.to_be_bytes());
        ext.extend_from_slice(&(ext_data.len() as u16).to_be_bytes());
        ext.extend_from_slice(&ext_data);
        ext
    }

    fn build_dummy_extension(ext_type: u16, payload: &[u8]) -> Vec<u8> {
        let mut ext = Vec::new();
        ext.extend_from_slice(&ext_type.to_be_bytes());
        ext.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        ext.extend_from_slice(payload);
        ext
    }

    fn build_client_hello_handshake(extensions: Option<&[u8]>) -> Vec<u8> {
        let mut body = Vec::new();
        // TLS 1.2 legacy client_version
        body.extend_from_slice(&[0x03, 0x03]);
        // 32-byte random
        body.extend_from_slice(&[0xAA; 32]);
        // session_id (len 0)
        body.push(0x00);
        // cipher_suites (2 suites = 4 bytes)
        body.extend_from_slice(&4u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01, 0x13, 0x02]);
        // compression_methods (1 method = null)
        body.push(0x01);
        body.push(0x00);

        if let Some(ext_bytes) = extensions {
            body.extend_from_slice(&(ext_bytes.len() as u16).to_be_bytes());
            body.extend_from_slice(ext_bytes);
        }

        let len = body.len();
        let mut hs = Vec::with_capacity(4 + len);
        hs.push(TLS_HANDSHAKE_CLIENT_HELLO);
        hs.push(((len >> 16) & 0xFF) as u8);
        hs.push(((len >> 8) & 0xFF) as u8);
        hs.push((len & 0xFF) as u8);
        hs.extend_from_slice(&body);
        hs
    }

    fn wrap_in_tls_records(handshake: &[u8], chunk_sizes: &[usize]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut idx = 0;
        let mut chunk_iter = chunk_sizes.iter().copied();
        while idx < handshake.len() {
            let remaining = handshake.len() - idx;
            let size = chunk_iter.next().unwrap_or(remaining).min(remaining);
            out.push(TLS_CONTENT_TYPE_HANDSHAKE);
            out.extend_from_slice(&[0x03, 0x01]);
            out.extend_from_slice(&(size as u16).to_be_bytes());
            out.extend_from_slice(&handshake[idx..idx + size]);
            idx += size;
        }
        out
    }

    #[test]
    fn parses_normal_client_hello_with_sni() {
        let mut exts = build_dummy_extension(0x0017, &[]);
        exts.extend_from_slice(&build_sni_extension(b"API.OpenAI.COM"));
        exts.extend_from_slice(&build_dummy_extension(0x002b, &[0x02, 0x03, 0x04]));

        let hs = build_client_hello_handshake(Some(&exts));
        let wire = wrap_in_tls_records(&hs, &[hs.len()]);

        assert_eq!(
            parse_client_hello_sni(&wire),
            SniParseStatus::Found("api.openai.com".to_owned())
        );
    }

    #[test]
    fn parses_fragmented_client_hello_across_2_3_and_5_records() {
        let exts = build_sni_extension(b"api.anthropic.com");
        let hs = build_client_hello_handshake(Some(&exts));

        for parts in [2usize, 3, 5] {
            let base = hs.len() / parts;
            let mut sizes = vec![base.max(1); parts - 1];
            sizes.push(hs.len());
            let wire = wrap_in_tls_records(&hs, &sizes);
            assert_eq!(
                parse_client_hello_sni(&wire),
                SniParseStatus::Found("api.anthropic.com".to_owned()),
                "failed for {parts} fragments"
            );
        }
    }

    #[test]
    fn parses_fragmented_handshake_header_split_byte_by_byte() {
        let exts = build_sni_extension(b"api.stripe.com");
        let hs = build_client_hello_handshake(Some(&exts));
        // Split the 4-byte handshake header into 1-byte records, then the rest in 1 record.
        let wire = wrap_in_tls_records(&hs, &[1, 1, 1, 1, hs.len()]);
        assert_eq!(
            parse_client_hello_sni(&wire),
            SniParseStatus::Found("api.stripe.com".to_owned())
        );
    }

    #[test]
    fn partial_and_truncated_buffers_return_need_more_data() {
        let exts = build_sni_extension(b"api.github.com");
        let hs = build_client_hello_handshake(Some(&exts));
        let wire = wrap_in_tls_records(&hs, &[10, 20, hs.len()]);

        assert_eq!(parse_client_hello_sni(&[]), SniParseStatus::NeedMoreData);
        for cut in 1..wire.len() {
            assert_eq!(
                parse_client_hello_sni(&wire[..cut]),
                SniParseStatus::NeedMoreData,
                "expected NeedMoreData at prefix len {cut}"
            );
        }
        assert_eq!(
            parse_client_hello_sni(&wire),
            SniParseStatus::Found("api.github.com".to_owned())
        );
    }

    #[test]
    fn non_tls_data_returns_not_tls() {
        assert_eq!(
            parse_client_hello_sni(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
            SniParseStatus::NotTls
        );
        assert_eq!(
            parse_client_hello_sni(b"SSH-2.0-OpenSSH_9.6\r\n"),
            SniParseStatus::NotTls
        );
        assert_eq!(
            parse_client_hello_sni(&[0x16, 0x02]),
            SniParseStatus::NotTls
        );
        assert_eq!(
            parse_client_hello_sni(&[0x16, 0x03, 0x05, 0x00, 0x10]),
            SniParseStatus::NotTls
        );
    }

    #[test]
    fn client_hello_without_sni_returns_no_sni() {
        let hs_no_exts = build_client_hello_handshake(None);
        let wire_no_exts = wrap_in_tls_records(&hs_no_exts, &[hs_no_exts.len()]);
        assert_eq!(parse_client_hello_sni(&wire_no_exts), SniParseStatus::NoSni);

        let other_exts = build_dummy_extension(0x0017, &[0x01, 0x02]);
        let hs_other_exts = build_client_hello_handshake(Some(&other_exts));
        let wire_other_exts = wrap_in_tls_records(&hs_other_exts, &[hs_other_exts.len()]);
        assert_eq!(
            parse_client_hello_sni(&wire_other_exts),
            SniParseStatus::NoSni
        );
    }

    #[test]
    fn rejects_malformed_and_oversized_hellos() {
        // Non-ClientHello handshake message (ServerHello = 0x02).
        let server_hello = [0x16, 0x03, 0x03, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0x00];
        assert!(matches!(
            parse_client_hello_sni(&server_hello),
            SniParseStatus::Malformed(_)
        ));

        // Oversized ClientHello body (> MAX_TLS_CLIENT_HELLO_BYTES).
        let oversized_len = MAX_TLS_CLIENT_HELLO_BYTES + 1;
        let oversized = [
            0x16,
            0x03,
            0x01,
            0x00,
            0x04,
            0x01,
            ((oversized_len >> 16) & 0xFF) as u8,
            ((oversized_len >> 8) & 0xFF) as u8,
            (oversized_len & 0xFF) as u8,
        ];
        assert!(matches!(
            parse_client_hello_sni(&oversized),
            SniParseStatus::Malformed(_)
        ));

        // Too many TLS records (> MAX_TLS_RECORDS_PER_HELLO).
        let exts = build_sni_extension(b"api.openai.com");
        let hs = build_client_hello_handshake(Some(&exts));
        let tiny_chunks = vec![1usize; MAX_TLS_RECORDS_PER_HELLO + 2];
        let many_records = wrap_in_tls_records(&hs, &tiny_chunks);
        assert!(matches!(
            parse_client_hello_sni(&many_records),
            SniParseStatus::Malformed(_)
        ));

        // Invalid SNI hostname with NUL byte.
        let bad_exts = build_sni_extension(b"api.\x00openai.com");
        let bad_hs = build_client_hello_handshake(Some(&bad_exts));
        let bad_wire = wrap_in_tls_records(&bad_hs, &[bad_hs.len()]);
        assert!(matches!(
            parse_client_hello_sni(&bad_wire),
            SniParseStatus::Malformed(_)
        ));
    }

    #[test]
    fn rejects_duplicate_sni_entries_trailing_bytes_and_truncated_subsequent_entries() {
        fn build_raw_sni_extension(ext_data: &[u8]) -> Vec<u8> {
            let mut ext = Vec::new();
            ext.extend_from_slice(&TLS_EXT_SERVER_NAME.to_be_bytes());
            ext.extend_from_slice(&(ext_data.len() as u16).to_be_bytes());
            ext.extend_from_slice(ext_data);
            ext
        }

        // 1. Duplicate host_name entries inside server_name_list.
        let mut dup_list = Vec::new();
        for host in [b"crates.io".as_slice(), b"api.openai.com".as_slice()] {
            dup_list.push(TLS_SNI_HOST_NAME_TYPE);
            dup_list.extend_from_slice(&(host.len() as u16).to_be_bytes());
            dup_list.extend_from_slice(host);
        }
        let mut dup_ext_data = Vec::new();
        dup_ext_data.extend_from_slice(&(dup_list.len() as u16).to_be_bytes());
        dup_ext_data.extend_from_slice(&dup_list);
        let dup_ext = build_raw_sni_extension(&dup_ext_data);
        let dup_hs = build_client_hello_handshake(Some(&dup_ext));
        let dup_wire = wrap_in_tls_records(&dup_hs, &[dup_hs.len()]);
        assert_eq!(
            parse_client_hello_sni(&dup_wire),
            SniParseStatus::Malformed("duplicate SNI host_name")
        );

        // 2. Trailing bytes after server_name_list inside SNI extension.
        let mut single_list = Vec::new();
        let host = b"api.openai.com";
        single_list.push(TLS_SNI_HOST_NAME_TYPE);
        single_list.extend_from_slice(&(host.len() as u16).to_be_bytes());
        single_list.extend_from_slice(host);
        let mut trailing_ext_data = Vec::new();
        trailing_ext_data.extend_from_slice(&(single_list.len() as u16).to_be_bytes());
        trailing_ext_data.extend_from_slice(&single_list);
        trailing_ext_data.push(0xFF); // trailing byte
        let trailing_ext = build_raw_sni_extension(&trailing_ext_data);
        let trailing_hs = build_client_hello_handshake(Some(&trailing_ext));
        let trailing_wire = wrap_in_tls_records(&trailing_hs, &[trailing_hs.len()]);
        assert_eq!(
            parse_client_hello_sni(&trailing_wire),
            SniParseStatus::Malformed("trailing bytes in SNI extension")
        );

        // 3. Truncated subsequent entry after a valid host_name entry.
        let mut truncated_list = single_list.clone();
        truncated_list.push(0x01); // unknown name_type
        truncated_list.extend_from_slice(&10u16.to_be_bytes()); // claims 10 bytes
        truncated_list.extend_from_slice(&[0xAA, 0xBB]); // only 2 bytes present
        let mut trunc_ext_data = Vec::new();
        trunc_ext_data.extend_from_slice(&(truncated_list.len() as u16).to_be_bytes());
        trunc_ext_data.extend_from_slice(&truncated_list);
        let trunc_ext = build_raw_sni_extension(&trunc_ext_data);
        let trunc_hs = build_client_hello_handshake(Some(&trunc_ext));
        let trunc_wire = wrap_in_tls_records(&trunc_hs, &[trunc_hs.len()]);
        assert!(matches!(
            parse_client_hello_sni(&trunc_wire),
            SniParseStatus::Malformed(_)
        ));
    }

    #[test]
    fn decide_sni_action_covers_vault_policy_lease_and_default_actions() {
        let allow_cfg = parse_config_toml(
            r#"
            version = 1

            [defaults]
            unmatched_action = "allow"

            [secrets.CUSTOM_API]
            hosts = ["internal.example.com", "*.corp.local"]
            "#,
        )
        .expect("valid config");

        let placeholders = vec![
            "HYP_GHOST_OPENAI_API_KEY".to_owned(),
            "HYP_GHOST_SLACK_TOKEN".to_owned(),
        ];
        let policy_hosts = vec!["api.stripe.com".to_owned(), "*.prod.example.org".to_owned()];

        // Vault built-in default host match -> Mitm
        assert_eq!(
            decide_sni_action(
                Some("API.OPENAI.COM"),
                &placeholders,
                &allow_cfg,
                &policy_hosts,
                false,
            ),
            SniDecision::Mitm
        );
        assert_eq!(
            decide_sni_action(
                Some("hooks.slack.com"),
                &placeholders,
                &allow_cfg,
                &policy_hosts,
                false,
            ),
            SniDecision::Mitm
        );

        // Configured [secrets.<NAME>] host match -> Mitm
        assert_eq!(
            decide_sni_action(
                Some("api.corp.local"),
                &placeholders,
                &allow_cfg,
                &policy_hosts,
                false,
            ),
            SniDecision::Mitm
        );

        // Explicit policy host match -> Mitm
        assert_eq!(
            decide_sni_action(
                Some("api.stripe.com"),
                &placeholders,
                &allow_cfg,
                &policy_hosts,
                false,
            ),
            SniDecision::Mitm
        );
        assert_eq!(
            decide_sni_action(
                Some("db.prod.example.org"),
                &placeholders,
                &allow_cfg,
                &policy_hosts,
                false,
            ),
            SniDecision::Mitm
        );

        // Unmatched host -> Splice
        assert_eq!(
            decide_sni_action(
                Some("crates.io"),
                &placeholders,
                &allow_cfg,
                &policy_hosts,
                false,
            ),
            SniDecision::Splice
        );

        // Missing SNI with allow default and no lease -> Splice
        assert_eq!(
            decide_sni_action(None, &placeholders, &allow_cfg, &policy_hosts, false),
            SniDecision::Splice
        );

        // Active lease always forces Mitm
        assert_eq!(
            decide_sni_action(
                Some("crates.io"),
                &placeholders,
                &allow_cfg,
                &policy_hosts,
                true,
            ),
            SniDecision::Mitm
        );
        assert_eq!(
            decide_sni_action(None, &placeholders, &allow_cfg, &policy_hosts, true),
            SniDecision::Mitm
        );

        // Catch-all policy host "*" forces Mitm
        let wildcard_policy = vec!["*".to_owned()];
        assert_eq!(
            decide_sni_action(
                Some("crates.io"),
                &placeholders,
                &allow_cfg,
                &wildcard_policy,
                false,
            ),
            SniDecision::Mitm
        );

        // Fail-closed unmatched_action = deny always forces Mitm
        let deny_cfg = parse_config_toml(
            r#"
            version = 1

            [defaults]
            unmatched_action = "deny"
            "#,
        )
        .expect("valid deny config");
        assert_eq!(
            decide_sni_action(Some("crates.io"), &[], &deny_cfg, &[], false),
            SniDecision::Mitm
        );
        assert_eq!(
            decide_sni_action(None, &[], &deny_cfg, &[], false),
            SniDecision::Mitm
        );
    }
}
