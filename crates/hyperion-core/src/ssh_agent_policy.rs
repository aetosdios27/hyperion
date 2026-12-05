//! Policy for the per-run ssh-agent proxy: `[ssh_agent]` in `hyperion.toml`, a bounded
//! `known_hosts` parser, and the sign decision (auto-sign, escalate, or deny).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use subtle::ConstantTimeEq;

use crate::ghost::host_matches_pattern;
use crate::ssh_agent_wire::{is_valid_ssh_fingerprint, ssh_key_fingerprint, ssh_key_type};

/// Upper bound on each allowlist in `[ssh_agent]`.
pub const MAX_SSH_AGENT_LIST_ENTRIES: usize = 256;
/// Upper bound on the bytes read from one `known_hosts` file.
pub const MAX_KNOWN_HOSTS_BYTES: usize = 4 * 1024 * 1024;
/// Upper bound on parsed `known_hosts` entries across all files.
pub const MAX_KNOWN_HOSTS_ENTRIES: usize = 100_000;

/// `[ssh_agent]` section. Off unless `enabled = true` (or `hyp run --ssh-agent`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshAgentConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Host names (`github.com`, `*.corp.example`) whose sign requests are approved without a
    /// prompt. The destination host key must be proven (hostbound userauth or a verified
    /// `session-bind`) and listed for that name in the `known_hosts` snapshot taken at start.
    #[serde(default)]
    pub auto_sign_hosts: Vec<String>,
    /// Destination host key fingerprints (`SHA256:...`) approved without a prompt.
    #[serde(default)]
    pub auto_sign_host_keys: Vec<String>,
    /// Client key fingerprints the child may see and use. Empty means every agent key.
    /// Keys outside this list are filtered from identity listings and their signs denied.
    #[serde(default)]
    pub allowed_keys: Vec<String>,
    /// `known_hosts` files to snapshot (default `~/.ssh/known_hosts`, `~/.ssh/known_hosts2`).
    #[serde(default)]
    pub known_hosts_files: Vec<String>,
}

/// Validates `[ssh_agent]`; the error text never echoes configured values.
pub fn validate_ssh_agent_config(cfg: &SshAgentConfig) -> Result<(), String> {
    for (name, list) in [
        ("auto_sign_hosts", &cfg.auto_sign_hosts),
        ("auto_sign_host_keys", &cfg.auto_sign_host_keys),
        ("allowed_keys", &cfg.allowed_keys),
        ("known_hosts_files", &cfg.known_hosts_files),
    ] {
        if list.len() > MAX_SSH_AGENT_LIST_ENTRIES {
            return Err(format!(
                "{name} has more than {MAX_SSH_AGENT_LIST_ENTRIES} entries"
            ));
        }
        if list.iter().any(|v| v.trim().is_empty()) {
            return Err(format!("{name} has an empty entry"));
        }
    }
    for host in &cfg.auto_sign_hosts {
        let h = host.trim();
        let body = h.strip_prefix("*.").unwrap_or(h);
        if body.is_empty()
            || !body
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
        {
            return Err("auto_sign_hosts entries must be host names or *.suffix".to_owned());
        }
    }
    for fp in cfg.auto_sign_host_keys.iter().chain(&cfg.allowed_keys) {
        if !is_valid_ssh_fingerprint(fp.trim()) {
            return Err("key fingerprints must look like SHA256:<43 base64 chars>".to_owned());
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum KnownHostName {
    Plain(String),
    /// `|1|salt|hash` (HMAC-SHA1 of the host name).
    Hashed {
        salt: Vec<u8>,
        hash: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct KnownHostEntry {
    revoked: bool,
    names: Vec<KnownHostName>,
    key_blob: Vec<u8>,
}

/// Snapshot of `known_hosts` taken before the child starts, so the child cannot add a host
/// mapping for itself mid-run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KnownHosts {
    entries: Vec<KnownHostEntry>,
}

impl KnownHosts {
    /// Parses `known_hosts` text. Malformed lines, `@cert-authority` lines, negations and
    /// wildcard host patterns are skipped: they can never map a host key to a name.
    pub fn parse(&mut self, text: &str) {
        for line in text.lines() {
            if self.entries.len() >= MAX_KNOWN_HOSTS_ENTRIES {
                return;
            }
            if let Some(entry) = parse_known_hosts_line(line) {
                self.entries.push(entry);
            }
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn entries_for<'a>(&'a self, key_blob: &'a [u8]) -> impl Iterator<Item = &'a KnownHostEntry> {
        self.entries
            .iter()
            .filter(move |e| bool::from(e.key_blob.as_slice().ct_eq(key_blob)))
    }

    /// True when the key is marked `@revoked`.
    pub fn is_revoked(&self, key_blob: &[u8]) -> bool {
        self.entries_for(key_blob).any(|e| e.revoked)
    }

    /// Plain host names recorded for `key_blob`, plus any of `candidates` that match a hashed
    /// entry for it.
    pub fn names_for(&self, key_blob: &[u8], candidates: &[String]) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for entry in self.entries_for(key_blob).filter(|e| !e.revoked) {
            for name in &entry.names {
                let resolved = match name {
                    KnownHostName::Plain(host) => Some(host.clone()),
                    KnownHostName::Hashed { salt, hash } => candidates
                        .iter()
                        .find(|c| !c.contains('*') && hashed_name_matches(salt, hash, c))
                        .cloned(),
                };
                if let Some(host) = resolved
                    && !out.contains(&host)
                    && out.len() < MAX_SSH_AGENT_LIST_ENTRIES
                {
                    out.push(host);
                }
            }
        }
        out
    }
}

fn parse_known_hosts_line(line: &str) -> Option<KnownHostEntry> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let mut fields = line.split_whitespace();
    let mut first = fields.next()?;
    let mut revoked = false;
    if let Some(marker) = first.strip_prefix('@') {
        match marker {
            "revoked" => revoked = true,
            _ => return None,
        }
        first = fields.next()?;
    }
    let key_type = fields.next()?;
    let key_blob = STANDARD.decode(fields.next()?).ok()?;
    if ssh_key_type(&key_blob) != Some(key_type) {
        return None;
    }
    // A negated pattern (`host,!host`) makes the line's meaning depend on match order and
    // negation semantics; such a line never maps a key to a name. A revoked line still
    // revokes the key.
    let has_negation = first.contains('!');
    let mut names = Vec::new();
    for raw in first.split(',').filter(|_| !has_negation) {
        if let Some(hashed) = raw.strip_prefix("|1|") {
            let (salt, hash) = hashed.split_once('|')?;
            names.push(KnownHostName::Hashed {
                salt: STANDARD.decode(salt).ok()?,
                hash: STANDARD.decode(hash).ok()?,
            });
            continue;
        }
        if raw.contains('*') || raw.contains('?') {
            continue;
        }
        // `[host]:port` keeps only the host: auto-sign names are host names.
        let host = raw
            .strip_prefix('[')
            .and_then(|r| r.split_once("]:").map(|(h, _)| h))
            .unwrap_or(raw)
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if !host.is_empty() {
            names.push(KnownHostName::Plain(host));
        }
    }
    if names.is_empty() && !revoked {
        return None;
    }
    Some(KnownHostEntry {
        revoked,
        names,
        key_blob,
    })
}

fn hashed_name_matches(salt: &[u8], hash: &[u8], candidate: &str) -> bool {
    let Ok(mut mac) = <Hmac<Sha1> as Mac>::new_from_slice(salt) else {
        return false;
    };
    mac.update(candidate.trim().to_ascii_lowercase().as_bytes());
    mac.verify_slice(hash).is_ok()
}

/// What the proxy does with one sign request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignVerdict {
    AutoApprove,
    Escalate,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignDecision {
    pub verdict: SignVerdict,
    pub key_fingerprint: String,
    pub host_key_fingerprint: Option<String>,
    pub host_names: Vec<String>,
    pub reason: &'static str,
}

/// Compiled `[ssh_agent]` policy plus the `known_hosts` snapshot.
#[derive(Debug, Clone, Default)]
pub struct SshAgentPolicy {
    auto_sign_hosts: Vec<String>,
    auto_sign_host_keys: Vec<String>,
    allowed_keys: Vec<String>,
    known_hosts: KnownHosts,
}

impl SshAgentPolicy {
    pub fn new(cfg: &SshAgentConfig, known_hosts: KnownHosts) -> Self {
        let norm = |v: &Vec<String>| v.iter().map(|s| s.trim().to_owned()).collect();
        Self {
            auto_sign_hosts: cfg
                .auto_sign_hosts
                .iter()
                .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
                .collect(),
            auto_sign_host_keys: norm(&cfg.auto_sign_host_keys),
            allowed_keys: norm(&cfg.allowed_keys),
            known_hosts,
        }
    }

    /// Whether the child may see and use `key_blob`.
    pub fn identity_allowed(&self, key_blob: &[u8]) -> bool {
        self.allowed_keys.is_empty() || self.allowed_keys.contains(&ssh_key_fingerprint(key_blob))
    }

    /// Decides a sign request. `host_key` is the *proven* destination host key, if any.
    pub fn decide(&self, key_blob: &[u8], host_key: Option<&[u8]>) -> SignDecision {
        let key_fingerprint = ssh_key_fingerprint(key_blob);
        let mut decision = SignDecision {
            verdict: SignVerdict::Escalate,
            key_fingerprint,
            host_key_fingerprint: None,
            host_names: Vec::new(),
            reason: "destination host is unknown",
        };
        if !self.identity_allowed(key_blob) {
            decision.verdict = SignVerdict::Deny;
            decision.reason = "key is not in [ssh_agent] allowed_keys";
            return decision;
        }
        let Some(host_key) = host_key else {
            return decision;
        };
        let host_fp = ssh_key_fingerprint(host_key);
        decision.host_names = self.known_hosts.names_for(host_key, &self.auto_sign_hosts);
        decision.host_key_fingerprint = Some(host_fp.clone());
        if self.known_hosts.is_revoked(host_key) {
            decision.verdict = SignVerdict::Deny;
            decision.reason = "destination host key is @revoked in known_hosts";
            return decision;
        }
        if self.auto_sign_host_keys.contains(&host_fp) {
            decision.verdict = SignVerdict::AutoApprove;
            decision.reason = "destination host key is in auto_sign_host_keys";
            return decision;
        }
        if decision.host_names.iter().any(|name| {
            self.auto_sign_hosts
                .iter()
                .any(|pattern| host_matches_pattern(name, pattern))
        }) {
            decision.verdict = SignVerdict::AutoApprove;
            decision.reason = "destination host is in auto_sign_hosts";
            return decision;
        }
        decision.reason = "destination host is not in the auto-sign allowlist";
        decision
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh_agent_wire::put_string;
    use proptest::prelude::*;

    fn ed_blob(seed: u8) -> Vec<u8> {
        let mut out = Vec::new();
        put_string(&mut out, b"ssh-ed25519");
        put_string(&mut out, &[seed; 32]);
        out
    }

    fn line(names: &str, seed: u8) -> String {
        format!("{names} ssh-ed25519 {}", STANDARD.encode(ed_blob(seed)))
    }

    fn hashed(host: &str, salt: &[u8]) -> String {
        let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(salt).expect("hmac");
        mac.update(host.as_bytes());
        format!(
            "|1|{}|{}",
            STANDARD.encode(salt),
            STANDARD.encode(mac.finalize().into_bytes())
        )
    }

    fn policy(cfg: SshAgentConfig, text: &str) -> SshAgentPolicy {
        let mut kh = KnownHosts::default();
        kh.parse(text);
        SshAgentPolicy::new(&cfg, kh)
    }

    #[test]
    fn config_validation_rejects_bad_entries() {
        let ok = SshAgentConfig {
            enabled: true,
            auto_sign_hosts: vec!["github.com".into(), "*.corp.example".into()],
            auto_sign_host_keys: vec![ssh_key_fingerprint(b"k")],
            ..SshAgentConfig::default()
        };
        assert!(validate_ssh_agent_config(&ok).is_ok());
        for bad in [
            SshAgentConfig {
                auto_sign_hosts: vec!["".into()],
                ..ok.clone()
            },
            SshAgentConfig {
                auto_sign_hosts: vec!["git hub".into()],
                ..ok.clone()
            },
            SshAgentConfig {
                allowed_keys: vec!["MD5:00".into()],
                ..ok.clone()
            },
            SshAgentConfig {
                auto_sign_hosts: vec!["a.b".into(); MAX_SSH_AGENT_LIST_ENTRIES + 1],
                ..ok.clone()
            },
        ] {
            assert!(validate_ssh_agent_config(&bad).is_err());
        }
    }

    #[test]
    fn known_host_name_auto_signs_and_unknown_host_escalates() {
        let cfg = SshAgentConfig {
            auto_sign_hosts: vec!["github.com".into()],
            ..SshAgentConfig::default()
        };
        let p = policy(
            cfg,
            &format!(
                "{}\n{}\n",
                line("github.com,1.2.3.4", 1),
                line("evil.example", 2)
            ),
        );
        let ok = p.decide(&ed_blob(9), Some(&ed_blob(1)));
        assert_eq!(ok.verdict, SignVerdict::AutoApprove);
        assert!(ok.host_names.contains(&"github.com".to_owned()));
        assert_eq!(
            p.decide(&ed_blob(9), Some(&ed_blob(2))).verdict,
            SignVerdict::Escalate
        );
        assert_eq!(
            p.decide(&ed_blob(9), Some(&ed_blob(3))).verdict,
            SignVerdict::Escalate
        );
        assert_eq!(p.decide(&ed_blob(9), None).verdict, SignVerdict::Escalate);
    }

    #[test]
    fn hashed_entries_resolve_only_for_allowlisted_names() {
        let cfg = SshAgentConfig {
            auto_sign_hosts: vec!["github.com".into()],
            ..SshAgentConfig::default()
        };
        let p = policy(cfg, &line(&hashed("github.com", b"saltsaltsaltsalt"), 1));
        assert_eq!(
            p.decide(&ed_blob(9), Some(&ed_blob(1))).verdict,
            SignVerdict::AutoApprove
        );
        let p2 = policy(
            SshAgentConfig {
                auto_sign_hosts: vec!["gitlab.com".into()],
                ..SshAgentConfig::default()
            },
            &line(&hashed("github.com", b"saltsaltsaltsalt"), 1),
        );
        assert_eq!(
            p2.decide(&ed_blob(9), Some(&ed_blob(1))).verdict,
            SignVerdict::Escalate
        );
    }

    #[test]
    fn host_key_allowlist_revocation_and_key_filter() {
        let cfg = SshAgentConfig {
            auto_sign_host_keys: vec![ssh_key_fingerprint(&ed_blob(5))],
            allowed_keys: vec![ssh_key_fingerprint(&ed_blob(9))],
            ..SshAgentConfig::default()
        };
        let p = policy(cfg, &format!("@revoked {}", line("bad.example", 6)));
        assert_eq!(
            p.decide(&ed_blob(9), Some(&ed_blob(5))).verdict,
            SignVerdict::AutoApprove
        );
        assert_eq!(
            p.decide(&ed_blob(9), Some(&ed_blob(6))).verdict,
            SignVerdict::Deny
        );
        assert_eq!(
            p.decide(&ed_blob(8), Some(&ed_blob(5))).verdict,
            SignVerdict::Deny
        );
        assert!(p.identity_allowed(&ed_blob(9)));
        assert!(!p.identity_allowed(&ed_blob(8)));
    }

    #[test]
    fn known_hosts_skips_wildcards_markers_and_garbage() {
        let mut kh = KnownHosts::default();
        let mismatched = format!("x.example ssh-rsa {}", STANDARD.encode(ed_blob(4)));
        kh.parse(&format!(
            "# comment\n\n{}\n{}\n@cert-authority {}\ngarbage line\nhost ssh-rsa !!!\n{}\n",
            line("*.wild,!neg", 1),
            line("[git.corp]:2222", 2),
            line("ca.example", 3),
            // key type disagrees with the blob
            mismatched,
        ));
        assert_eq!(kh.len(), 1);
        assert_eq!(kh.names_for(&ed_blob(2), &[]), vec!["git.corp".to_owned()]);
    }

    #[test]
    fn lines_with_any_negation_never_map_a_host() {
        let cfg = SshAgentConfig {
            auto_sign_hosts: vec!["github.com".into()],
            ..SshAgentConfig::default()
        };
        for names in [
            "github.com,git!hub.com",
            "github.com,!github.com",
            "!github.com,github.com",
            "github.com,!evil.example",
        ] {
            let p = policy(cfg.clone(), &line(names, 1));
            assert_eq!(
                p.decide(&ed_blob(9), Some(&ed_blob(1))).verdict,
                SignVerdict::Escalate,
                "{names}"
            );
        }
        let mut kh = KnownHosts::default();
        kh.parse(&format!(
            "{}\n{}\n",
            line(&hashed("github.com", b"saltsaltsaltsalt"), 1),
            line("!x", 1)
        ));
        // The negated line contributes nothing; the clean hashed line still resolves.
        assert_eq!(
            kh.names_for(&ed_blob(1), &["github.com".to_owned()]),
            vec!["github.com".to_owned()]
        );
    }

    proptest! {
        #[test]
        fn known_hosts_parser_never_panics(text in "\\PC{0,400}") {
            let mut kh = KnownHosts::default();
            kh.parse(&text);
            let _ = kh.names_for(b"x", &["a.b".to_owned()]);
        }
    }
}
