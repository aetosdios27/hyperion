//! Differential tests against OpenSSH's `ssh-keygen` (run with `cargo test -- --ignored`).
//!
//! Real ed25519 / ecdsa / rsa keys are generated with `ssh-keygen`; Hyperion's view of the
//! embedded public key blob (type name, SHA-256 fingerprint, userauth sign-data acceptance)
//! must match what `ssh-keygen -l` reports, and Hyperion's ed25519 OpenSSH private-key
//! loader must produce the same fingerprint as `ssh-keygen -l` on the private key file.

mod diff_support;

use std::path::Path;
use std::process::Command;

use base64::Engine as _;
use diff_support::{have, skip};
use hyperion_core::bundle::SshEd25519Signer;
use hyperion_core::ssh_agent_wire::{parse_userauth_sign_data, ssh_key_fingerprint, ssh_key_type};

fn keygen(dir: &Path, name: &str, args: &[&str]) -> std::path::PathBuf {
    let path = dir.join(name);
    let out = Command::new("ssh-keygen")
        .args(["-q", "-N", "", "-C", "hyperion-diff"])
        .args(args)
        .arg("-f")
        .arg(&path)
        .output()
        .expect("ssh-keygen");
    assert!(out.status.success(), "{out:?}");
    path
}

/// `(fingerprint, TYPE)` from `ssh-keygen -l -E sha256 -f <file>`.
fn keygen_fingerprint(file: &Path) -> (String, String) {
    let out = Command::new("ssh-keygen")
        .args(["-l", "-E", "sha256", "-f"])
        .arg(file)
        .output()
        .expect("ssh-keygen -l");
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8(out.stdout).expect("utf8");
    let fields: Vec<&str> = text.split_whitespace().collect();
    let fp = fields.get(1).expect("fingerprint field").to_string();
    let kind = fields
        .last()
        .expect("type field")
        .trim_matches(|c| c == '(' || c == ')')
        .to_owned();
    (fp, kind)
}

fn put_string(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&u32::try_from(b.len()).expect("len").to_be_bytes());
    out.extend_from_slice(b);
}

fn userauth(blob: &[u8], alg: &str) -> Vec<u8> {
    let mut d = Vec::new();
    put_string(&mut d, &[7u8; 32]);
    d.push(50);
    put_string(&mut d, b"git");
    put_string(&mut d, b"ssh-connection");
    put_string(&mut d, b"publickey");
    d.push(1);
    put_string(&mut d, alg.as_bytes());
    put_string(&mut d, blob);
    d
}

#[test]
#[ignore = "differential: needs ssh-keygen (cargo test -- --ignored)"]
fn embedded_public_keys_match_ssh_keygen() {
    let name = "openssh-keys";
    if !have("ssh-keygen") && Command::new("ssh-keygen").arg("-?").output().is_err() {
        return skip(name, "ssh-keygen not found");
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let specs: &[(&str, &[&str], &[&str], &str)] = &[
        // (label, ssh-keygen args, accepted signature algorithms, a mismatched algorithm)
        ("ed25519", &["-t", "ed25519"], &["ssh-ed25519"], "ssh-rsa"),
        (
            "ecdsa256",
            &["-t", "ecdsa", "-b", "256"],
            &["ecdsa-sha2-nistp256"],
            "ecdsa-sha2-nistp384",
        ),
        (
            "ecdsa384",
            &["-t", "ecdsa", "-b", "384"],
            &["ecdsa-sha2-nistp384"],
            "ssh-ed25519",
        ),
        (
            "ecdsa521",
            &["-t", "ecdsa", "-b", "521"],
            &["ecdsa-sha2-nistp521"],
            "ecdsa-sha2-nistp256",
        ),
        (
            "rsa",
            &["-t", "rsa", "-b", "2048"],
            &["ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"],
            "ssh-ed25519",
        ),
    ];
    let rounds = (diff_support::cases() / 100).clamp(1, 10);
    let mut checked = 0;
    for round in 0..rounds {
        for (label, args, algs, wrong) in specs {
            let key = keygen(dir.path(), &format!("{label}-{round}"), args);
            let pub_path = key.with_extension("pub");
            let line = std::fs::read_to_string(&pub_path).expect("pub");
            let mut parts = line.split_whitespace();
            let type_name = parts.next().expect("type");
            let blob = base64::engine::general_purpose::STANDARD
                .decode(parts.next().expect("blob"))
                .expect("base64");
            let (fp, kind) = keygen_fingerprint(&pub_path);

            assert_eq!(ssh_key_type(&blob), Some(type_name), "{label}");
            assert_eq!(ssh_key_fingerprint(&blob), fp, "{label}: fingerprint");
            let family = if label.starts_with("ecdsa") {
                "ECDSA"
            } else {
                &label.to_ascii_uppercase()
            };
            assert_eq!(kind, family, "{label}: ssh-keygen type");
            for alg in *algs {
                assert!(
                    parse_userauth_sign_data(&userauth(&blob, alg), &blob).is_some(),
                    "{label}: {alg} userauth rejected"
                );
            }
            assert!(
                parse_userauth_sign_data(&userauth(&blob, wrong), &blob).is_none(),
                "{label}: mismatched {wrong} accepted"
            );
            // A trailing byte after a real key blob is not that key.
            let mut padded = blob.clone();
            padded.push(0);
            assert!(parse_userauth_sign_data(&userauth(&padded, algs[0]), &padded).is_none());

            if *label == "ed25519" {
                let pem = std::fs::read_to_string(&key).expect("private key");
                let signer = SshEd25519Signer::from_openssh_private_key(&pem).expect("load");
                assert_eq!(
                    signer.fingerprint(),
                    keygen_fingerprint(&key).0,
                    "private key"
                );
                assert_eq!(
                    signer.public_key_line().split_whitespace().nth(1),
                    line.split_whitespace().nth(1),
                );
            }
            checked += 1;
        }
    }
    eprintln!("[{name}] agree={checked}");
}
