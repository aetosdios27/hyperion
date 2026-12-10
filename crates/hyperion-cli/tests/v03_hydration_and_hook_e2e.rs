#![forbid(unsafe_code)]

#[cfg(unix)]
mod support;

use std::fs;
use std::path::Path;
use std::process::Command;

use hyperion_cli::popup::NO_POPUP_ENV;
use hyperion_cli::storage::{
    DISABLE_KEYRING_ENV, NO_ENV_FILE_ENV, VAULT_FILE_FILENAME, VAULT_KEY_FILENAME,
};
use hyperion_core::{
    EncryptedFileVault, ExpiryCheckingVault, SecretExpiryStore, SecretVault, VaultError,
};
use tempfile::tempdir;

// Deterministic throwaway test-only OpenSSH ed25519 keypair (never used outside unit/E2E tests).
const TEST_RECIPIENT_PUB: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDHhxYV8db7JwOaFnGkLVg25S5UlZDod2vchhlZKWWmZ alice@test";
const TEST_RECIPIENT_PRIV: &str = "\
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACAx4cWFfHW+ycDmhZxpC1YNuUuVJWQ6Hdr3IYZWSllpmQAAAJDNfpIQzX6S
EAAAAAtzc2gtZWQyNTUxOQAAACAx4cWFfHW+ycDmhZxpC1YNuUuVJWQ6Hdr3IYZWSllpmQ
AAAEAxdemx4gBDRJDx4tGPnNxgjZFpJwYzMiV0qI7+9EcQwjHhxYV8db7JwOaFnGkLVg25
S5UlZDod2vchhlZKWWmZAAAACmFsaWNlQHRlc3QBAgM=
-----END OPENSSH PRIVATE KEY-----
";

fn hyperion_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hyperion")
}

fn cli_cmd(home: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(hyperion_bin());
    cmd.current_dir(cwd);
    cmd.env("HYPERION_HOME", home);
    cmd.env(DISABLE_KEYRING_ENV, "1");
    cmd.env(NO_POPUP_ENV, "1");
    cmd.env_remove(NO_ENV_FILE_ENV);
    cmd
}

/// Opens the recipient's isolated file vault wrapped with `ExpiryCheckingVault` without
/// mutating process-wide environment variables (keeping `#![forbid(unsafe_code)]`).
fn open_isolated_vault(home: &Path) -> ExpiryCheckingVault<EncryptedFileVault> {
    let key_bytes = fs::read(home.join(VAULT_KEY_FILENAME)).expect("read vault.key");
    let key: [u8; 32] = key_bytes.try_into().expect("32-byte vault key");
    let file_vault = EncryptedFileVault::new(home.join(VAULT_FILE_FILENAME), key);
    let expiries = SecretExpiryStore::new(home.join("secret-expiries.json"));
    ExpiryCheckingVault::new(file_vault, expiries)
}

#[cfg(unix)]
#[test]
fn lease_share_to_env_hydrate_and_post_ttl_expiry_rejection() {
    let key_dir = tempdir().expect("tempdir for ssh keys");
    let sender_home = tempdir().expect("tempdir for sender home");
    let recipient_home = tempdir().expect("tempdir for recipient home");
    let project_dir = tempdir().expect("tempdir for project");

    let pubkey_path = key_dir.path().join("id_ed25519.pub");
    let privkey_path = key_dir.path().join("id_ed25519");
    fs::write(&pubkey_path, TEST_RECIPIENT_PUB).expect("write pubkey");
    fs::write(&privkey_path, TEST_RECIPIENT_PRIV).expect("write privkey");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&privkey_path, fs::Permissions::from_mode(0o600))
            .expect("chmod 0600 privkey");
    }

    let real_secret = "sk_live_v03_bundle_secret_999";
    let internal_secret = "internal_v03_bundle_token_777";

    // Sender policy scopes a custom secret to one host; the bundle must carry that scope.
    fs::write(
        sender_home.path().join("hyperion.toml"),
        "version = 1\n[secrets.INTERNAL_API_TOKEN]\nhosts = [\"api.internal.example\"]\n",
    )
    .expect("write sender policy");
    let set_internal = cli_cmd(sender_home.path(), project_dir.path())
        .args([
            "secret",
            "set",
            "INTERNAL_API_TOKEN",
            "--value",
            internal_secret,
        ])
        .output()
        .expect("run hyperion secret set");
    assert!(
        set_internal.status.success(),
        "secret set failed: {}",
        String::from_utf8_lossy(&set_internal.stderr)
    );

    // 1. Sender stores STRIPE_API_KEY in their vault.
    let set_out = cli_cmd(sender_home.path(), project_dir.path())
        .args(["secret", "set", "STRIPE_API_KEY", "--value", real_secret])
        .output()
        .expect("run hyperion secret set");
    assert!(
        set_out.status.success(),
        "secret set failed: {}",
        String::from_utf8_lossy(&set_out.stderr)
    );

    // 2. Sender exports an age-encrypted TTL lease bundle.
    let bundle_path = project_dir.path().join("team.hyp-lease");
    let mut share = cli_cmd(sender_home.path(), project_dir.path());
    share.args([
        "lease",
        "share",
        "--keys",
        "STRIPE_API_KEY,INTERNAL_API_TOKEN",
        "--identity",
        privkey_path.to_str().expect("utf8 privkey path"),
        "--to",
        pubkey_path.to_str().expect("utf8 pubkey path"),
        "--ttl",
        "1h",
        "--out",
        bundle_path.to_str().expect("utf8 bundle path"),
    ]);
    let share_out = support::run_on_terminal(&share, "reveal");
    assert!(
        share_out.status.success(),
        "lease share failed: {}",
        String::from_utf8_lossy(&share_out.stderr)
    );

    let share_stdout = String::from_utf8_lossy(&share_out.stdout);
    let share_stderr = String::from_utf8_lossy(&share_out.stderr);
    let raw_bundle = fs::read(&bundle_path).expect("read bundle bytes");
    assert!(
        !share_stdout.contains(real_secret),
        "real secret must never appear in lease share stdout"
    );
    assert!(
        !share_stderr.contains(real_secret),
        "real secret must never appear in lease share stderr"
    );
    assert!(
        !raw_bundle
            .windows(real_secret.len())
            .any(|w| w == real_secret.as_bytes()),
        "real secret must never appear in plaintext inside raw bundle bytes"
    );

    // 3. Recipient has a ghosted .env and hydrates from the bundle.
    let dotenv_path = project_dir.path().join(".env");
    let dotenv_contents = "STRIPE_API_KEY=HYP_GHOST_STRIPE_API_KEY\nINTERNAL_API_TOKEN=HYP_GHOST_INTERNAL_API_TOKEN\n";
    fs::write(&dotenv_path, dotenv_contents).expect("write ghosted .env");

    for include_available_secret in [true, false] {
        let incomplete_home = tempdir().expect("tempdir for incomplete import");
        let incomplete_dotenv = project_dir.path().join("incomplete.env");
        let mut contents = String::from("MISSING=HYP_GHOST_MISSING\n");
        if include_available_secret {
            contents.push_str("STRIPE_API_KEY=HYP_GHOST_STRIPE_API_KEY\n");
        }
        fs::write(&incomplete_dotenv, &contents).expect("write incomplete import .env");

        let out = cli_cmd(incomplete_home.path(), project_dir.path())
            .args(["env", "import"])
            .arg(&bundle_path)
            .arg("--file")
            .arg(&incomplete_dotenv)
            .arg("--identity")
            .arg(&privkey_path)
            .output()
            .expect("run incomplete env import");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "incomplete import must fail");
        assert!(stdout.contains("Vault import incomplete"), "{stdout}");
        assert!(!stdout.contains("Hydrated vault"), "{stdout}");
        assert!(
            stderr.contains("1 secret(s) still missing from vault: HYP_GHOST_MISSING"),
            "{stderr}"
        );
        if include_available_secret {
            let vault = open_isolated_vault(incomplete_home.path());
            assert_eq!(
                vault
                    .get("HYP_GHOST_STRIPE_API_KEY")
                    .expect("imported secret")
                    .expose(),
                real_secret
            );
        }
    }

    // 3a. A tampered bundle, or one pinned to a different signer, is refused before anything
    // is decrypted or written.
    let mut tampered = raw_bundle.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    let tampered_path = project_dir.path().join("tampered.hyp-lease");
    fs::write(&tampered_path, &tampered).expect("write tampered bundle");
    for (bundle, signer) in [
        (&tampered_path, None),
        (
            &bundle_path,
            Some("SHA256:AAAAnotTheSenderAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        ),
    ] {
        let refused_home = tempdir().expect("tempdir for refused home");
        let mut cmd = cli_cmd(refused_home.path(), project_dir.path());
        cmd.args([
            "env",
            "hydrate",
            "--file",
            dotenv_path.to_str().expect("utf8 dotenv path"),
            "--from-bundle",
            bundle.to_str().expect("utf8 bundle path"),
            "--identity",
            privkey_path.to_str().expect("utf8 privkey path"),
        ]);
        if let Some(signer) = signer {
            cmd.args(["--signer", signer]);
        }
        let out = cmd.output().expect("run hyperion env hydrate");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "refused bundle must fail");
        assert!(
            stderr.contains("signature") || stderr.contains("signed by"),
            "{stderr}"
        );
        assert!(!stderr.contains(real_secret) && !stderr.contains(internal_secret));
        assert!(
            !refused_home.path().join("secret-scopes.json").exists()
                && !refused_home.path().join("secret-expiries.json").exists(),
            "nothing is imported from a refused bundle"
        );
    }

    let hydrate_out = cli_cmd(recipient_home.path(), project_dir.path())
        .args([
            "env",
            "hydrate",
            "--file",
            dotenv_path.to_str().expect("utf8 dotenv path"),
            "--from-bundle",
            bundle_path.to_str().expect("utf8 bundle path"),
            "--identity",
            privkey_path.to_str().expect("utf8 privkey path"),
            "--signer",
            "SHA256:ICQIv+e6JjCaONKpWCjDtwS/p85pdYAWr0zGbCPD+0s",
        ])
        .output()
        .expect("run hyperion env hydrate");
    assert!(
        hydrate_out.status.success(),
        "env hydrate failed: {}",
        String::from_utf8_lossy(&hydrate_out.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&hydrate_out.stdout).contains(real_secret),
        "real secret must never appear in env hydrate stdout"
    );
    assert!(
        !String::from_utf8_lossy(&hydrate_out.stderr).contains(real_secret),
        "real secret must never appear in env hydrate stderr"
    );

    // .env MUST remain ghosted (never plaintext!).
    let dotenv_after = fs::read_to_string(&dotenv_path).expect("read .env after hydrate");
    assert!(
        dotenv_after.contains("HYP_GHOST_STRIPE_API_KEY"),
        ".env must still contain HYP_GHOST_STRIPE_API_KEY"
    );
    assert!(
        !dotenv_after.contains(real_secret),
        ".env must NEVER contain plaintext secret after hydration"
    );

    // Recipient vault must return the hydrated secret before expiry.
    let recipient_vault = open_isolated_vault(recipient_home.path());
    let hydrated = recipient_vault
        .get("HYP_GHOST_STRIPE_API_KEY")
        .expect("hydrated secret must be readable before expiry");
    assert_eq!(hydrated.expose(), real_secret);

    // Host scopes travel with the bundle and are restored on the recipient.
    let scopes: std::collections::BTreeMap<String, Vec<String>> = serde_json::from_slice(
        &fs::read(recipient_home.path().join("secret-scopes.json")).expect("read scopes"),
    )
    .expect("scope json");
    assert_eq!(
        scopes.get("HYP_GHOST_INTERNAL_API_TOKEN"),
        Some(&vec!["api.internal.example".to_owned()])
    );
    assert_eq!(
        scopes.get("HYP_GHOST_STRIPE_API_KEY"),
        Some(&vec!["api.stripe.com".to_owned()])
    );

    // 4. Overwrite recipient_home/secret-expiries.json with an expired timestamp (1_000)
    // and assert the vault fails closed with VaultError::Expired.
    let expiries_path = recipient_home.path().join("secret-expiries.json");
    fs::write(
        &expiries_path,
        "{\n  \"HYP_GHOST_STRIPE_API_KEY\": 1000\n}\n",
    )
    .expect("overwrite secret-expiries.json with expired timestamp");

    let err = recipient_vault
        .get("HYP_GHOST_STRIPE_API_KEY")
        .expect_err("expired leased secret must fail closed");
    assert!(
        matches!(
            err,
            VaultError::Expired {
                ref placeholder,
                expires_at_ms: 1_000,
                ..
            } if placeholder == "HYP_GHOST_STRIPE_API_KEY"
        ),
        "expected VaultError::Expired for HYP_GHOST_STRIPE_API_KEY, got: {err:?}"
    );
}

#[test]
fn env_import_rejects_invalid_explicit_bundle_without_placeholders() {
    let home = tempdir().expect("tempdir for home");
    let cwd = tempdir().expect("tempdir for cwd");
    fs::write(cwd.path().join(".env"), "APP_MODE=development\n").expect("write .env");
    fs::create_dir(cwd.path().join("directory.hyp-lease")).expect("create bundle directory");

    for source_args in [
        &["missing.hyp-lease"][..],
        &["--from-bundle", "directory.hyp-lease"][..],
    ] {
        let out = cli_cmd(home.path(), cwd.path())
            .args(["env", "import"])
            .args(source_args)
            .output()
            .expect("run hyperion env import");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "invalid explicit bundle must fail");
        assert!(
            stderr.contains(source_args.last().expect("bundle path")),
            "{stderr}"
        );
    }
}

#[test]
fn hyp_hook_generates_scripts_for_zsh_bash_and_fish() {
    let home = tempdir().expect("tempdir for home");
    let cwd = tempdir().expect("tempdir for cwd");

    for shell in ["zsh", "bash", "fish"] {
        let out = cli_cmd(home.path(), cwd.path())
            .args(["hook", shell])
            .output()
            .unwrap_or_else(|err| panic!("failed to run hyperion hook {shell}: {err}"));

        assert!(
            out.status.success(),
            "hyperion hook {shell} exited non-zero: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let script = String::from_utf8_lossy(&out.stdout);
        assert!(
            script.contains("HYPERION_ACTIVE"),
            "{shell} hook script must guard against recursion with HYPERION_ACTIVE"
        );
        assert!(
            script.contains("HYP_GHOST_"),
            "{shell} hook script must detect ghost placeholders"
        );
        assert!(
            script.contains(".env.local"),
            "{shell} hook script must consider .env.local"
        );
        for shim in ["claude", "codex", "gh", "curl"] {
            assert!(
                script.contains(shim),
                "{shell} hook script must define shim for `{shim}`"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn hyp_hook_wraps_shims_with_only_a_ghosted_env_local() {
    use std::os::unix::fs::PermissionsExt as _;

    let home = tempdir().expect("tempdir for home");
    let cwd = tempdir().expect("tempdir for cwd");
    let bin = tempdir().expect("tempdir for fake binaries");
    for (name, body) in [("hyp", "echo \"WRAPPED:$*\""), ("gh", "echo \"DIRECT:$*\"")] {
        let executable = bin.path().join(name);
        fs::write(&executable, format!("#!/bin/sh\n{body}\n")).expect("write fake binary");
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755))
            .expect("make fake binary executable");
    }
    let path = std::env::join_paths(std::iter::once(bin.path().to_path_buf()).chain(
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
    ))
    .expect("build test PATH");
    fs::write(cwd.path().join(".env.local"), "API_KEY=HYP_GHOST_OPENAI\n")
        .expect("write ghosted .env.local");

    for (shell, flags) in [
        ("zsh", &["-f"][..]),
        ("bash", &["--noprofile", "--norc"][..]),
        ("fish", &["--no-config"][..]),
    ] {
        let hook = cli_cmd(home.path(), cwd.path())
            .args(["hook", shell])
            .output()
            .expect("generate shell hook");
        assert!(hook.status.success(), "failed to generate {shell} hook");
        let script = String::from_utf8(hook.stdout).expect("UTF-8 shell hook");
        let output = match Command::new(shell)
            .args(flags)
            .arg("-c")
            .arg(format!("{script}\ngh pr list"))
            .current_dir(cwd.path())
            .env("HOME", home.path())
            .env("PATH", &path)
            .env_remove("BASH_ENV")
            .env_remove("HYPERION_ACTIVE")
            .output()
        {
            Ok(output) => output,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound && shell != "bash" => {
                eprintln!("skipping {shell} hook execution: shell unavailable");
                continue;
            }
            Err(err) => panic!("failed to run {shell}: {err}"),
        };
        assert!(
            output.status.success(),
            "{shell} hook failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            "WRAPPED:run -- gh pr list",
            "{shell} hook must wrap gh when only .env.local exists"
        );
    }
}
