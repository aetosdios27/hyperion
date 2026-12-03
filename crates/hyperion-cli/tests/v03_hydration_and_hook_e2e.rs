#![forbid(unsafe_code)]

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
    let share_out = cli_cmd(sender_home.path(), project_dir.path())
        .args([
            "lease",
            "share",
            "--keys",
            "STRIPE_API_KEY",
            "--to",
            pubkey_path.to_str().expect("utf8 pubkey path"),
            "--ttl",
            "1h",
            "--out",
            bundle_path.to_str().expect("utf8 bundle path"),
        ])
        .output()
        .expect("run hyperion lease share");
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
    let dotenv_contents = "STRIPE_API_KEY=HYP_GHOST_STRIPE_API_KEY\n";
    fs::write(&dotenv_path, dotenv_contents).expect("write ghosted .env");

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
            "{shell} hook script must detect HYP_GHOST_ in .env"
        );
        for shim in ["claude", "codex", "gh", "curl"] {
            assert!(
                script.contains(shim),
                "{shell} hook script must define shim for `{shim}`"
            );
        }
    }
}
