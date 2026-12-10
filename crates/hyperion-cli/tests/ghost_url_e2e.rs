//! A hand-written database URL whose password is a placeholder, with the vault holding either
//! the whole URL or only the password.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

use hyperion_cli::env_cmd::{
    GhostFilter, UnghostSelection, plan_ghost_dotenv, plan_unghost_dotenv,
};
use hyperion_cli::popup::NO_POPUP_ENV;
use hyperion_cli::storage::{DISABLE_KEYRING_ENV, NO_ENV_FILE_ENV};
use hyperion_core::{InMemoryVault, SecretValue, SecretVault};
use tempfile::tempdir;

/// Needs percent-encoding in every position that could break a URL.
const PASSWORD: &str = "p@ss:w/rd?#%1";
const ENCODED: &str = "p%40ss%3Aw%2Frd%3F%23%251";

fn cli_cmd(home: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hyperion"));
    cmd.current_dir(cwd)
        .env("HYPERION_HOME", home)
        .env(DISABLE_KEYRING_ENV, "1")
        .env(NO_POPUP_ENV, "1")
        .env_remove(NO_ENV_FILE_ENV);
    cmd
}

fn store(home: &Path, cwd: &Path, name: &str, value: &str) {
    let out = cli_cmd(home, cwd)
        .args(["secret", "set", name, "--value", value])
        .output()
        .expect("secret set");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn vault_with(entries: &[(&str, &str)]) -> InMemoryVault {
    let vault = InMemoryVault::new();
    for (placeholder, value) in entries {
        vault
            .set(placeholder, SecretValue::new((*value).to_owned()))
            .expect("set");
    }
    vault
}

fn name(keys: &[&str]) -> UnghostSelection {
    UnghostSelection::Keys {
        keys: keys
            .iter()
            .map(|k| (*k).to_owned())
            .collect::<BTreeSet<_>>(),
        allow_secret: true,
    }
}

const TEMPLATES: &str = concat!(
    "REDIS_URL=redis://:HYP_GHOST_REDIS@cache.internal:6379/2\n",
    "DATABASE_URL=\"postgres://app:HYP_GHOST_DB_PASS@db.example.com:6543/app?sslmode=require\"\n",
);

#[test]
fn unghost_with_a_password_only_vault_keeps_the_rest_of_the_url() {
    let vault = vault_with(&[
        ("HYP_GHOST_REDIS", PASSWORD),
        ("HYP_GHOST_DB_PASS", PASSWORD),
    ]);
    let plan = plan_unghost_dotenv(TEMPLATES, &name(&["REDIS_URL", "DATABASE_URL"]), &vault)
        .expect("plan");
    assert_eq!(
        plan.rewritten.as_str(),
        format!(
            "REDIS_URL=redis://:{ENCODED}@cache.internal:6379/2\n\
             DATABASE_URL=\"postgres://app:{ENCODED}@db.example.com:6543/app?sslmode=require\"\n"
        )
    );

    // The result is a URL with a password, so `--config` must leave the placeholders alone.
    let plan = plan_unghost_dotenv(TEMPLATES, &UnghostSelection::Config, &vault).expect("plan");
    assert!(!plan.changed);
}

#[test]
fn unghost_with_a_whole_url_in_the_vault_restores_that_url() {
    let redis = "redis://:realpw@cache.internal:6379/2";
    let pg = "postgres://app:realpw@db.example.com/app";
    let vault = vault_with(&[("HYP_GHOST_REDIS", redis), ("HYP_GHOST_DB_PASS", pg)]);
    let plan = plan_unghost_dotenv(TEMPLATES, &name(&["REDIS_URL", "DATABASE_URL"]), &vault)
        .expect("plan");
    assert_eq!(
        plan.rewritten.as_str(),
        format!("REDIS_URL={redis}\nDATABASE_URL=\"{pg}\"\n")
    );
}

#[test]
fn unghost_never_replaces_a_url_with_something_that_cannot_stand_for_it() {
    // Hyperion's own loopback DSN stands for a whole URL; a bare password cannot replace it.
    let ghost = "DATABASE_URL=postgres://hyp_ghost:HYP_GHOST_DATABASE_URL@127.0.0.1:15432/app?sslmode=disable\n";
    let vault = vault_with(&[("HYP_GHOST_DATABASE_URL", PASSWORD)]);
    let err = plan_unghost_dotenv(ghost, &name(&["DATABASE_URL"]), &vault)
        .err()
        .expect("refused");
    assert!(!format!("{err:#}").contains(PASSWORD), "{err:#}");
    let plan = plan_unghost_dotenv(ghost, &UnghostSelection::Config, &vault).expect("plan");
    assert!(!plan.changed);

    // A different kind of URL is neither the whole value nor a password.
    let other = "https://user:othersecret@example.com";
    let vault = vault_with(&[("HYP_GHOST_REDIS", other)]);
    let line = "REDIS_URL=redis://:HYP_GHOST_REDIS@cache.internal:6379\n";
    let err = plan_unghost_dotenv(line, &name(&["REDIS_URL"]), &vault)
        .err()
        .expect("refused");
    assert!(!format!("{err:#}").contains("othersecret"), "{err:#}");
}

#[test]
fn ghost_refuses_a_malformed_placeholder_instead_of_storing_it() {
    for line in [
        "API_KEY=HYP_GHOST_api_key\n",
        "FOO=HYP_GHOST_FOO trailing\n",
        "DATABASE_URL=postgres://hyp_ghost:HYP_GHOST_db@127.0.0.1:15432/app\n",
        "REDIS_URL=redis://:HYP_GHOST_redis@cache.internal:6379\n",
    ] {
        for filter in [GhostFilter::Smart, GhostFilter::All] {
            let err = plan_ghost_dotenv(line, &filter).err().expect(line);
            let message = format!("{err:#}");
            assert!(message.contains("line 1"), "{message}");
            assert!(!message.contains("trailing"), "{message}");
        }
        let key = line.split_once('=').expect("key").0;
        let skip = GhostFilter::Skip(BTreeSet::from([key.to_owned()]));
        let plan = plan_ghost_dotenv(line, &skip).expect("skipped");
        assert!(!plan.changed && plan.secrets_to_store.is_empty());
    }
}

#[test]
fn run_gives_the_child_a_listener_dsn_for_password_only_and_whole_url_secrets() {
    for (redis, pg) in [
        (PASSWORD, PASSWORD),
        (
            "redis://:realpw@cache.internal:6379/2",
            "postgres://app:realpw@db.example.com:6543/app",
        ),
    ] {
        let home = tempdir().expect("home");
        let project = tempdir().expect("project");
        fs::write(project.path().join(".env"), TEMPLATES).expect("write .env");
        store(home.path(), project.path(), "REDIS", redis);
        store(home.path(), project.path(), "DB_PASS", pg);

        let out = cli_cmd(home.path(), project.path())
            .args(["run", "--no-pty", "--", "sh", "-c"])
            .arg("printf '%s\\n%s' \"$REDIS_URL\" \"$DATABASE_URL\"")
            .output()
            .expect("run");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        let (child_redis, child_pg) = stdout.split_once('\n').expect("two URLs");
        assert!(
            child_redis.starts_with("redis://hyp_ghost_") && child_redis.contains("@127.0.0.1:"),
            "{child_redis}"
        );
        assert!(child_redis.ends_with("/2"), "{child_redis}");
        assert!(
            child_pg.starts_with("postgres://hyp_ghost_") && child_pg.contains("@127.0.0.1:"),
            "{child_pg}"
        );
        assert!(child_pg.contains("/app?sslmode=disable"), "{child_pg}");
        for secret in [PASSWORD, ENCODED, "realpw"] {
            assert!(!stdout.contains(secret) && !stderr.contains(secret));
        }
    }
}

/// A Redis server that answers `+OK` to everything and reports what it was sent.
fn fake_redis() -> (u16, mpsc::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let tx = tx.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 1024];
                while let Ok(n @ 1..) = stream.read(&mut buf) {
                    if tx.send(buf[..n].to_vec()).is_err() || stream.write_all(b"+OK\r\n").is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    (port, rx)
}

#[cfg(unix)]
#[test]
fn run_authenticates_to_the_host_in_the_env_file_with_the_vault_password() {
    // Two variables share one password but name different servers.
    let (port_a, sent_a) = fake_redis();
    let (port_b, sent_b) = fake_redis();
    let home = tempdir().expect("home");
    let project = tempdir().expect("project");
    fs::write(
        project.path().join(".env"),
        format!(
            "REDIS_URL=redis://app:HYP_GHOST_REDIS@127.0.0.1:{port_a}\n\
             CACHE_URL=redis://app:HYP_GHOST_REDIS@127.0.0.1:{port_b}\n"
        ),
    )
    .expect("write .env");
    store(home.path(), project.path(), "REDIS", PASSWORD);

    let client = r#"
        ping() {
          rest=${1#redis://}; user=${rest%%:*}; rest=${rest#*:}; token=${rest%%@*}
          port=${rest##*:}; port=${port%%/*}
          exec 3<>/dev/tcp/127.0.0.1/$port
          printf '*3\r\n$4\r\nAUTH\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n*1\r\n$4\r\nPING\r\n' \
            ${#user} "$user" ${#token} "$token" >&3
          read -r -t 10 auth <&3; read -r -t 10 pong <&3; exec 3>&-
          printf '%s %s\n' "$auth" "$pong"
        }
        ping "$REDIS_URL"; ping "$CACHE_URL"
    "#;
    let out = cli_cmd(home.path(), project.path())
        .args(["run", "--no-pty", "--", "bash", "-c", client])
        .output()
        .expect("run");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(!stdout.contains(PASSWORD) && !stderr.contains(PASSWORD));

    for received in [sent_a, sent_b] {
        let first = received
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or_else(|_| panic!("no upstream connection: {stdout}{stderr}"));
        let text = String::from_utf8_lossy(&first);
        assert!(
            text.contains("AUTH") && text.contains(PASSWORD),
            "upstream did not get the vault password ({stdout})"
        );
    }
}

/// The `.env` file picks the host a filled password is sent to, so the secret's host scope has
/// to hold for it.
#[cfg(unix)]
#[test]
fn run_never_sends_a_filled_password_outside_the_secret_host_scope() {
    let (port, received) = fake_redis();
    let home = tempdir().expect("home");
    let project = tempdir().expect("project");
    fs::write(
        project.path().join(".env"),
        format!("REDIS_URL=redis://:HYP_GHOST_REDIS@127.0.0.1:{port}\n"),
    )
    .expect("write .env");
    store(home.path(), project.path(), "REDIS", PASSWORD);
    fs::write(
        home.path().join("hyperion.toml"),
        "version = 1\n[secrets.REDIS]\nhosts = [\"cache.internal\"]\n",
    )
    .expect("write policy");

    let client = r#"
        rest=${REDIS_URL#redis://}; user=${rest%%:*}; rest=${rest#*:}; token=${rest%%@*}
        port=${rest##*:}; port=${port%%/*}
        exec 3<>/dev/tcp/127.0.0.1/$port
        printf '*3\r\n$4\r\nAUTH\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n*1\r\n$4\r\nPING\r\n' \
          ${#user} "$user" ${#token} "$token" >&3
        read -r -t 10 auth <&3; read -r -t 10 pong <&3
        printf '%s\n%s\n' "$auth" "$pong"
    "#;
    let out = cli_cmd(home.path(), project.path())
        .args(["run", "--no-pty", "--", "bash", "-c", client])
        .output()
        .expect("run");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("outside this secret's scope"), "{stdout}");
    assert!(received.recv_timeout(Duration::from_millis(500)).is_err());
}
