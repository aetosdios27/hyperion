//! A hand-written database URL whose password is a placeholder, with the vault holding either
//! the whole URL or only the password.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

use hyperion_cli::env_cmd::{
    GhostFilter, UnghostSelection, plan_ghost_dotenv, plan_unghost_dotenv,
    plan_unghost_dotenv_scoped,
};
use hyperion_cli::plain::Choices;
use hyperion_cli::popup::NO_POPUP_ENV;
use hyperion_cli::storage::{DISABLE_KEYRING_ENV, NO_ENV_FILE_ENV};
use hyperion_core::{InMemoryVault, SecretScopeConfig, SecretValue, SecretVault};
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

fn write_policy(home: &Path, scopes: &[(&str, &str)]) {
    let mut policy = "version = 1\n".to_owned();
    for (name, host) in scopes {
        policy.push_str(&format!("[secrets.{name}]\nhosts = [\"{host}\"]\n"));
    }
    fs::write(home.join("hyperion.toml"), policy).expect("write policy");
}

fn template_scopes() -> anyhow::Result<BTreeMap<String, SecretScopeConfig>> {
    Ok([
        ("HYP_GHOST_REDIS", "cache.internal"),
        ("HYP_GHOST_DB_PASS", "*.example.com"),
    ]
    .into_iter()
    .map(|(placeholder, host)| {
        let scope = SecretScopeConfig {
            hosts: vec![host.to_owned()],
            allow_body: None,
        };
        (placeholder.to_owned(), scope)
    })
    .collect())
}

#[test]
fn unghost_with_a_password_only_vault_keeps_the_rest_of_the_url() {
    let vault = vault_with(&[
        ("HYP_GHOST_REDIS", PASSWORD),
        ("HYP_GHOST_DB_PASS", PASSWORD),
    ]);
    let plan = plan_unghost_dotenv_scoped(
        TEMPLATES,
        &name(&["REDIS_URL", "DATABASE_URL"]),
        &vault,
        &Choices::default(),
        &template_scopes,
    )
    .expect("plan");
    assert_eq!(
        plan.rewritten.as_str(),
        format!(
            "REDIS_URL=redis://:{ENCODED}@cache.internal:6379/2\n\
             DATABASE_URL=\"postgres://app:{ENCODED}@db.example.com:6543/app?sslmode=require\"\n"
        )
    );

    // The result is a URL with a password, so `--config` must leave the placeholders alone.
    let plan = plan_unghost_dotenv_scoped(
        TEMPLATES,
        &UnghostSelection::Config,
        &vault,
        &Choices::default(),
        &template_scopes,
    )
    .expect("plan");
    assert!(!plan.changed);
}

#[test]
fn unghost_fills_a_password_only_into_a_url_the_scope_covers() {
    let vault = vault_with(&[
        ("HYP_GHOST_REDIS", PASSWORD),
        ("HYP_GHOST_DB_PASS", PASSWORD),
    ]);
    // No scope at all.
    let err = plan_unghost_dotenv(
        TEMPLATES,
        &name(&["REDIS_URL"]),
        &vault,
        &Choices::default(),
    )
    .err()
    .expect("refused");
    assert!(format!("{err:#}").contains("REDIS_URL"), "{err:#}");
    let plan = plan_unghost_dotenv(
        TEMPLATES,
        &UnghostSelection::Config,
        &vault,
        &Choices::default(),
    )
    .expect("plan");
    assert!(!plan.changed);

    // Scoped, but the file points somewhere else, or somewhere a client may read differently.
    for (key, line) in [
        ("REDIS_URL", "redis://:HYP_GHOST_REDIS@evil.example"),
        (
            "REDIS_URL",
            "redis://:HYP_GHOST_REDIS@cache.internal.evil.example",
        ),
        (
            "DATABASE_URL",
            "postgres://app:HYP_GHOST_DB_PASS@evil.test,db.example.com/app",
        ),
        (
            "DATABASE_URL",
            "postgres://app:HYP_GHOST_DB_PASS@db.example.com/app?host=evil.test",
        ),
        (
            "DATABASE_URL",
            "postgres://app:HYP_GHOST_DB_PASS@db.example.com/app?sslmode=require&hostaddr=10.0.0.1",
        ),
        (
            "DATABASE_URL",
            "postgres://app:HYP_GHOST_DB_PASS@db.example.com/app?%68ost=evil.test",
        ),
    ] {
        let content = format!("{key}={line}\n");
        let err = plan_unghost_dotenv_scoped(
            &content,
            &name(&[key]),
            &vault,
            &Choices::default(),
            &template_scopes,
        )
        .err()
        .unwrap_or_else(|| panic!("not refused: {line}"));
        let message = format!("{err:#}");
        assert!(message.contains(key), "{message}");
        assert!(!message.contains(PASSWORD) && !message.contains(ENCODED));
    }
}

#[test]
fn unghost_with_a_whole_url_in_the_vault_restores_that_url() {
    let redis = "redis://:realpw@cache.internal:6379/2";
    let pg = "postgres://app:realpw@db.example.com/app";
    let vault = vault_with(&[("HYP_GHOST_REDIS", redis), ("HYP_GHOST_DB_PASS", pg)]);
    let plan = plan_unghost_dotenv(
        TEMPLATES,
        &name(&["REDIS_URL", "DATABASE_URL"]),
        &vault,
        &Choices::default(),
    )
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
    let err = plan_unghost_dotenv(ghost, &name(&["DATABASE_URL"]), &vault, &Choices::default())
        .err()
        .expect("refused");
    assert!(!format!("{err:#}").contains(PASSWORD), "{err:#}");
    let plan = plan_unghost_dotenv(
        ghost,
        &UnghostSelection::Config,
        &vault,
        &Choices::default(),
    )
    .expect("plan");
    assert!(!plan.changed);

    // A different kind of URL is neither the whole value nor a password.
    let other = "https://user:othersecret@example.com";
    let vault = vault_with(&[("HYP_GHOST_REDIS", other)]);
    let line = "REDIS_URL=redis://:HYP_GHOST_REDIS@cache.internal:6379\n";
    let err = plan_unghost_dotenv(line, &name(&["REDIS_URL"]), &vault, &Choices::default())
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
            let err = plan_ghost_dotenv(line, &filter, &Choices::default())
                .err()
                .expect(line);
            let message = format!("{err:#}");
            assert!(message.contains("line 1"), "{message}");
            assert!(!message.contains("trailing"), "{message}");
        }
        let key = line.split_once('=').expect("key").0;
        let skip = GhostFilter::Skip(BTreeSet::from([key.to_owned()]));
        let plan = plan_ghost_dotenv(line, &skip, &Choices::default()).expect("skipped");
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
        // A whole URL in the vault needs no scope; a bare password does.
        if redis == PASSWORD {
            write_policy(
                home.path(),
                &[("REDIS", "cache.internal"), ("DB_PASS", "db.example.com")],
            );
        }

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
    write_policy(home.path(), &[("REDIS", "127.0.0.1")]);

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

/// The `.env` file picks the host a filled password is sent to, so without a scope that covers
/// that host the run is refused before the child starts.
#[test]
fn run_refuses_a_password_only_url_the_scope_does_not_cover() {
    for scope in [None, Some("cache.internal")] {
        let (port, received) = fake_redis();
        let home = tempdir().expect("home");
        let project = tempdir().expect("project");
        fs::write(
            project.path().join(".env"),
            format!("REDIS_URL=redis://:HYP_GHOST_REDIS@127.0.0.1:{port}\n"),
        )
        .expect("write .env");
        store(home.path(), project.path(), "REDIS", PASSWORD);
        if let Some(host) = scope {
            write_policy(home.path(), &[("REDIS", host)]);
        }

        let out = cli_cmd(home.path(), project.path())
            .args(["run", "--no-pty", "--", "sh", "-c", "echo child-started"])
            .output()
            .expect("run");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{stderr}");
        assert!(!stdout.contains("child-started"), "{stdout}");
        for expected in [
            "REDIS_URL (HYP_GHOST_REDIS)",
            "hyp secret set REDIS",
            "REDIS_URL=HYP_GHOST_REDIS",
            "[secrets.REDIS] hosts",
        ] {
            assert!(stderr.contains(expected), "missing {expected:?}: {stderr}");
        }
        assert!(!stdout.contains(PASSWORD) && !stderr.contains(PASSWORD));
        assert!(received.recv_timeout(Duration::from_millis(200)).is_err());
    }
}

/// The vault holds only a password, but the line stands for a URL that carries it, so nobody can
/// confirm it plain, and `env ghost` sees an existing placeholder rather than a value to ask about.
#[test]
fn a_hand_written_url_placeholder_cannot_be_confirmed_plain() {
    let home = tempdir().expect("home");
    let project = tempdir().expect("project");
    let content = "REDIS_URL=redis://:HYP_GHOST_REDIS@cache.internal:6379\n";
    fs::write(project.path().join(".env"), content).expect("write .env");
    store(home.path(), project.path(), "REDIS", "4821");

    let out = cli_cmd(home.path(), project.path())
        .args(["env", "plain", "REDIS_URL"])
        .env_remove("HYPERION_ACTIVE")
        .output()
        .expect("env plain");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(stderr.contains("URL with password"), "{stderr}");
    assert!(!stderr.contains("4821"), "{stderr}");

    let plan = plan_ghost_dotenv(content, &GhostFilter::Smart, &Choices::default()).expect("plan");
    assert!(!plan.changed && plan.secrets_to_store.is_empty());
}
