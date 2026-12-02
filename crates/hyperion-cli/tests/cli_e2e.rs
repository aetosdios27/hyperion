#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use clap::Parser;
use http_body_util::BodyExt;
use hyperion_cli::cli::{Cli, Command as CliCommand, SecretCommand};
use hyperion_cli::popup::NO_POPUP_ENV;
use hyperion_cli::storage::{
    DISABLE_KEYRING_ENV, NO_ENV_FILE_ENV, STARTER_CONFIG_TOML, normalize_secret_name,
    parse_secret_binding,
};
use hyperion_cli::tunnel::{CLOUDFLARED_BIN_ENV, TunnelHandle};
use hyperion_cli::ui::ui_static_router;
use hyperion_core::{
    AuditLedger, CA_BUNDLE_ENV_VARS, CapabilityTokenService, PROXY_ENV_VARS, PolicyEngine,
};
use hyperion_proxy::{ControlState, EscalationCoordinator, relay_router};
use tempfile::tempdir;
use tower::ServiceExt;

fn hyperion_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hyperion")
}

fn cli_cmd(home: &std::path::Path) -> Command {
    let mut cmd = Command::new(hyperion_bin());
    cmd.env("HYPERION_HOME", home);
    cmd.env(DISABLE_KEYRING_ENV, "1");
    cmd.env(NO_POPUP_ENV, "1");
    cmd.env(NO_ENV_FILE_ENV, "1");
    cmd
}

#[test]
fn starter_config_toml_parses_cleanly() {
    PolicyEngine::from_toml(STARTER_CONFIG_TOML).expect("starter hyperion.toml must be valid");
}

#[test]
fn secret_name_and_binding_validation() {
    assert_eq!(
        normalize_secret_name("stripe_key").expect("valid"),
        ("STRIPE_KEY".to_owned(), "HYP_GHOST_STRIPE_KEY".to_owned())
    );
    assert_eq!(
        normalize_secret_name("HYP_GHOST_GITHUB_TOKEN").expect("valid"),
        (
            "GITHUB_TOKEN".to_owned(),
            "HYP_GHOST_GITHUB_TOKEN".to_owned()
        )
    );
    assert!(normalize_secret_name("123_BAD").is_err());
    assert!(normalize_secret_name("BAD-NAME").is_err());
    assert!(normalize_secret_name("").is_err());
    assert!(normalize_secret_name("HYP_GHOST_").is_err());

    let (env_var, name, placeholder) =
        parse_secret_binding("OPENAI_API_KEY=openai_prod").expect("valid binding");
    assert_eq!(env_var, "OPENAI_API_KEY");
    assert_eq!(name, "OPENAI_PROD");
    assert_eq!(placeholder, "HYP_GHOST_OPENAI_PROD");

    assert!(parse_secret_binding("NO_EQUALS").is_err());
    assert!(parse_secret_binding("=SECRET").is_err());
    assert!(parse_secret_binding("ENV=123BAD").is_err());
}

#[test]
fn cli_parsing_all_subcommands() {
    let init = Cli::try_parse_from(["hyperion", "--dir", "/tmp/hyp", "init", "--force"])
        .expect("parse init");
    assert_eq!(init.dir.as_deref(), Some(std::path::Path::new("/tmp/hyp")));
    assert!(matches!(
        init.command,
        CliCommand::Init(args) if args.force
    ));

    let set = Cli::try_parse_from(["hyperion", "secret", "set", "STRIPE_KEY", "--from-stdin"])
        .expect("parse secret set");
    assert!(matches!(
        set.command,
        CliCommand::Secret(s)
            if matches!(
                s.command,
                SecretCommand::Set(ref a) if a.name == "STRIPE_KEY" && a.from_stdin && a.value.is_none()
            )
    ));

    let list = Cli::try_parse_from(["hyperion", "secret", "list"]).expect("parse secret list");
    assert!(matches!(
        list.command,
        CliCommand::Secret(s) if matches!(s.command, SecretCommand::List)
    ));

    let rm =
        Cli::try_parse_from(["hyperion", "secret", "rm", "STRIPE_KEY"]).expect("parse secret rm");
    assert!(matches!(
        rm.command,
        CliCommand::Secret(s) if matches!(s.command, SecretCommand::Rm(ref a) if a.name == "STRIPE_KEY")
    ));

    let up = Cli::try_parse_from([
        "hyperion",
        "up",
        "--config",
        "custom.toml",
        "--proxy-addr",
        "127.0.0.1:9001",
        "--control-addr",
        "127.0.0.1:9002",
        "--relay-addr",
        "127.0.0.1:9003",
        "--public-url",
        "https://relay.example.com",
    ])
    .expect("parse up");
    assert!(matches!(
        up.command,
        CliCommand::Up(a)
            if a.proxy_addr.port() == 9001
                && a.control_addr.port() == 9002
                && a.relay_addr.map(|r| r.port()) == Some(9003)
                && a.public_url.as_deref() == Some("https://relay.example.com")
    ));

    let run = Cli::try_parse_from([
        "hyperion",
        "run",
        "--secret",
        "STRIPE_KEY=STRIPE_PROD",
        "--secret",
        "GH_TOKEN=GITHUB",
        "--sandbox-agent",
        "--",
        "python3",
        "-m",
        "agent",
        "--verbose",
    ])
    .expect("parse run");
    assert!(matches!(
        run.command,
        CliCommand::Run(a)
            if a.secrets == vec!["STRIPE_KEY=STRIPE_PROD", "GH_TOKEN=GITHUB"]
                && a.sandbox_agent
                && a.cmd == vec!["python3", "-m", "agent", "--verbose"]
                && a.proxy_addr.port() == 0
                && a.control_addr.port() == 0
    ));

    let audit =
        Cli::try_parse_from(["hyperion", "audit", "--limit", "25", "--json"]).expect("parse audit");
    assert!(matches!(
        audit.command,
        CliCommand::Audit(a) if a.limit == 25 && a.json
    ));

    let prompt = Cli::try_parse_from([
        "hyperion",
        "prompt",
        "esc_42",
        "--url",
        "http://127.0.0.1:8788",
        "--token-file",
        "/tmp/prompt.tok",
    ])
    .expect("parse prompt");
    assert!(matches!(
        prompt.command,
        CliCommand::Prompt(p)
            if p.escalation_id == "esc_42"
                && p.url == "http://127.0.0.1:8788"
                && p.token_file.as_deref() == Some(std::path::Path::new("/tmp/prompt.tok"))
    ));

    let run_surface = Cli::try_parse_from([
        "hyperion",
        "run",
        "--surface",
        "tmux",
        "--no-pty",
        "--",
        "echo",
        "hi",
    ])
    .expect("parse run surface");
    assert!(matches!(
        run_surface.command,
        CliCommand::Run(a)
            if a.surface == hyperion_cli::popup::ApprovalSurface::Tmux && a.no_pty
    ));
}

#[tokio::test]
async fn embedded_ui_router_and_relay_isolation() {
    let ui = ui_static_router();

    // Root serves 200 OK HTML
    let root_res = ui
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .expect("root response");
    assert_eq!(root_res.status(), StatusCode::OK);
    let ct = root_res
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(ct.contains("text/html"), "expected text/html, got {ct}");
    let body = root_res.into_body().collect().await.unwrap().to_bytes();
    assert!(
        String::from_utf8_lossy(&body)
            .to_ascii_lowercase()
            .contains("<html"),
        "expected HTML document"
    );

    // Client-side SPA route /escalate/esc_1 serves 200 OK HTML
    let esc_res = ui
        .clone()
        .oneshot(
            Request::builder()
                .uri("/escalate/esc_1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("escalate response");
    assert_eq!(esc_res.status(), StatusCode::OK);
    let esc_ct = esc_res
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(esc_ct.contains("text/html"));

    // /api/* routes must NOT SPA-fallback to index.html
    let api_res = ui
        .oneshot(
            Request::builder()
                .uri("/api/unknown")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("api response");
    assert_eq!(api_res.status(), StatusCode::NOT_FOUND);

    // Relay router with embedded UI: /escalate/esc_1 -> 200 OK HTML,
    // while /api/audit, /api/events, and / -> 403 Forbidden.
    let ledger = Arc::new(AuditLedger::open_in_memory().expect("in-memory ledger"));
    let tokens = Arc::new(CapabilityTokenService::new([7u8; 32]));
    let coordinator = Arc::new(EscalationCoordinator::new(ledger, tokens));
    let state = ControlState::new(coordinator);
    let relay = relay_router(state, Some(ui_static_router()));

    let relay_esc = relay
        .clone()
        .oneshot(
            Request::builder()
                .uri("/escalate/esc_1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("relay escalate");
    assert_eq!(relay_esc.status(), StatusCode::OK);
    let relay_ct = relay_esc
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(relay_ct.contains("text/html"));

    for forbidden_path in ["/api/audit", "/api/events", "/"] {
        let res = relay
            .clone()
            .oneshot(
                Request::builder()
                    .uri(forbidden_path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("relay forbidden check");
        assert_eq!(
            res.status(),
            StatusCode::FORBIDDEN,
            "expected 403 Forbidden on relay path {forbidden_path}"
        );
    }
}

#[test]
fn e2e_init_secret_lifecycle_audit_and_run_env_injection() {
    let temp = tempdir().expect("tempdir");
    let home = temp.path();

    // 1. `hyperion init` creates ca.pem, ca-key.pem, hyperion.toml, audit.db
    let init_out = cli_cmd(home).arg("init").output().expect("run init");
    assert!(
        init_out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    assert!(home.join("ca.pem").is_file(), "ca.pem missing");
    assert!(home.join("ca-key.pem").is_file(), "ca-key.pem missing");
    assert!(
        home.join("hyperion.toml").is_file(),
        "hyperion.toml missing"
    );
    assert!(home.join("audit.db").is_file(), "audit.db missing");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(home).expect("dir meta").permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        let key_mode = fs::metadata(home.join("ca-key.pem"))
            .expect("ca key meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(key_mode, 0o600);
    }

    // 2. `hyperion secret set` via --from-stdin never echoes real secret
    let real_secret = "sk_live_super_secret_never_leak_987654321";
    let mut set_child = cli_cmd(home)
        .args(["secret", "set", "test_api", "--from-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn secret set");
    set_child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(format!("{real_secret}\n").as_bytes())
        .expect("write secret");
    let set_out = set_child.wait_with_output().expect("wait secret set");
    assert!(
        set_out.status.success(),
        "secret set failed: {}",
        String::from_utf8_lossy(&set_out.stderr)
    );
    let set_stdout = String::from_utf8_lossy(&set_out.stdout);
    let set_stderr = String::from_utf8_lossy(&set_out.stderr);
    assert!(
        set_stdout.contains("stored TEST_API") && set_stdout.contains("HYP_GHOST_TEST_API"),
        "unexpected secret set output: {set_stdout}"
    );
    assert!(
        !set_stdout.contains('\x1b'),
        "piped output must not contain ANSI escapes: {set_stdout:?}"
    );
    assert!(!set_stdout.contains(real_secret));
    assert!(!set_stderr.contains(real_secret));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let vault_key_mode = fs::metadata(home.join("vault.key"))
            .expect("vault.key meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(vault_key_mode, 0o600);
    }

    // 3. `hyperion secret list` shows placeholder, never real secret
    let list_out = cli_cmd(home)
        .args(["secret", "list"])
        .output()
        .expect("run secret list");
    assert!(list_out.status.success());
    let list_stdout = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_stdout.contains("TEST_API"));
    assert!(list_stdout.contains("HYP_GHOST_TEST_API"));
    assert!(!list_stdout.contains(real_secret));

    // 4. `hyperion run` injects all proxy + CA env vars and Ghost placeholder (NEVER real secret)
    #[cfg(unix)]
    {
        let run_out = cli_cmd(home)
            .args([
                "run",
                "--secret",
                "TEST_TOKEN=TEST_API",
                "--",
                "sh",
                "-c",
                "env",
            ])
            .output()
            .expect("run child env");
        assert!(
            run_out.status.success(),
            "run failed: {}",
            String::from_utf8_lossy(&run_out.stderr)
        );
        let env_stdout = String::from_utf8_lossy(&run_out.stdout);
        let env_stderr = String::from_utf8_lossy(&run_out.stderr);
        let ca_path = home.join("ca.pem").to_string_lossy().into_owned();

        for proxy_var in PROXY_ENV_VARS {
            let prefix = format!("{proxy_var}=http://127.0.0.1:");
            assert!(
                env_stdout.lines().any(|line| line.starts_with(&prefix)),
                "missing {proxy_var} in child env:\n{env_stdout}"
            );
        }

        for ca_var in CA_BUNDLE_ENV_VARS {
            let expected = format!("{ca_var}={ca_path}");
            assert!(
                env_stdout.lines().any(|line| line == expected),
                "missing {expected} in child env:\n{env_stdout}"
            );
        }

        assert!(
            env_stdout
                .lines()
                .any(|line| line == "TEST_TOKEN=HYP_GHOST_TEST_API"),
            "missing Ghost placeholder binding in child env:\n{env_stdout}"
        );
        assert!(
            !env_stdout.contains(real_secret),
            "REAL SECRET LEAKED INTO CHILD ENV!"
        );
        assert!(
            !env_stderr.contains(real_secret),
            "REAL SECRET LEAKED INTO STDERR!"
        );

        // Child non-zero exit code propagation
        let exit_out = cli_cmd(home)
            .args(["run", "--", "sh", "-c", "exit 42"])
            .output()
            .expect("run exit 42");
        assert_eq!(exit_out.status.code(), Some(42));
    }

    // 5. `hyperion run` fails closed when --secret references a missing vault key
    let missing_out = cli_cmd(home)
        .args([
            "run",
            "--secret",
            "MISSING_VAR=DOES_NOT_EXIST",
            "--",
            "sh",
            "-c",
            "echo should-not-run",
        ])
        .output()
        .expect("run missing secret");
    assert!(
        !missing_out.status.success(),
        "run must fail closed when secret is missing"
    );
    assert!(
        !String::from_utf8_lossy(&missing_out.stdout).contains("should-not-run"),
        "child command must not execute when secret is missing"
    );

    // 6. `hyperion audit --json` returns valid JSON array
    let audit_out = cli_cmd(home)
        .args(["audit", "--json"])
        .output()
        .expect("run audit --json");
    assert!(audit_out.status.success());
    let parsed: serde_json::Value =
        serde_json::from_slice(&audit_out.stdout).expect("valid JSON audit output");
    assert!(parsed.is_array());

    // 7. `hyperion secret rm` removes the secret and subsequent list is empty
    let rm_out = cli_cmd(home)
        .args(["secret", "rm", "TEST_API"])
        .output()
        .expect("run secret rm");
    assert!(rm_out.status.success());
    assert!(String::from_utf8_lossy(&rm_out.stdout).contains("removed TEST_API"));

    let list_after_rm = cli_cmd(home)
        .args(["secret", "list"])
        .output()
        .expect("run secret list after rm");
    assert!(list_after_rm.status.success());
    assert!(String::from_utf8_lossy(&list_after_rm.stdout).contains("no secrets stored yet"));
}

#[test]
fn cli_parsing_tunnel_flags_and_conflicts() {
    let up = Cli::try_parse_from(["hyperion", "up", "--tunnel"]).expect("parse up --tunnel");
    assert!(matches!(
        up.command,
        CliCommand::Up(a) if a.tunnel && a.public_url.is_none()
    ));

    let run = Cli::try_parse_from(["hyperion", "run", "--tunnel", "--", "echo", "hi"])
        .expect("parse run --tunnel");
    assert!(matches!(
        run.command,
        CliCommand::Run(a) if a.tunnel && a.public_url.is_none() && a.cmd == vec!["echo", "hi"]
    ));

    // --tunnel and --public-url must conflict on both `up` and `run`
    let up_conflict = Cli::try_parse_from([
        "hyperion",
        "up",
        "--tunnel",
        "--public-url",
        "https://relay.example.com",
    ]);
    assert!(
        up_conflict.is_err(),
        "`hyperion up --tunnel --public-url ...` must be rejected"
    );

    let run_conflict = Cli::try_parse_from([
        "hyperion",
        "run",
        "--tunnel",
        "--public-url",
        "https://relay.example.com",
        "--",
        "echo",
        "hi",
    ]);
    assert!(
        run_conflict.is_err(),
        "`hyperion run --tunnel --public-url ...` must be rejected"
    );
}

#[test]
fn cli_parsing_no_popup_flags() {
    let up_no_popup =
        Cli::try_parse_from(["hyperion", "up", "--no-popup"]).expect("parse up --no-popup");
    assert!(matches!(
        up_no_popup.command,
        CliCommand::Up(a) if a.no_popup
    ));

    let run_no_popup = Cli::try_parse_from(["hyperion", "run", "--no-popup", "--", "echo", "hi"])
        .expect("parse run --no-popup");
    assert!(matches!(
        run_no_popup.command,
        CliCommand::Run(a) if a.no_popup && a.cmd == vec!["echo", "hi"]
    ));

    if std::env::var_os(NO_POPUP_ENV).is_none() {
        let up_default = Cli::try_parse_from(["hyperion", "up"]).expect("parse up default");
        assert!(matches!(
            up_default.command,
            CliCommand::Up(a) if !a.no_popup
        ));

        let run_default = Cli::try_parse_from(["hyperion", "run", "--", "echo", "hi"])
            .expect("parse run default");
        assert!(matches!(
            run_default.command,
            CliCommand::Run(a) if !a.no_popup && a.cmd == vec!["echo", "hi"]
        ));
    }
}

#[cfg(unix)]
/// Creates an executable script at `path` without this test process ever holding a write
/// handle to it.
///
/// Writing the script directly races with other tests in this binary that spawn processes
/// in parallel: a fork that lands while our write fd is open inherits it until the child
/// execs, and exec'ing the script during that window fails with `ETXTBSY` ("Text file
/// busy"). Instead, the body goes to a scratch file (a leaked fd to it is harmless, since it
/// is never executed) and a short-lived `install` subprocess creates the executable, so the
/// only writer of `path` is a process our forks cannot inherit from.
/// Returns the value of a `key  value` row in the session banner.
fn banner_value<'a>(output: &'a str, key: &str) -> Option<&'a str> {
    output.lines().find_map(|line| {
        let rest = line.trim_start().strip_prefix(key)?;
        rest.starts_with(' ').then(|| rest.trim())
    })
}

fn write_executable_script(path: &std::path::Path, body: &str) {
    let mut staging = path.as_os_str().to_owned();
    staging.push(".body");
    let staging = std::path::PathBuf::from(staging);
    fs::write(&staging, body).expect("write script body");
    let status = Command::new("install")
        .arg("-m")
        .arg("755")
        .arg(&staging)
        .arg(path)
        .status()
        .expect("run install");
    assert!(status.success(), "install script to {}", path.display());
    fs::remove_file(&staging).expect("remove script body");
}

#[cfg(unix)]
#[tokio::test]
async fn tunnel_handle_smoke_and_failure_modes() {
    let temp = tempdir().expect("tempdir");
    let args_file = temp.path().join("args.txt");
    let pid_file = temp.path().join("pid.txt");
    let fake_bin = temp.path().join("fake-cloudflared.sh");

    write_executable_script(
        &fake_bin,
        &format!(
            "#!/bin/sh\n\
             echo $$ > '{}'\n\
             echo \"$*\" > '{}'\n\
             echo '2026-01-01 INF +------------------------------------------------------------+' >&2\n\
             echo '2026-01-01 INF |  https://smoke-test.trycloudflare.com  |' >&2\n\
             echo '2026-01-01 INF +------------------------------------------------------------+' >&2\n\
             exec sleep 60\n",
            pid_file.display(),
            args_file.display()
        ),
    );

    let relay_addr: SocketAddr = "127.0.0.1:49123".parse().unwrap();
    let handle = TunnelHandle::start_with_bin(&fake_bin, relay_addr, Duration::from_secs(5))
        .await
        .expect("fake tunnel should start");
    assert_eq!(handle.public_url(), "https://smoke-test.trycloudflare.com");

    let recorded_args = fs::read_to_string(&args_file)
        .expect("args file written")
        .trim()
        .to_owned();
    assert_eq!(
        recorded_args,
        "tunnel --url http://127.0.0.1:49123 --no-autoupdate"
    );

    let pid = fs::read_to_string(&pid_file)
        .expect("pid file written")
        .trim()
        .to_owned();

    handle.shutdown().await;

    // Verify child process was cleanly terminated
    let alive = Command::new("kill")
        .args(["-0", &pid])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("kill -0");
    assert!(
        !alive.success(),
        "cloudflared child pid {pid} should be terminated after shutdown()"
    );

    // Early exit without URL must fail closed
    let early_exit_bin = temp.path().join("early-exit-cloudflared.sh");
    write_executable_script(
        &early_exit_bin,
        "#!/bin/sh\necho 'failed to connect to edge' >&2\nexit 1\n",
    );
    let err = TunnelHandle::start_with_bin(&early_exit_bin, relay_addr, Duration::from_secs(5))
        .await
        .err()
        .expect("early exit must return error");
    assert!(
        err.to_string().contains("trycloudflare.com"),
        "unexpected error message: {err:#}"
    );

    // Nonexistent binary must return crisp actionable error
    let missing_bin = temp.path().join("does-not-exist-cloudflared");
    let not_found_err =
        TunnelHandle::start_with_bin(&missing_bin, relay_addr, Duration::from_secs(5))
            .await
            .err()
            .expect("missing binary must return error");
    let msg = not_found_err.to_string();
    assert!(
        msg.contains("cloudflared not found on PATH"),
        "unexpected NotFound error: {msg}"
    );
    assert!(
        msg.contains("--public-url"),
        "expected --public-url hint in NotFound error: {msg}"
    );
}

#[cfg(unix)]
#[test]
fn e2e_run_tunnel_binds_strictly_to_relay_and_handles_errors() {
    let temp = tempdir().expect("tempdir");
    let home = temp.path().join("home");
    let init_out = cli_cmd(&home).arg("init").output().expect("run init");
    assert!(init_out.status.success());

    let args_file = temp.path().join("cli-tunnel-args.txt");
    let fake_bin = temp.path().join("fake-cloudflared-e2e.sh");
    write_executable_script(
        &fake_bin,
        &format!(
            "#!/bin/sh\n\
             echo \"$*\" > '{}'\n\
             echo '|  https://smoke-test.trycloudflare.com  |' >&2\n\
             exec sleep 60\n",
            args_file.display()
        ),
    );

    let run_out = cli_cmd(&home)
        .env(CLOUDFLARED_BIN_ENV, &fake_bin)
        .args(["run", "--tunnel", "--", "sh", "-c", "echo tunnel-ok"])
        .output()
        .expect("run --tunnel");
    let stdout = String::from_utf8_lossy(&run_out.stdout);
    let stderr = String::from_utf8_lossy(&run_out.stderr);
    assert!(
        run_out.status.success(),
        "hyperion run --tunnel failed: {stderr}"
    );
    assert!(stdout.contains("tunnel-ok"), "stdout: {stdout}");
    assert_eq!(
        banner_value(&stderr, "tunnel"),
        Some("https://smoke-test.trycloudflare.com"),
        "expected active tunnel URL in banner: {stderr}"
    );

    let relay_url = banner_value(&stderr, "relay")
        .expect("expected relay banner line when --tunnel is enabled");
    let dashboard_url = banner_value(&stderr, "dashboard").expect("expected dashboard banner line");

    assert_ne!(
        relay_url, dashboard_url,
        "relay listener must be distinct from control-plane dashboard"
    );

    let recorded_args = fs::read_to_string(&args_file)
        .expect("args file")
        .trim()
        .to_owned();
    assert_eq!(
        recorded_args,
        format!("tunnel --url {relay_url} --no-autoupdate"),
        "cloudflared must point strictly at relay_addr, never control_addr"
    );

    // Nonexistent HYPERION_CLOUDFLARED_BIN must fail closed before running child command
    let missing_out = cli_cmd(&home)
        .env(CLOUDFLARED_BIN_ENV, temp.path().join("no-such-cloudflared"))
        .args(["run", "--tunnel", "--", "sh", "-c", "echo should-not-run"])
        .output()
        .expect("run --tunnel with missing binary");
    assert!(!missing_out.status.success());
    assert!(!String::from_utf8_lossy(&missing_out.stdout).contains("should-not-run"));
    assert!(
        String::from_utf8_lossy(&missing_out.stderr).contains("cloudflared not found on PATH"),
        "stderr: {}",
        String::from_utf8_lossy(&missing_out.stderr)
    );
}

#[cfg(unix)]
#[test]
fn e2e_run_with_env_file_and_presets_injects_ghosts_without_leaking_real_values() {
    let temp = tempdir().expect("tempdir");
    let home = temp.path().join("home");
    let dotenv_path = temp.path().join(".env");

    let real_secret = "sk-live-dotenv-super-secret-987654";
    fs::write(
        &dotenv_path,
        format!("# sample .env\nexport STRIPE_API_KEY=\"{real_secret}\"\nEMPTY_KEY=\n"),
    )
    .expect("write .env");

    let init = cli_cmd(&home).arg("init").output().expect("init");
    assert!(init.status.success());

    let run = cli_cmd(&home)
        .args([
            "run",
            "--preset",
            "demo",
            "--env-file",
            dotenv_path.to_str().expect("utf8 path"),
            "--",
            "sh",
            "-c",
            "env",
        ])
        .output()
        .expect("run --env-file --preset");
    assert!(
        run.status.success(),
        "run failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );

    let stdout = String::from_utf8_lossy(&run.stdout);
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(
        stdout.contains("STRIPE_API_KEY=HYP_GHOST_STRIPE_API_KEY"),
        "expected ghost placeholder in child env, got:\n{stdout}"
    );
    assert!(
        !stdout.contains(real_secret),
        "real secret must never appear in child env"
    );
    assert!(
        !stderr.contains(real_secret),
        "real secret must never appear in stderr"
    );

    // Unknown preset must fail closed before running child command.
    let bad = cli_cmd(&home)
        .args([
            "run",
            "--preset",
            "nonexistent",
            "--",
            "sh",
            "-c",
            "echo nope",
        ])
        .output()
        .expect("run unknown preset");
    assert!(!bad.status.success());
    assert!(!String::from_utf8_lossy(&bad.stdout).contains("nope"));
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("unknown --preset"),
        "stderr: {}",
        String::from_utf8_lossy(&bad.stderr)
    );
}

#[cfg(unix)]
#[test]
fn e2e_run_injects_merged_no_proxy_deno_cert_and_bypasses_loopback() {
    use std::io::Read;
    use std::net::TcpListener;

    let temp = tempdir().expect("tempdir");
    let home = temp.path().join("home");
    let init = cli_cmd(&home).arg("init").output().expect("init");
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let ca_path = home.join("ca.pem").to_string_lossy().into_owned();

    // 1. Verify NO_PROXY / no_proxy merging (preserving pre-existing corp.local) + DENO_CERT.
    let env_run = cli_cmd(&home)
        .env("NO_PROXY", "corp.local")
        .env_remove("no_proxy")
        .args(["run", "--", "sh", "-c", "env"])
        .output()
        .expect("run env with NO_PROXY");
    assert!(
        env_run.status.success(),
        "hyperion run env failed: {}",
        String::from_utf8_lossy(&env_run.stderr)
    );
    let env_stdout = String::from_utf8_lossy(&env_run.stdout);
    let expected_no_proxy = "localhost,127.0.0.1,::1,corp.local";
    assert!(
        env_stdout
            .lines()
            .any(|line| line == format!("NO_PROXY={expected_no_proxy}")),
        "expected merged NO_PROXY in child env:\n{env_stdout}"
    );
    assert!(
        env_stdout
            .lines()
            .any(|line| line == format!("no_proxy={expected_no_proxy}")),
        "expected merged no_proxy in child env:\n{env_stdout}"
    );
    assert!(
        env_stdout
            .lines()
            .any(|line| line == format!("DENO_CERT={ca_path}")),
        "expected DENO_CERT={ca_path} in child env:\n{env_stdout}"
    );

    // 2. Verify a direct HTTP request from the child to a local 127.0.0.1 listener bypasses
    //    the proxy cleanly even under a strict default-deny policy.
    let deny_config = temp.path().join("deny-all.toml");
    fs::write(
        &deny_config,
        "version = 1\n\n[defaults]\nunmatched_action = \"deny\"\n",
    )
    .expect("write deny-all.toml");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let local_addr = listener.local_addr().expect("local addr");
    let server_handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept loopback client");
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut req_buf = [0u8; 1024];
        let _ = stream.read(&mut req_buf);
        let response =
            "HTTP/1.1 200 OK\r\nContent-Length: 14\r\nConnection: close\r\n\r\nloopback-alive";
        stream
            .write_all(response.as_bytes())
            .expect("write loopback response");
        let _ = stream.flush();
    });

    let target_url = format!("http://{local_addr}/ping");
    let has_curl = Command::new("curl")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    let has_python3 = Command::new("python3")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());

    let mut loopback_cmd = cli_cmd(&home);
    loopback_cmd
        .env("NO_PROXY", "corp.local")
        .env_remove("no_proxy")
        .args([
            "run",
            "--config",
            deny_config.to_str().expect("utf8 config path"),
            "--",
        ]);
    if has_curl {
        loopback_cmd.args(["curl", "-fsS", "--max-time", "5", &target_url]);
    } else if has_python3 {
        let script = format!(
            "import urllib.request; print(urllib.request.urlopen('{target_url}', timeout=5).read().decode())"
        );
        loopback_cmd.args(["python3", "-c", &script]);
    } else {
        panic!("neither curl nor python3 is available to run loopback bypass test");
    }

    let loopback_out = loopback_cmd.output().expect("run loopback bypass request");
    server_handle.join().expect("loopback server thread");

    assert!(
        loopback_out.status.success(),
        "loopback request should bypass default-deny proxy: stderr={}",
        String::from_utf8_lossy(&loopback_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&loopback_out.stdout).contains("loopback-alive"),
        "unexpected loopback response stdout: {}",
        String::from_utf8_lossy(&loopback_out.stdout)
    );

    // Confirm the request never hit the MITM proxy (audit ledger remains empty).
    let audit_out = cli_cmd(&home)
        .args(["audit", "--json"])
        .output()
        .expect("audit --json");
    assert!(audit_out.status.success());
    let events: Vec<serde_json::Value> =
        serde_json::from_slice(&audit_out.stdout).expect("valid audit json");
    assert!(
        events.is_empty(),
        "loopback request must bypass the proxy, but audit ledger recorded: {events:?}"
    );
}

#[cfg(unix)]
#[test]
fn e2e_python3_runtime_smoke_env_hygiene() {
    let python_available = Command::new("python3")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !python_available {
        return;
    }

    let temp = tempdir().expect("tempdir");
    let home = temp.path().join("home");
    let init = cli_cmd(&home).arg("init").output().expect("init");
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let ca_path = home.join("ca.pem").to_string_lossy().into_owned();
    let py_script = r#"import json, os
keys = ("REQUESTS_CA_BUNDLE", "SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "CURL_CA_BUNDLE", "DENO_CERT", "NO_PROXY", "no_proxy", "HTTP_PROXY", "HTTPS_PROXY")
print(json.dumps({k: os.environ.get(k) for k in keys}))
"#;

    let run_out = cli_cmd(&home)
        .env("NO_PROXY", "internal.corp")
        .env_remove("no_proxy")
        .args(["run", "--", "python3", "-c", py_script])
        .output()
        .expect("run python3 smoke");
    assert!(
        run_out.status.success(),
        "python3 runtime smoke failed: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );

    let env_map: serde_json::Value =
        serde_json::from_slice(&run_out.stdout).expect("valid JSON from python3");
    assert_eq!(
        env_map["REQUESTS_CA_BUNDLE"].as_str(),
        Some(ca_path.as_str())
    );
    assert_eq!(env_map["SSL_CERT_FILE"].as_str(), Some(ca_path.as_str()));
    assert_eq!(
        env_map["NODE_EXTRA_CA_CERTS"].as_str(),
        Some(ca_path.as_str())
    );
    assert_eq!(env_map["CURL_CA_BUNDLE"].as_str(), Some(ca_path.as_str()));
    assert_eq!(env_map["DENO_CERT"].as_str(), Some(ca_path.as_str()));
    assert_eq!(
        env_map["NO_PROXY"].as_str(),
        Some("localhost,127.0.0.1,::1,internal.corp")
    );
    assert_eq!(
        env_map["no_proxy"].as_str(),
        Some("localhost,127.0.0.1,::1,internal.corp")
    );
    assert!(
        env_map["HTTP_PROXY"]
            .as_str()
            .is_some_and(|v| v.starts_with("http://127.0.0.1:")),
        "unexpected HTTP_PROXY: {:?}",
        env_map["HTTP_PROXY"]
    );
    assert!(
        env_map["HTTPS_PROXY"]
            .as_str()
            .is_some_and(|v| v.starts_with("http://127.0.0.1:")),
        "unexpected HTTPS_PROXY: {:?}",
        env_map["HTTPS_PROXY"]
    );
}

#[test]
fn cli_parsing_zero_flag_opt_out_flags() {
    let up = Cli::try_parse_from(["hyperion", "up", "--no-default-preset", "--no-env-file"])
        .expect("parse up opt-outs");
    assert!(matches!(
        up.command,
        CliCommand::Up(a) if a.no_default_preset && a.no_env_file
    ));

    let run = Cli::try_parse_from([
        "hyperion",
        "run",
        "--no-default-preset",
        "--no-env-file",
        "--",
        "echo",
        "hi",
    ])
    .expect("parse run opt-outs");
    assert!(matches!(
        run.command,
        CliCommand::Run(a) if a.no_default_preset && a.no_env_file && a.cmd == vec!["echo", "hi"]
    ));

    if std::env::var_os(NO_ENV_FILE_ENV).is_none() {
        let run_default = Cli::try_parse_from(["hyperion", "run", "--", "echo", "hi"])
            .expect("parse run defaults");
        assert!(matches!(
            run_default.command,
            CliCommand::Run(a) if !a.no_default_preset && !a.no_env_file
        ));
    }
}

#[cfg(unix)]
#[test]
fn e2e_run_auto_initializes_fresh_dir_and_applies_default_preset() {
    let temp = tempdir().expect("tempdir");
    let fresh_home = temp.path().join("fresh-hyperion-home");
    assert!(!fresh_home.exists(), "fresh_home must not exist yet");

    // Run directly with --dir pointing at a brand-new uninitialized directory (no `hyperion init`).
    let run_out = Command::new(hyperion_bin())
        .env(DISABLE_KEYRING_ENV, "1")
        .env(NO_POPUP_ENV, "1")
        .env(NO_ENV_FILE_ENV, "1")
        .args([
            "--dir",
            fresh_home.to_str().expect("utf8 path"),
            "run",
            "--",
            "sh",
            "-c",
            "echo auto-init-ok",
        ])
        .output()
        .expect("run on uninitialized dir");

    let stdout = String::from_utf8_lossy(&run_out.stdout);
    let stderr = String::from_utf8_lossy(&run_out.stderr);
    assert!(
        run_out.status.success(),
        "hyperion run on fresh dir failed: {stderr}"
    );
    assert!(stdout.contains("auto-init-ok"), "stdout: {stdout}");

    // Auto-init must create CA, starter hyperion.toml, and audit ledger silently.
    assert!(fresh_home.join("ca.pem").is_file(), "ca.pem missing");
    assert!(
        fresh_home.join("ca-key.pem").is_file(),
        "ca-key.pem missing"
    );
    assert!(
        fresh_home.join("hyperion.toml").is_file(),
        "hyperion.toml missing"
    );
    assert!(fresh_home.join("audit.db").is_file(), "audit.db missing");
    assert!(
        !stdout.contains("initialized") && !stderr.contains("initialized"),
        "auto-init must stay silent (no verbose init banner):\nstdout={stdout}\nstderr={stderr}"
    );

    // Default preset must be auto-applied on the starter config.
    assert!(
        stderr.contains("default preset"),
        "expected default preset in startup summary:\n{stderr}"
    );
    let policy_row = banner_value(&stderr, "policy").expect("policy row in banner");
    assert!(
        policy_row.contains("default preset"),
        "expected default preset in policy row: {policy_row}"
    );
    assert!(
        !policy_row.contains("0 rules"),
        "default preset should load rules, got: {policy_row}"
    );

    // --no-default-preset disables automatic default preset application.
    let no_preset_out = cli_cmd(&fresh_home)
        .args([
            "run",
            "--no-default-preset",
            "--",
            "sh",
            "-c",
            "echo no-preset-ok",
        ])
        .output()
        .expect("run --no-default-preset");
    assert!(no_preset_out.status.success());
    let no_preset_stderr = String::from_utf8_lossy(&no_preset_out.stderr);
    let no_preset_policy =
        banner_value(&no_preset_stderr, "policy").expect("policy row with --no-default-preset");
    assert!(
        !no_preset_policy.contains("default preset") && no_preset_policy.contains("0 rules"),
        "expected 0 rules without default preset, got: {no_preset_policy}"
    );
}

#[cfg(unix)]
#[test]
fn e2e_run_auto_detects_cwd_dotenv_and_respects_no_env_file() {
    let temp = tempdir().expect("tempdir");
    let home = temp.path().join("home");
    let workdir = temp.path().join("project");
    fs::create_dir_all(&workdir).expect("create workdir");

    let real_secret = "sk-live-autodetect-secret-never-leak-424242";
    fs::write(
        workdir.join(".env"),
        format!("OPENAI_API_KEY=\"{real_secret}\"\nGITHUB_TOKEN=ghp_super_secret_token_999\n"),
    )
    .expect("write .env");

    // 1. Auto-detect ./.env with zero flags (remove NO_ENV_FILE_ENV).
    let run_out = cli_cmd(&home)
        .env_remove(NO_ENV_FILE_ENV)
        .current_dir(&workdir)
        .args(["run", "--", "sh", "-c", "env"])
        .output()
        .expect("run auto-detect .env");
    let stdout = String::from_utf8_lossy(&run_out.stdout);
    let stderr = String::from_utf8_lossy(&run_out.stderr);
    assert!(
        run_out.status.success(),
        "hyperion run auto-detect .env failed: {stderr}"
    );
    assert!(
        stdout
            .lines()
            .any(|l| l == "OPENAI_API_KEY=HYP_GHOST_OPENAI_API_KEY"),
        "expected auto-injected OPENAI_API_KEY ghost placeholder:\n{stdout}"
    );
    assert!(
        stdout
            .lines()
            .any(|l| l == "GITHUB_TOKEN=HYP_GHOST_GITHUB_TOKEN"),
        "expected auto-injected GITHUB_TOKEN ghost placeholder:\n{stdout}"
    );
    assert!(
        !stdout.contains(real_secret) && !stderr.contains(real_secret),
        "real secret must never leak into stdout or stderr"
    );
    assert!(
        !stdout.contains("ghp_super_secret_token_999")
            && !stderr.contains("ghp_super_secret_token_999"),
        "second real secret must never leak into stdout or stderr"
    );
    assert!(
        stderr.contains("auto .env"),
        "expected startup summary to note auto .env:\n{stderr}"
    );

    // 2. --no-env-file disables auto-detection.
    let disabled_out = cli_cmd(&home)
        .env_remove(NO_ENV_FILE_ENV)
        .env_remove("OPENAI_API_KEY")
        .env_remove("GITHUB_TOKEN")
        .current_dir(&workdir)
        .args(["run", "--no-env-file", "--", "sh", "-c", "env"])
        .output()
        .expect("run --no-env-file");
    let disabled_stdout = String::from_utf8_lossy(&disabled_out.stdout);
    let disabled_stderr = String::from_utf8_lossy(&disabled_out.stderr);
    assert!(
        disabled_out.status.success(),
        "hyperion run --no-env-file failed: {disabled_stderr}"
    );
    assert!(
        !disabled_stdout.contains("HYP_GHOST_OPENAI_API_KEY"),
        "--no-env-file must not auto-load ./.env:\n{disabled_stdout}"
    );
    assert!(
        !disabled_stderr.contains("auto .env"),
        "--no-env-file must not report auto .env:\n{disabled_stderr}"
    );
}

#[cfg(unix)]
#[test]
fn e2e_run_explicit_config_skips_auto_default_preset() {
    let temp = tempdir().expect("tempdir");
    let home = temp.path().join("home");
    let custom_cfg = temp.path().join("custom.toml");
    fs::write(
        &custom_cfg,
        "version = 1\n\n[defaults]\nunmatched_action = \"deny\"\n",
    )
    .expect("write custom.toml");

    let run_out = cli_cmd(&home)
        .args([
            "run",
            "--config",
            custom_cfg.to_str().expect("utf8 path"),
            "--",
            "sh",
            "-c",
            "echo custom-cfg-ok",
        ])
        .output()
        .expect("run with explicit --config");
    let stdout = String::from_utf8_lossy(&run_out.stdout);
    let stderr = String::from_utf8_lossy(&run_out.stderr);
    assert!(
        run_out.status.success(),
        "run with explicit --config failed: {stderr}"
    );
    assert!(stdout.contains("custom-cfg-ok"));

    let policy_row = banner_value(&stderr, "policy").expect("policy row");
    assert!(
        policy_row.contains("0 rules") && !policy_row.contains("default preset"),
        "explicit --config must NOT auto-inject default preset, got: {policy_row}"
    );
}

#[cfg(unix)]
#[test]
fn e2e_run_malformed_auto_dotenv_warns_while_explicit_env_file_fails_hard() {
    let temp = tempdir().expect("tempdir");
    let home = temp.path().join("home");
    let workdir = temp.path().join("bad-dotenv-project");
    fs::create_dir_all(&workdir).expect("create workdir");

    let bad_dotenv = workdir.join(".env");
    fs::write(&bad_dotenv, "THIS_LINE_HAS_NO_EQUALS_SIGN\n").expect("write malformed .env");

    // 1. Auto-detected malformed ./.env: warn gently on stderr and continue cleanly.
    let auto_out = cli_cmd(&home)
        .env_remove(NO_ENV_FILE_ENV)
        .current_dir(&workdir)
        .args(["run", "--", "sh", "-c", "echo still-ran"])
        .output()
        .expect("run with malformed auto .env");
    let auto_stdout = String::from_utf8_lossy(&auto_out.stdout);
    let auto_stderr = String::from_utf8_lossy(&auto_out.stderr);
    assert!(
        auto_out.status.success(),
        "malformed auto-detected ./.env must not crash hyperion run: {auto_stderr}"
    );
    assert!(
        auto_stdout.contains("still-ran"),
        "child command must still run when auto ./.env is malformed: {auto_stdout}"
    );
    assert!(
        auto_stderr.contains("skipped ./.env"),
        "expected gentle warning on stderr for malformed ./.env:\n{auto_stderr}"
    );

    // 2. Explicitly passed --env-file <malformed>: MUST fail hard before running child.
    let explicit_out = cli_cmd(&home)
        .args([
            "run",
            "--env-file",
            bad_dotenv.to_str().expect("utf8 path"),
            "--",
            "sh",
            "-c",
            "echo should-not-run",
        ])
        .output()
        .expect("run with explicit malformed --env-file");
    assert!(
        !explicit_out.status.success(),
        "explicit malformed --env-file must fail hard"
    );
    assert!(
        !String::from_utf8_lossy(&explicit_out.stdout).contains("should-not-run"),
        "child command must not execute when explicit --env-file fails"
    );
    assert!(
        String::from_utf8_lossy(&explicit_out.stderr).contains("failed to parse --env-file"),
        "expected clear parse error on stderr:\n{}",
        String::from_utf8_lossy(&explicit_out.stderr)
    );
}

// ---------------------------------------------------------------------------------------
// Capability Leases: `hyperion lease mint|list|revoke` and `hyperion run --lease-scope`.
// ---------------------------------------------------------------------------------------

fn lease_list_json(home: &std::path::Path, all: bool) -> Vec<serde_json::Value> {
    let mut args = vec!["lease", "list", "--json"];
    if all {
        args.push("--all");
    }
    let out = cli_cmd(home).args(&args).output().expect("lease list");
    assert!(
        out.status.success(),
        "lease list failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice::<Vec<serde_json::Value>>(&out.stdout).expect("lease list JSON")
}

/// Every file of the SQLite ledger (main DB, WAL, shared memory) as lossy text.
fn ledger_bytes(home: &std::path::Path) -> String {
    ["audit.db", "audit.db-wal", "audit.db-shm"]
        .iter()
        .filter_map(|f| fs::read(home.join(f)).ok())
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .collect()
}

#[test]
fn cli_parsing_lease_subcommands_and_run_lease_flags() {
    use hyperion_cli::cli::LeaseCommand;
    use hyperion_core::CapabilityScope;

    let mint = Cli::try_parse_from([
        "hyperion",
        "lease",
        "mint",
        "--subject",
        "ci-bot",
        "--scope",
        "github:read",
        "--scope",
        "custom:api.example.com:GET,POST:/v1",
        "--ttl",
        "1h30m",
        "--json",
    ])
    .expect("parse lease mint");
    let CliCommand::Lease(lease) = mint.command else {
        panic!("expected lease command");
    };
    let LeaseCommand::Mint(args) = lease.command else {
        panic!("expected lease mint");
    };
    assert_eq!(args.subject, "ci-bot");
    assert_eq!(args.scopes.len(), 2);
    assert_eq!(args.scopes[0], CapabilityScope::GithubRead);
    assert_eq!(args.ttl, Duration::from_secs(5_400));
    assert!(args.json);

    let default_ttl = Cli::try_parse_from([
        "hyperion",
        "lease",
        "mint",
        "--subject",
        "x",
        "--scope",
        "stripe:read",
    ])
    .expect("parse mint with default ttl");
    assert!(matches!(
        default_ttl.command,
        CliCommand::Lease(l)
            if matches!(l.command, LeaseCommand::Mint(ref a) if a.ttl == Duration::from_secs(1_800))
    ));

    let list = Cli::try_parse_from(["hyperion", "lease", "list", "--all", "--json"])
        .expect("parse lease list");
    assert!(matches!(
        list.command,
        CliCommand::Lease(l) if matches!(l.command, LeaseCommand::List(ref a) if a.all && a.json)
    ));

    let revoke = Cli::try_parse_from(["hyperion", "lease", "revoke", "lease_abc"])
        .expect("parse lease revoke");
    assert!(matches!(
        revoke.command,
        CliCommand::Lease(l)
            if matches!(l.command, LeaseCommand::Revoke(ref a) if a.lease_id == "lease_abc")
    ));

    let run = Cli::try_parse_from([
        "hyperion",
        "run",
        "--lease-scope",
        "github:read",
        "--lease-scope",
        "stripe:read",
        "--lease-ttl",
        "2h",
        "--",
        "agent",
    ])
    .expect("parse run with lease flags");
    let CliCommand::Run(run) = run.command else {
        panic!("expected run");
    };
    assert_eq!(
        run.lease_scopes,
        vec![CapabilityScope::GithubRead, CapabilityScope::StripeRead]
    );
    assert_eq!(run.lease_ttl, Some(Duration::from_secs(7_200)));

    // Rejections: bad scope, bad ttl, ttl without scope, mint without scope.
    for argv in [
        vec![
            "hyperion",
            "lease",
            "mint",
            "--subject",
            "x",
            "--scope",
            "github:admin",
        ],
        vec![
            "hyperion",
            "lease",
            "mint",
            "--subject",
            "x",
            "--scope",
            "github:read",
            "--ttl",
            "0",
        ],
        vec![
            "hyperion",
            "lease",
            "mint",
            "--subject",
            "x",
            "--scope",
            "github:read",
            "--ttl",
            "8d",
        ],
        vec![
            "hyperion",
            "lease",
            "mint",
            "--subject",
            "x",
            "--scope",
            "github:read",
            "--ttl",
            "30",
        ],
        vec!["hyperion", "lease", "mint", "--subject", "x"],
        vec!["hyperion", "run", "--lease-ttl", "1h", "--", "agent"],
        vec!["hyperion", "run", "--lease-scope", "nope", "--", "agent"],
    ] {
        assert!(
            Cli::try_parse_from(&argv).is_err(),
            "expected parse failure for {argv:?}"
        );
    }
}

#[test]
fn e2e_lease_mint_list_revoke_lifecycle() {
    let temp = tempdir().expect("tempdir");
    let home = temp.path();

    // Human mint: the token alone on stdout, details on stderr, token never on stderr.
    let out = cli_cmd(home)
        .args([
            "lease",
            "mint",
            "--subject",
            "ci-bot",
            "--scope",
            "github:read",
            "--scope",
            "github:read",
            "--ttl",
            "15m",
        ])
        .output()
        .expect("lease mint");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "mint failed: {stderr}");
    let human_token = stdout.trim().to_owned();
    assert_eq!(
        stdout.lines().count(),
        1,
        "stdout must be just the token: {stdout:?}"
    );
    assert!(human_token.starts_with("hyp_lease_"), "{human_token}");
    assert!(!stderr.contains(&human_token), "token leaked to stderr");
    assert!(
        stderr.contains("ci-bot") && stderr.contains("lease_"),
        "{stderr}"
    );
    assert!(stderr.contains("github:read"), "{stderr}");

    // JSON mint: includes the one-time token and lifecycle fields.
    let out = cli_cmd(home)
        .args([
            "lease",
            "mint",
            "--subject",
            "vps-1",
            "--scope",
            "stripe:read",
            "--ttl",
            "1h",
            "--json",
        ])
        .output()
        .expect("lease mint --json");
    assert!(
        out.status.success(),
        "mint --json failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let minted: serde_json::Value = serde_json::from_slice(&out.stdout).expect("mint JSON");
    let json_token = minted["token"].as_str().expect("token").to_owned();
    let json_id = minted["id"].as_str().expect("id").to_owned();
    assert!(json_token.starts_with("hyp_lease_"));
    assert!(json_id.starts_with("lease_"));
    assert_eq!(minted["subject"], "vps-1");
    assert_eq!(minted["scopes"], serde_json::json!(["stripe:read"]));
    assert_eq!(minted["status"], "active");
    assert_eq!(
        minted["expires_at_ms"].as_u64().expect("expires")
            - minted["created_at_ms"].as_u64().expect("created"),
        3_600_000
    );
    assert!(minted.get("token_hash").is_none());

    // Tokens are never persisted, only their hashes.
    let on_disk = ledger_bytes(home);
    assert!(!on_disk.is_empty(), "ledger files must exist");
    assert!(!on_disk.contains(&human_token) && !on_disk.contains(&json_token));

    // List: both active, duplicate scope collapsed, no secrets in output.
    let listed = lease_list_json(home, false);
    assert_eq!(listed.len(), 2, "{listed:?}");
    let ci = listed
        .iter()
        .find(|l| l["subject"] == "ci-bot")
        .expect("ci-bot lease");
    let ci_id = ci["id"].as_str().expect("id").to_owned();
    assert_eq!(ci["scopes"], serde_json::json!(["github:read"]));
    for lease in &listed {
        assert_eq!(lease["status"], "active");
        assert!(lease.get("token").is_none() && lease.get("token_hash").is_none());
    }

    let table = cli_cmd(home)
        .args(["lease", "list"])
        .output()
        .expect("lease list");
    let table_out = String::from_utf8_lossy(&table.stdout);
    assert!(table.status.success());
    for column in ["ID", "SUBJECT", "SCOPES", "STATUS", "EXPIRES"] {
        assert!(
            table_out.contains(column),
            "missing {column} column:\n{table_out}"
        );
    }
    assert!(
        table_out.contains(&ci_id) && table_out.contains(&json_id),
        "{table_out}"
    );
    assert!(
        table_out.contains("active") && table_out.contains("in "),
        "{table_out}"
    );
    assert!(!table_out.contains("hyp_lease_"), "{table_out}");

    // Revoke, revoke again (idempotent), and an unknown ID.
    let out = cli_cmd(home)
        .args(["lease", "revoke", &ci_id])
        .output()
        .expect("lease revoke");
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("revoked"));

    let out = cli_cmd(home)
        .args(["lease", "revoke", &ci_id])
        .output()
        .expect("lease revoke again");
    assert!(out.status.success(), "re-revoking must be idempotent");
    assert!(String::from_utf8_lossy(&out.stdout).contains("already revoked"));

    let out = cli_cmd(home)
        .args(["lease", "revoke", "lease_doesnotexist"])
        .output()
        .expect("lease revoke unknown");
    assert!(!out.status.success(), "unknown lease must fail");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("no matching lease found"), "{err}");
    assert!(!err.contains("lease_doesnotexist"), "{err}");
    assert!(err.contains("hyperion lease list --all"), "{err}");

    // Default list hides the revoked lease; --all shows it as revoked.
    let active = lease_list_json(home, false);
    assert_eq!(active.len(), 1);
    assert_eq!(active[0]["id"], json_id.as_str());
    let all = lease_list_json(home, true);
    assert_eq!(all.len(), 2);
    let revoked = all
        .iter()
        .find(|l| l["id"] == ci_id.as_str())
        .expect("revoked");
    assert_eq!(revoked["status"], "revoked");
    assert!(revoked["revoked_at_ms"].as_u64().is_some());

    // The revocation is visible to any other ledger reader (e.g. a running proxy).
    let ledger = AuditLedger::open(home.join("audit.db")).expect("open ledger");
    let row = ledger.get_lease(&ci_id).expect("get").expect("present");
    assert!(row.revoked_at_ms.is_some());
}

#[test]
fn e2e_lease_mint_rejects_invalid_input_without_storing_anything() {
    let temp = tempdir().expect("tempdir");
    let home = temp.path();

    for (args, expected) in [
        (
            vec!["--subject", "x", "--scope", "github:read", "--ttl", "0"],
            "greater than zero",
        ),
        (
            vec!["--subject", "x", "--scope", "github:read", "--ttl", "8d"],
            "maximum of 7d",
        ),
        (
            vec!["--subject", "x", "--scope", "github:read", "--ttl", "15"],
            "missing unit",
        ),
        (
            vec!["--subject", "x", "--scope", "github:admin"],
            "unknown capability scope",
        ),
        (
            vec!["--subject", "x", "--scope", "custom:bad host:GET"],
            "invalid capability scope",
        ),
        (
            vec!["--subject", "   ", "--scope", "github:read"],
            "subject must not be empty",
        ),
    ] {
        let out = cli_cmd(home)
            .args(["lease", "mint"])
            .args(&args)
            .output()
            .expect("lease mint");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{args:?} must fail");
        assert!(
            stderr.contains(expected),
            "{args:?}: expected {expected:?} in:\n{stderr}"
        );
        assert!(out.stdout.is_empty(), "no token may be printed on failure");
    }
    assert!(
        lease_list_json(home, true).is_empty(),
        "failed mints must store nothing"
    );
}

#[cfg(unix)]
#[test]
fn e2e_run_lease_scope_binds_session_lease_and_revokes_after_child_exits() {
    let temp = tempdir().expect("tempdir");
    let home = temp.path().join("home");
    let during = temp.path().join("during.json");
    let child_env = temp.path().join("child-env.txt");

    // The child inspects the ledger mid-session, dumps its env, then fails with code 3.
    let run_out = cli_cmd(&home)
        .env("LEASE_TEST_BIN", hyperion_bin())
        .env("LEASE_DURING", &during)
        .env("LEASE_CHILD_ENV", &child_env)
        .args([
            "run",
            "--lease-scope",
            "github:read",
            "--lease-scope",
            "stripe:read",
            "--lease-ttl",
            "10m",
            "--",
            "sh",
            "-c",
            r#""$LEASE_TEST_BIN" lease list --json > "$LEASE_DURING"; env > "$LEASE_CHILD_ENV"; exit 3"#,
        ])
        .output()
        .expect("run with lease scope");
    let stderr = String::from_utf8_lossy(&run_out.stderr);
    assert_eq!(
        run_out.status.code(),
        Some(3),
        "child exit code must propagate: {stderr}"
    );

    let during: Vec<serde_json::Value> =
        serde_json::from_slice(&fs::read(&during).expect("during listing")).expect("JSON");
    assert_eq!(
        during.len(),
        1,
        "exactly one session lease while running: {during:?}"
    );
    let lease_id = during[0]["id"].as_str().expect("id").to_owned();
    assert_eq!(during[0]["status"], "active");
    assert_eq!(during[0]["subject"], "run:sh");
    assert_eq!(
        during[0]["scopes"],
        serde_json::json!(["github:read", "stripe:read"])
    );
    assert_eq!(
        during[0]["expires_at_ms"].as_u64().expect("expires")
            - during[0]["created_at_ms"].as_u64().expect("created"),
        600_000
    );

    // The child needs no header and never sees a lease token.
    let env_dump = fs::read_to_string(&child_env).expect("child env");
    assert!(
        !env_dump.contains("hyp_lease_"),
        "child env must not carry a lease token"
    );

    assert!(
        banner_value(&stderr, "lease").is_some_and(|row| row.contains(&lease_id)),
        "banner must show the session lease:\n{stderr}"
    );
    assert!(
        stderr.contains(&format!("lease {lease_id} revoked")),
        "{stderr}"
    );

    // After the child exited (with a failure code), the lease is revoked.
    assert!(lease_list_json(&home, false).is_empty());
    let all = lease_list_json(&home, true);
    assert_eq!(all.len(), 1);
    assert_eq!(all[0]["id"], lease_id.as_str());
    assert_eq!(all[0]["status"], "revoked");

    // A child that cannot even be spawned still leaves no active lease behind.
    let failed = cli_cmd(&home)
        .args([
            "run",
            "--lease-scope",
            "github:read",
            "--",
            "hyperion-test-no-such-binary-xyz",
        ])
        .output()
        .expect("run with missing binary");
    assert!(!failed.status.success());
    let all = lease_list_json(&home, true);
    assert_eq!(all.len(), 2, "{all:?}");
    assert!(
        all.iter().all(|l| l["status"] == "revoked"),
        "spawn failure must revoke the session lease: {all:?}"
    );
}

#[test]
fn e2e_run_lease_scope_denies_out_of_scope_requests_through_the_proxy() {
    let python_available = Command::new("python3")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !python_available {
        return;
    }

    let temp = tempdir().expect("tempdir");
    let home = temp.path().join("home");

    // Requests go through the session proxy as plain HTTP. Both are outside `github:read`,
    // so the proxy answers 403 itself before any DNS lookup or upstream connection.
    let py_script = r#"import json, os, urllib.request, urllib.error
opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": os.environ["HTTP_PROXY"]}))
out = {}
for name, method, url in [
    ("wrong_host", "GET", "http://lease-check.invalid/v1/things"),
    ("wrong_method", "POST", "http://api.github.com/repos/org/repo/issues"),
]:
    req = urllib.request.Request(url, method=method, data=b"{}" if method == "POST" else None)
    try:
        resp = opener.open(req, timeout=20)
        out[name] = {"status": resp.status}
    except urllib.error.HTTPError as err:
        out[name] = {"status": err.code, "body": json.loads(err.read())}
print(json.dumps(out))
"#;

    let run_out = cli_cmd(&home)
        .args([
            "run",
            "--no-default-preset",
            "--lease-scope",
            "github:read",
            "--",
            "python3",
            "-c",
            py_script,
        ])
        .output()
        .expect("run python3 through leased proxy");
    let stderr = String::from_utf8_lossy(&run_out.stderr);
    assert!(run_out.status.success(), "python child failed: {stderr}");

    let results: serde_json::Value =
        serde_json::from_slice(&run_out.stdout).expect("python JSON output");
    let lease_id = lease_list_json(&home, true)[0]["id"]
        .as_str()
        .expect("lease id")
        .to_owned();
    for name in ["wrong_host", "wrong_method"] {
        assert_eq!(results[name]["status"], 403, "{name}: {results}");
        assert_eq!(results[name]["body"]["error"], "capability_lease_denied");
        assert_eq!(results[name]["body"]["reason"], "scope_mismatch");
        assert_eq!(results[name]["body"]["lease_id"], lease_id.as_str());
    }

    // Both denials are audited against the session lease.
    let ledger = AuditLedger::open(home.join("audit.db")).expect("open ledger");
    let denied: Vec<_> = ledger
        .list_audit_events(50)
        .expect("audit events")
        .into_iter()
        .filter(|e| e.rule_id.as_deref() == Some("capability-lease"))
        .collect();
    assert_eq!(denied.len(), 2, "{denied:?}");
    assert!(
        denied
            .iter()
            .all(|e| e.lease_id.as_deref() == Some(lease_id.as_str()))
    );

    // `hyperion audit` labels them as lease denials.
    let audit = cli_cmd(&home).arg("audit").output().expect("audit");
    assert!(String::from_utf8_lossy(&audit.stdout).contains("lease denied"));
}
