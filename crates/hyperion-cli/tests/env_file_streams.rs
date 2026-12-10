//! What a dotenv path may point at. These live outside the library's unit tests because they
//! spawn `mkfifo`: a forked child briefly holds every open descriptor, which breaks the unit
//! tests that probe file locks.
#![forbid(unsafe_code)]
#![cfg(unix)]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread::JoinHandle;

use hyperion_cli::storage::{DISABLE_KEYRING_ENV, load_env_file_vault};
use hyperion_core::InMemoryVault;
use tempfile::tempdir;

fn mkfifo(path: &Path) {
    let status = Command::new("mkfifo").arg(path).status().expect("mkfifo");
    assert!(status.success());
}

/// A FIFO that receives `content` once a reader opens it.
fn fed_fifo(dir: &Path, content: Vec<u8>) -> (PathBuf, JoinHandle<()>) {
    let fifo = dir.join("env.fifo");
    mkfifo(&fifo);
    let path = fifo.clone();
    let writer = std::thread::spawn(move || {
        let mut pipe = OpenOptions::new().write(true).open(path).expect("open");
        // Fails with a broken pipe once an over-limit reader gives up.
        let _ = pipe.write_all(&content);
    });
    (fifo, writer)
}

fn load_error(path: &Path) -> String {
    let error = load_env_file_vault(&[path.to_path_buf()], Box::new(InMemoryVault::new()))
        .map(drop)
        .expect_err("loading must fail");
    format!("{error:#}")
}

#[test]
fn an_explicit_fifo_is_read() {
    let dir = tempdir().expect("tempdir");
    let (fifo, writer) = fed_fifo(dir.path(), b"PORT=3000\nAPI_KEY=from-a-pipe\n".to_vec());
    let (vault, bindings, config) =
        load_env_file_vault(&[fifo], Box::new(InMemoryVault::new())).expect("read the FIFO");
    writer.join().expect("writer");
    assert_eq!((bindings.len(), config.len()), (1, 1));
    let secret = vault.get("HYP_GHOST_API_KEY").expect("staged");
    assert_eq!(secret.expose(), "from-a-pipe");
}

#[test]
fn an_explicit_fifo_or_character_device_is_capped() {
    let dir = tempdir().expect("tempdir");
    let (fifo, writer) = fed_fifo(dir.path(), vec![b'#'; 4 * 1024 * 1024 + 1]);
    for path in [fifo, PathBuf::from("/dev/zero")] {
        let error = load_error(&path);
        assert!(error.contains("exceeds the 4 MiB limit"), "{error}");
    }
    writer.join().expect("writer");
}

#[test]
fn directories_and_sockets_are_refused() {
    let dir = tempdir().expect("tempdir");
    let error = load_error(dir.path());
    assert!(error.contains("must be a regular file"), "{error}");

    let socket = dir.path().join("env.sock");
    let _listener = UnixListener::bind(&socket).expect("bind");
    load_error(&socket);
}

#[test]
fn hyp_env_commands_still_require_a_regular_file() {
    let home = tempdir().expect("home");
    let dir = tempdir().expect("tempdir");
    let fifo = dir.path().join("env.fifo");
    mkfifo(&fifo);
    for command in ["status", "ghost"] {
        // No writer: this must fail at once instead of waiting for one.
        let out = Command::new(env!("CARGO_BIN_EXE_hyperion"))
            .args(["env", command])
            .arg(&fifo)
            .env("HYPERION_HOME", home.path())
            .env(DISABLE_KEYRING_ENV, "1")
            .output()
            .expect("run hyp env");
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("must be a regular file"), "{stderr}");
    }
    assert!(!fs::metadata(&fifo).expect("fifo").is_file());
}
