//! Parent side of the `--strict` loopback forwarders (v0.4): for each daemon listener,
//! `hyperion run` serves `<forward dir>/<addr>.sock` and relays every connection to that
//! listener's exact address in the host namespace. The forward dir is a fresh 0700
//! directory inside the (hidden) data dir and is removed when the run ends.

use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::net::{TcpStream, UnixListener};
use tokio::sync::Semaphore;
use tokio::task::{JoinHandle, JoinSet};

use crate::sandbox_net::{ForwardSocket, MAX_FORWARD_CONNECTIONS, dial_addr};

/// Running relays; dropping it stops them — open connections included — and removes the
/// socket directory.
pub struct StrictRelay {
    dir: tempfile::TempDir,
    tasks: Vec<JoinHandle<()>>,
}

impl StrictRelay {
    /// Starts one relay per listener address. Must be called inside a tokio runtime.
    pub fn start(data_dir: &Path, addrs: &[SocketAddr]) -> Result<Self> {
        let dir = tempfile::Builder::new()
            .prefix("fwd-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(data_dir)
            .context("--strict: cannot create the forward socket directory")?;
        let limit = Arc::new(Semaphore::new(MAX_FORWARD_CONNECTIONS));
        let mut relay = Self {
            dir,
            tasks: Vec::new(),
        };
        for addr in addrs {
            let socket = ForwardSocket::open(relay.dir.path(), *addr)?;
            let listener = UnixListener::bind(socket.path())
                .with_context(|| format!("--strict: cannot bind forward socket for {addr}"))?;
            let limit = Arc::clone(&limit);
            let target = dial_addr(*addr);
            relay.tasks.push(tokio::spawn(async move {
                // Owned by this task: aborting it drops the set, which aborts every
                // connection it spawned.
                let mut conns = JoinSet::new();
                loop {
                    let accepted = tokio::select! {
                        accepted = listener.accept() => accepted,
                        Some(_) = conns.join_next(), if !conns.is_empty() => continue,
                    };
                    let Ok((mut unix, _)) = accepted else {
                        // Back off on transient errors (e.g. EMFILE) instead of spinning.
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        continue;
                    };
                    let Ok(permit) = Arc::clone(&limit).try_acquire_owned() else {
                        continue; // over the bound: drop the connection
                    };
                    conns.spawn(async move {
                        let _permit = permit;
                        if let Ok(mut tcp) = TcpStream::connect(target).await {
                            let _ = tokio::io::copy_bidirectional(&mut unix, &mut tcp).await;
                        }
                    });
                }
            }));
        }
        Ok(relay)
    }

    /// The directory holding the per-listener sockets.
    pub fn dir(&self) -> PathBuf {
        self.dir.path().to_path_buf()
    }
}

impl Drop for StrictRelay {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox_net::{MAX_UNIX_SOCKET_PATH, check_socket_path, forward_socket_path};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn relay_works_when_the_data_dir_is_longer_than_sun_path() {
        let root = tempfile::tempdir().expect("root");
        let home = root.path().join("a".repeat(80)).join("b".repeat(80));
        std::fs::create_dir_all(&home).expect("deep home");
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = upstream.local_addr().expect("addr");
        let relay = StrictRelay::start(&home, &[addr]).expect("relay");
        let real = forward_socket_path(&relay.dir(), addr);
        assert!(real.as_os_str().len() > MAX_UNIX_SOCKET_PATH);
        assert!(
            check_socket_path(&real).is_err(),
            "the plain path cannot work"
        );
        assert!(real.exists(), "the socket stays inside the data dir");

        let socket = ForwardSocket::open(&relay.dir(), addr).expect("short name");
        assert!(socket.path().as_os_str().len() <= MAX_UNIX_SOCKET_PATH);
        let mut client = tokio::net::UnixStream::connect(socket.path())
            .await
            .expect("connect");
        let (mut server, _) = upstream.accept().await.expect("accept");
        client.write_all(b"ping").await.expect("write");
        let mut buf = [0u8; 4];
        server.read_exact(&mut buf).await.expect("read");
        assert_eq!(&buf, b"ping");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn forward_socket_refuses_a_missing_or_substituted_directory() {
        let root = tempfile::tempdir().expect("root");
        let addr = SocketAddr::from(([127, 0, 0, 1], 40001));
        let link = root.path().join("link");
        std::os::unix::fs::symlink(root.path(), &link).expect("symlink");
        let file = root.path().join("file");
        std::fs::write(&file, "").expect("file");
        for bad in [root.path().join("missing"), link, file] {
            let err = ForwardSocket::open(&bad, addr).err().expect("must refuse");
            assert!(
                err.to_string().contains("forward socket directory"),
                "{err:#}"
            );
        }
    }

    #[tokio::test]
    async fn relay_dir_is_private_and_drop_cancels_open_connections() {
        let home = tempfile::tempdir().expect("home");
        let upstream = tokio::net::TcpListener::bind("[::1]:0")
            .await
            .or(tokio::net::TcpListener::bind("127.0.0.1:0").await)
            .expect("bind");
        let addr = upstream.local_addr().expect("addr");
        let relay = StrictRelay::start(home.path(), &[addr]).expect("relay");
        let mode = std::fs::metadata(relay.dir())
            .expect("meta")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);

        let mut client = tokio::net::UnixStream::connect(forward_socket_path(&relay.dir(), addr))
            .await
            .expect("connect");
        let (mut server, _) = upstream.accept().await.expect("accept");
        client.write_all(b"ping").await.expect("write");
        let mut buf = [0u8; 4];
        server.read_exact(&mut buf).await.expect("read");
        assert_eq!(&buf, b"ping");

        drop(relay);
        // The relayed connection is torn down with the relay: upstream sees EOF.
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), server.read(&mut buf))
            .await
            .expect("connection not cancelled")
            .unwrap_or(0);
        assert_eq!(n, 0);
    }
}
