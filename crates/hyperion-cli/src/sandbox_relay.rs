//! Parent side of the `--strict` loopback forwarders (v0.4): for each allowed listener port,
//! `hyperion run` serves `<forward dir>/<port>.sock` and relays every connection to
//! `127.0.0.1:<port>` in the host namespace. The forward dir is a fresh 0700 directory
//! inside the (hidden) data dir and is removed when the run ends.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::net::{TcpStream, UnixListener};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

use crate::sandbox_net::{MAX_FORWARD_CONNECTIONS, check_socket_path, forward_socket_path};

/// Running relays; dropping it stops them and removes the socket directory.
pub struct StrictRelay {
    dir: tempfile::TempDir,
    tasks: Vec<JoinHandle<()>>,
}

impl StrictRelay {
    /// Starts one relay per port. Must be called inside a tokio runtime.
    pub fn start(data_dir: &Path, ports: &[u16]) -> Result<Self> {
        let dir = tempfile::Builder::new()
            .prefix("fwd-")
            .tempdir_in(data_dir)
            .context("--strict: cannot create the forward socket directory")?;
        let limit = Arc::new(Semaphore::new(MAX_FORWARD_CONNECTIONS));
        let mut relay = Self {
            dir,
            tasks: Vec::new(),
        };
        for port in ports {
            let path = forward_socket_path(relay.dir.path(), *port);
            check_socket_path(&path)?;
            let listener = UnixListener::bind(&path)
                .with_context(|| format!("--strict: cannot bind forward socket for port {port}"))?;
            let limit = Arc::clone(&limit);
            let port = *port;
            relay.tasks.push(tokio::spawn(async move {
                loop {
                    let Ok((mut unix, _)) = listener.accept().await else {
                        // Back off on transient errors (e.g. EMFILE) instead of spinning.
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        continue;
                    };
                    let Ok(permit) = Arc::clone(&limit).try_acquire_owned() else {
                        continue; // over the bound: drop the connection
                    };
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Ok(mut tcp) = TcpStream::connect(("127.0.0.1", port)).await {
                            let _ = tokio::io::copy_bidirectional(&mut unix, &mut tcp).await;
                        }
                    });
                }
            }));
        }
        Ok(relay)
    }

    /// The directory holding the `<port>.sock` sockets.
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
