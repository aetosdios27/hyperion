//! Check only ports owned by this daemon. Never pass an unchecked second DNS
//! answer to the TCP dialer, even if policy or a human approval took minutes.

use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use http::Uri;
use hudsucker::hyper_util::client::legacy::connect::HttpConnector;
use hudsucker::hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tower::ServiceExt;

const MAX_ANSWERS: usize = 64;
static LOOKUPS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(32);

pub(crate) const MESSAGE: &str = "self-target: Hyperion refuses to proxy to its own listeners";

#[derive(Debug, thiserror::Error)]
#[error("{MESSAGE}")]
pub(crate) struct SelfTarget;

#[derive(Clone, Default)]
pub(crate) struct OwnListeners(Arc<Vec<SocketAddr>>);

impl OwnListeners {
    pub fn extend(&mut self, addrs: impl IntoIterator<Item = SocketAddr>) {
        Arc::make_mut(&mut self.0).extend(addrs);
    }

    pub fn owns_port(&self, port: u16) -> bool {
        self.0.iter().any(|addr| addr.port() == port)
    }

    fn matches(&self, target: SocketAddr) -> bool {
        let ip = target.ip().to_canonical();
        self.0.iter().any(|listener| {
            if listener.port() != target.port() {
                return false;
            }
            let bound = listener.ip().to_canonical();
            if ip.is_unspecified() || ip.is_loopback() || ip == bound {
                return true;
            }
            // A wildcard accepts traffic on every local interface, including ones
            // added since startup. Test local ownership without sending a packet.
            bound.is_unspecified()
                && !matches!(
                    UdpSocket::bind((ip, 0)),
                    Err(err) if err.kind() == std::io::ErrorKind::AddrNotAvailable
                )
        })
    }

    /// None means this port cannot be ours. On a shared port reject the entire
    /// answer set if any address is unsafe or resolution is inconclusive.
    pub async fn checked_addrs(
        &self,
        uri: &Uri,
        gateway: bool,
    ) -> Result<Option<Vec<SocketAddr>>, SelfTarget> {
        let port = uri.port_u16().unwrap_or(match uri.scheme_str() {
            Some("https" | "wss") | None => 443,
            _ => 80,
        });
        if !self.owns_port(port) {
            return Ok(None);
        }
        let host = uri.host().ok_or(SelfTarget)?;
        let host = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        let addrs = if let Ok(ip) = host.parse() {
            vec![SocketAddr::new(ip, port)]
        } else {
            // Keep the permit until the OS lookup finishes, even on timeout.
            let permit = LOOKUPS.try_acquire().map_err(|_| SelfTarget)?;
            let host = host.to_owned();
            let lookup = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                (host.as_str(), port)
                    .to_socket_addrs()
                    .map(|a| a.take(MAX_ANSWERS + 1).collect::<Vec<_>>())
            });
            timeout(Duration::from_secs(5), lookup)
                .await
                .map_err(|_| SelfTarget)?
                .map_err(|_| SelfTarget)?
                .map_err(|_| SelfTarget)?
        };
        if addrs.is_empty()
            || addrs.len() > MAX_ANSWERS
            || addrs.iter().any(|addr| {
                self.matches(*addr) || (gateway && crate::gateway::is_host_local_ip(addr.ip()))
            })
        {
            return Err(SelfTarget);
        }
        Ok(Some(addrs))
    }

    /// Runs underneath rustls so certificate verification, SNI and Host still
    /// use the original authority. Only checked socket addresses reach connect.
    pub async fn connect(
        &self,
        uri: Uri,
        gateway: bool,
    ) -> Result<TokioIo<TcpStream>, tower::BoxError> {
        if let Some(addrs) = self.checked_addrs(&uri, gateway).await? {
            let stream = timeout(
                Duration::from_secs(10),
                TcpStream::connect(addrs.as_slice()),
            )
            .await??;
            return Ok(TokioIo::new(stream));
        }
        if gateway {
            let mut http =
                HttpConnector::new_with_resolver(crate::gateway::GatewayDnsResolver::new());
            http.enforce_http(false);
            Ok(http.oneshot(uri).await?)
        } else {
            let mut http = HttpConnector::new();
            http.enforce_http(false);
            Ok(http.oneshot(uri).await?)
        }
    }
}
