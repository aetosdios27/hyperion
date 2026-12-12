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
pub(crate) struct OwnListeners {
    addresses: Arc<Vec<SocketAddr>>,
    pub opaque_connector: bool,
}

impl OwnListeners {
    pub fn extend(&mut self, addrs: impl IntoIterator<Item = SocketAddr>) {
        Arc::make_mut(&mut self.addresses).extend(addrs);
    }

    pub fn owns_port(&self, port: u16) -> bool {
        self.addresses.iter().any(|addr| addr.port() == port)
    }

    fn matches(&self, target: SocketAddr) -> bool {
        let ip = target.ip().to_canonical();
        self.addresses.iter().any(|listener| {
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
        // A caller-supplied connector can use a different resolver. It cannot
        // be trusted to dial only the addresses returned by this lookup.
        if self.opaque_connector {
            return Err(SelfTarget);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn match_bound_interfaces_and_default_ports_without_blocking_remote_hosts() {
        let mut listeners = OwnListeners::default();
        listeners.extend([SocketAddr::from(([192, 0, 2, 1], 443))]);
        for uri in [
            "https://192.0.2.1/",
            "wss://[::ffff:192.0.2.1]/",
            "http://[::1]:443/",
        ] {
            assert!(
                listeners
                    .checked_addrs(&Uri::from_static(uri), false)
                    .await
                    .is_err()
            );
        }
        let other = Uri::from_static("https://192.0.2.2/");
        let checked = listeners
            .checked_addrs(&other, false)
            .await
            .expect("remote");
        assert_eq!(checked, Some(vec![SocketAddr::from(([192, 0, 2, 2], 443))]));
        listeners.opaque_connector = true;
        assert!(listeners.checked_addrs(&other, false).await.is_err());
    }
}
