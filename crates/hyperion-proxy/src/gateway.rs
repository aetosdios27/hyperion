//! Split-plane gateway ingress: lease-authenticated proxy credentials.
//!
//! In gateway mode the proxy listener is reachable from containers and other sandboxes, so
//! every proxied connection must authenticate with a Capability Lease presented the standard
//! way, as proxy credentials in the proxy URL:
//!
//! ```text
//! HTTPS_PROXY=http://lease:<hyp_lease_token>@<host>:<port>
//! ```
//!
//! which HTTP clients send as `Proxy-Authorization: Basic base64("lease:<token>")` on `CONNECT`
//! and on absolute-form plain HTTP requests. [`ProxyCredentials::take_from`] removes that
//! header before anything else reads the request, so the token never reaches upstream, a
//! persisted escalation, or an audit row.

use std::fmt;
use std::net::IpAddr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http::header::{self, HeaderValue};
use http::{HeaderMap, Response, StatusCode};
use hudsucker::Body;
use hyperion_core::{is_well_formed_lease_token, normalize_host};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::lease::PresentedLease;

/// Synthetic audit `rule_id` for requests refused by gateway ingress itself (no usable
/// credentials, not a proxy request, or a forbidden target). Lease failures use
/// [`crate::LEASE_AUDIT_RULE_ID`].
pub const GATEWAY_AUDIT_RULE_ID: &str = "gateway";

/// Realm in the `Proxy-Authenticate` challenge sent with `407`.
pub const PROXY_AUTH_REALM: &str = "hyperion";

/// The only username accepted in gateway proxy credentials; the password is the lease token.
pub const PROXY_AUTH_USERNAME: &str = "lease";

/// Machine-readable `error` value in a `407 Proxy Authentication Required` body.
pub const PROXY_AUTH_REQUIRED_ERROR: &str = "proxy_authentication_required";

/// Machine-readable `error` value when the data plane gets a request that is not a proxy request.
pub const NOT_A_PROXY_REQUEST_ERROR: &str = "not_a_proxy_request";

/// Machine-readable `error` value when a lease-holder asks the gateway to reach the host itself.
pub const FORBIDDEN_TARGET_ERROR: &str = "gateway_target_forbidden";

/// Longest `Proxy-Authorization` value considered at all; anything longer is unusable.
const MAX_PROXY_AUTH_HEADER_BYTES: usize = 512;

/// Proxy credentials sent on a request, already removed from that request's headers.
pub enum ProxyCredentials {
    /// No `Proxy-Authorization` header was sent.
    Absent,
    /// A header was sent but is not a single `Basic` credential for user `lease`
    /// (wrong scheme, repeated, oversized, undecodable, or another username).
    Unusable,
    /// `Basic lease:<password>`: the password, classified as a lease token.
    Lease(PresentedLease),
}

impl ProxyCredentials {
    /// Removes every `Proxy-Authorization` header from `headers` and classifies what was sent.
    ///
    /// Stripping happens unconditionally, including for unusable values, so headers forwarded
    /// afterwards can never carry the credential upstream.
    pub fn take_from(headers: &mut HeaderMap) -> Self {
        let values: Vec<HeaderValue> = match headers.entry(header::PROXY_AUTHORIZATION) {
            http::header::Entry::Occupied(entry) => entry.remove_entry_mult().1.collect(),
            http::header::Entry::Vacant(_) => return Self::Absent,
        };
        let [value] = values.as_slice() else {
            return Self::Unusable;
        };
        if value.len() > MAX_PROXY_AUTH_HEADER_BYTES {
            return Self::Unusable;
        }
        let Ok(text) = value.to_str() else {
            return Self::Unusable;
        };
        let Some((scheme, encoded)) = text.trim().split_once(' ') else {
            return Self::Unusable;
        };
        if !scheme.eq_ignore_ascii_case("basic") {
            return Self::Unusable;
        }
        let Ok(decoded) = STANDARD.decode(encoded.trim()) else {
            return Self::Unusable;
        };
        let decoded = Zeroizing::new(decoded);
        let Ok(userpass) = std::str::from_utf8(&decoded) else {
            return Self::Unusable;
        };
        let Some((user, password)) = userpass.split_once(':') else {
            return Self::Unusable;
        };
        if user != PROXY_AUTH_USERNAME {
            return Self::Unusable;
        }
        if !is_well_formed_lease_token(password) {
            return Self::Lease(PresentedLease::Malformed);
        }
        Self::Lease(PresentedLease::Token(Zeroizing::new(password.to_owned())))
    }
}

impl fmt::Debug for ProxyCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Absent => f.write_str("Absent"),
            Self::Unusable => f.write_str("Unusable"),
            Self::Lease(lease) => f.debug_tuple("Lease").field(lease).finish(),
        }
    }
}

/// Returns `true` if a gateway client must never reach `host` through the proxy: the host
/// itself (loopback, unspecified, and link-local addresses, `localhost`), and numeric hosts in
/// non-canonical forms (`127.1`, `2130706433`, `0x7f.0.0.1`) that the system resolver would
/// turn into such an address.
///
/// The control plane, relay, and other host-local services listen on loopback; the gateway
/// runs on the host, so without this check any lease-holder could ask it to fetch them.
pub fn is_forbidden_gateway_target(raw_host: &str) -> bool {
    // Reject authority userinfo (e.g. `foo@127.0.0.1:8788` or `foo@[::1]:8788`) immediately so
    // it can never mask a host-local address or confuse downstream host parsing.
    if raw_host.contains('@') {
        return true;
    }
    let normalized = normalize_host(raw_host);
    let host = normalized
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(&normalized);
    if host.is_empty() || host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return is_host_local_ip(ip);
    }
    is_numeric_host(host)
}

pub(crate) fn is_host_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unicast_link_local()
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified() || v4.is_link_local())
        }
    }
}

/// Dial-time DNS resolver wrapper for gateway mode that blocks DNS rebinding to host-local
/// addresses (loopback, unspecified, link-local, or IPv4-mapped equivalents) even when the
/// hostname string itself passed [`is_forbidden_gateway_target`].
#[derive(Clone)]
pub(crate) struct GatewayDnsResolver {
    inner: hudsucker::hyper_util::client::legacy::connect::dns::GaiResolver,
}

impl GatewayDnsResolver {
    pub(crate) fn new() -> Self {
        Self {
            inner: hudsucker::hyper_util::client::legacy::connect::dns::GaiResolver::new(),
        }
    }
}

impl tower::Service<hudsucker::hyper_util::client::legacy::connect::dns::Name>
    for GatewayDnsResolver
{
    type Response = std::vec::IntoIter<std::net::SocketAddr>;
    type Error = std::io::Error;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(
        &mut self,
        name: hudsucker::hyper_util::client::legacy::connect::dns::Name,
    ) -> Self::Future {
        let fut = self.inner.call(name);
        Box::pin(async move {
            let addrs: Vec<std::net::SocketAddr> = fut.await?.collect();
            if addrs.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "DNS resolution returned no addresses",
                ));
            }
            if addrs.iter().any(|addr| is_host_local_ip(addr.ip())) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "gateway refuses to dial host-local address (loopback, unspecified, or link-local)",
                ));
            }
            Ok(addrs.into_iter())
        })
    }
}

/// `inet_aton` accepts dotted forms with 1–4 parts in decimal, octal, or hex; treat any host
/// whose every label is such a number as numeric.
fn is_numeric_host(host: &str) -> bool {
    host.split('.').all(|label| {
        let digits = label
            .strip_prefix("0x")
            .or_else(|| label.strip_prefix("0X"));
        match digits {
            Some(hex) => hex.bytes().all(|b| b.is_ascii_hexdigit()),
            None => !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit()),
        }
    })
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    error: &'a str,
    message: &'a str,
}

fn json_response(status: StatusCode, error: &str, message: &str) -> Response<Body> {
    let bytes = serde_json::to_vec(&ErrorBody { error, message })
        .unwrap_or_else(|_| format!(r#"{{"error":"{error}"}}"#).into_bytes());
    let len = bytes.len();
    let mut res = Response::new(Body::from(bytes));
    *res.status_mut() = status;
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if let Ok(val) = HeaderValue::from_str(&len.to_string()) {
        res.headers_mut().insert(header::CONTENT_LENGTH, val);
    }
    res
}

/// `407 Proxy Authentication Required` with a `Basic realm="hyperion"` challenge.
pub(crate) fn proxy_auth_required_response(detail: &str) -> Response<Body> {
    let mut res = json_response(
        StatusCode::PROXY_AUTHENTICATION_REQUIRED,
        PROXY_AUTH_REQUIRED_ERROR,
        detail,
    );
    res.headers_mut().insert(
        header::PROXY_AUTHENTICATE,
        HeaderValue::from_static(r#"Basic realm="hyperion""#),
    );
    res
}

/// `404 Not Found` for anything sent to the data plane that is not a proxy request.
pub(crate) fn not_a_proxy_request_response() -> Response<Body> {
    json_response(
        StatusCode::NOT_FOUND,
        NOT_A_PROXY_REQUEST_ERROR,
        "this is a Hyperion gateway data plane; it serves proxy traffic only",
    )
}

/// `403 Forbidden` for a request targeting the gateway host itself.
pub(crate) fn forbidden_target_response() -> Response<Body> {
    json_response(
        StatusCode::FORBIDDEN,
        FORBIDDEN_TARGET_ERROR,
        "the gateway never proxies to loopback, link-local, or other host-local addresses",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn basic(userpass: &str) -> HeaderValue {
        HeaderValue::from_str(&format!("Basic {}", STANDARD.encode(userpass))).expect("value")
    }

    fn classify(values: &[HeaderValue]) -> (ProxyCredentials, HeaderMap) {
        let mut headers = HeaderMap::new();
        headers.insert("x-other", HeaderValue::from_static("kept"));
        for v in values {
            headers.append(header::PROXY_AUTHORIZATION, v.clone());
        }
        let creds = ProxyCredentials::take_from(&mut headers);
        (creds, headers)
    }

    #[test]
    fn credentials_are_always_stripped_and_classified() {
        let token = format!("hyp_lease_{}", "a".repeat(64));

        let (creds, headers) = classify(&[]);
        assert!(matches!(creds, ProxyCredentials::Absent));
        assert!(headers.get("x-other").is_some());

        let (creds, headers) = classify(&[basic(&format!("lease:{token}"))]);
        match creds {
            ProxyCredentials::Lease(PresentedLease::Token(t)) => assert_eq!(t.as_str(), token),
            other => panic!("expected lease token, got {other:?}"),
        }
        assert!(headers.get(header::PROXY_AUTHORIZATION).is_none());
        assert!(headers.get("x-other").is_some());

        // Scheme is case-insensitive; surrounding whitespace is tolerated.
        let lower = HeaderValue::from_str(&format!(
            "  basic   {} ",
            STANDARD.encode(format!("lease:{token}"))
        ))
        .expect("value");
        assert!(matches!(
            classify(&[lower]).0,
            ProxyCredentials::Lease(PresentedLease::Token(_))
        ));

        // A lease-shaped user with a malformed token is a presented-but-bad lease.
        for bad_token in ["", "hyp_lease_", "hyp_lease_xyz", " hyp_lease_abc"] {
            let (creds, headers) = classify(&[basic(&format!("lease:{bad_token}"))]);
            assert!(
                matches!(creds, ProxyCredentials::Lease(PresentedLease::Malformed)),
                "{bad_token:?}"
            );
            assert!(headers.get(header::PROXY_AUTHORIZATION).is_none());
        }

        let unusable = [
            vec![HeaderValue::from_static("Bearer hyp_lease_abc")],
            vec![HeaderValue::from_static("Basic")],
            vec![HeaderValue::from_static("Basic !!!not-base64!!!")],
            vec![basic(&format!("user:{token}"))],
            vec![basic(&format!("LEASE:{token}"))],
            vec![basic(&token)],
            vec![
                HeaderValue::from_str(&format!("Basic {}", STANDARD.encode([0xff, 0xfe, b':'])))
                    .expect("value"),
            ],
            vec![
                basic(&format!("lease:{token}")),
                basic(&format!("lease:{token}")),
            ],
            vec![HeaderValue::from_str(&format!("Basic {}", "A".repeat(600))).expect("value")],
            vec![HeaderValue::from_bytes(b"Basic \xff").expect("opaque")],
        ];
        for values in unusable {
            let (creds, headers) = classify(&values);
            assert!(
                matches!(creds, ProxyCredentials::Unusable),
                "{values:?} must be unusable, got {creds:?}"
            );
            assert!(
                headers
                    .get_all(header::PROXY_AUTHORIZATION)
                    .iter()
                    .next()
                    .is_none(),
                "every copy must be stripped"
            );
        }

        let dbg = format!(
            "{:?}",
            ProxyCredentials::Lease(PresentedLease::Token(Zeroizing::new(token.clone())))
        );
        assert!(!dbg.contains(&token), "{dbg}");
    }

    #[test]
    fn host_local_targets_are_forbidden() {
        for host in [
            "localhost",
            "LOCALHOST:8788",
            "localhost.",
            "api.localhost",
            "127.0.0.1",
            "127.0.0.1:8788",
            "127.8.9.10:1",
            "0.0.0.0:8788",
            "169.254.169.254",
            "169.254.169.254:80",
            "[::1]:8788",
            "[::]",
            "[::ffff:127.0.0.1]:8788",
            "[fe80::1]:80",
            "127.1",
            "2130706433",
            "0x7f000001",
            "0x7f.0.0.1",
            "017700000001",
            "foo@127.0.0.1:8788",
            "foo@[::1]:8788",
            "",
        ] {
            assert!(
                is_forbidden_gateway_target(host),
                "{host:?} must be refused"
            );
        }
        for host in [
            "api.github.com",
            "api.github.com:443",
            "8.8.8.8:443",
            "172.17.0.1:8790",
            "[2606:4700::1111]:443",
            "1password.com",
            "123.example.com",
            "localhost.example.com",
        ] {
            assert!(
                !is_forbidden_gateway_target(host),
                "{host:?} must be allowed"
            );
        }
    }

    #[test]
    fn ingress_responses_have_the_documented_shape() {
        let res = proxy_auth_required_response("no lease credentials presented");
        assert_eq!(res.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
        assert_eq!(
            res.headers()
                .get(header::PROXY_AUTHENTICATE)
                .and_then(|v| v.to_str().ok()),
            Some(r#"Basic realm="hyperion""#)
        );
        assert_eq!(
            not_a_proxy_request_response().status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(forbidden_target_response().status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn gateway_dns_resolver_rejects_loopback_resolution() {
        use std::str::FromStr;
        use tower::Service;

        let mut resolver = GatewayDnsResolver::new();
        let name = hudsucker::hyper_util::client::legacy::connect::dns::Name::from_str("localhost")
            .expect("valid dns name");
        let err = resolver
            .call(name)
            .await
            .expect_err("localhost resolution must fail closed in gateway mode");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    }
}
