use crate::{
    HttpContext, HttpHandler, RequestOrResponse, WebSocketContext, WebSocketHandler,
    body::Body,
    certificate_authority::CertificateAuthority,
    rewind::{ArrayPrefix, Rewind},
    tee::Tee,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use futures::{Sink, SinkExt, Stream, StreamExt};
use http::uri::{Authority, Scheme};
use http_body_util::{BodyExt, Limited};
use hyper::{
    Method, Request, Response, StatusCode, Uri,
    body::Incoming,
    header::{self, Entry, HeaderMap, HeaderName, HeaderValue},
    service::service_fn,
};
use hyper_util::{
    client::legacy::{Client, connect::Connect},
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder as ServerBuilder,
};
use std::{convert::Infallible, error::Error as StdError, io, net::SocketAddr, sync::Arc};
use tokio::{io::AsyncReadExt, net::TcpStream, task::JoinHandle};
use tokio_rustls::{LazyConfigAcceptor, StartHandshake};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        self, Message,
        protocol::{CloseFrame, Role, WebSocketConfig},
    },
};
use tracing::instrument::WithSubscriber;
use tracing::{Dispatch, Instrument, Span, error, info_span, instrument, warn};

/// Hyperion patch: maximum time to wait for the first bytes of a CONNECT tunnel.
const CONNECT_PREFIX_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const DEFAULT_WEBSOCKET_ERROR_BODY_BYTES: usize = 4 * 1024 * 1024;
const WEBSOCKET_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const WEBSOCKET_CLOSE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
// Tungstenite's default maximum message size is 64 MiB. Leave room for frame overhead.
const WEBSOCKET_WRITE_BUFFER_BYTES: usize = 65 * 1024 * 1024;

enum WebSocketHandshake {
    Rejected(Response<Body>),
    Finished(Response<Body>),
}

/// Hyperion patch: reads up to `buf.len()` bytes, stopping early only on EOF or when
/// `CONNECT_PREFIX_TIMEOUT` elapses (returning whatever was read so far).
async fn read_prefix<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
) -> io::Result<usize> {
    let mut filled = 0;
    let deadline = tokio::time::Instant::now() + CONNECT_PREFIX_TIMEOUT;
    while filled < buf.len() {
        match tokio::time::timeout_at(deadline, reader.read(&mut buf[filled..])).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => filled += n,
            Ok(Err(e)) => return Err(e),
        }
    }
    Ok(filled)
}

/// Hyperion patch: whether a 4-byte tunnel prefix looks like the start of an HTTP/1
/// request line (an uppercase method token, optionally followed by a space).
fn redact_uri_userinfo(uri: &Uri) -> String {
    let Some(authority) = uri.authority() else {
        return uri.to_string();
    };
    let auth_str = authority.as_str();
    let Some((_, host_part)) = auth_str.rsplit_once('@') else {
        return uri.to_string();
    };
    let mut out = String::new();
    if let Some(scheme) = uri.scheme_str() {
        out.push_str(scheme);
        out.push_str("://");
    }
    out.push_str("<redacted>@");
    out.push_str(host_part);
    if let Some(pq) = uri.path_and_query() {
        out.push_str(pq.as_str());
    }
    out
}

fn websocket_log_uri(uri: &Uri) -> String {
    let mut target = String::new();
    if let Some(scheme) = uri.scheme_str() {
        target.push_str(scheme);
        target.push_str("://");
    }
    if let Some(authority) = uri.authority() {
        target.push_str(authority.as_str().rsplit('@').next().unwrap_or_default());
    }
    target.push_str(uri.path());
    target
}

fn request_log_uri<T>(req: &Request<T>) -> String {
    if hyper_tungstenite::is_upgrade_request(req) {
        websocket_log_uri(req.uri())
    } else {
        redact_uri_userinfo(req.uri())
    }
}

/// Hyperion patch: identifies headers scoped to the inbound WebSocket handshake.
/// The caller replaces `Connection` and `Upgrade` with the canonical upgrade headers.
pub fn websocket_hop_headers(headers: &HeaderMap) -> impl Iterator<Item = HeaderName> + '_ {
    let nominated = headers
        .get_all(header::CONNECTION)
        .into_iter()
        .flat_map(|value| value.as_bytes().split(|&byte| byte == b','))
        .filter_map(|token| HeaderName::from_bytes(token.trim_ascii()).ok())
        .filter(|name| {
            *name != header::CONNECTION
                && *name != header::UPGRADE
                && !name.as_str().starts_with("sec-websocket-")
        });

    nominated.chain([
        HeaderName::from_static("proxy-connection"),
        HeaderName::from_static("keep-alive"),
        header::TE,
        header::TRAILER,
        header::TRANSFER_ENCODING,
        header::PROXY_AUTHORIZATION,
    ])
}

fn valid_websocket_key(headers: &HeaderMap) -> bool {
    let mut keys = headers.get_all("sec-websocket-key").into_iter();
    let Some(key) = keys.next() else {
        return false;
    };
    // A 16-byte nonce has exactly 24 bytes in padded standard Base64.
    keys.next().is_none()
        && key.as_bytes().len() == 24
        && matches!(STANDARD.decode_slice(key.as_bytes(), &mut [0; 16]), Ok(16))
}

/// Validates the upstream 101 before Hyperion switches the downstream connection.
fn validate_websocket_upgrade(
    headers: &HeaderMap,
    downstream: &HeaderMap,
    offered_protocols: &[Vec<u8>],
) -> Result<Option<HeaderValue>, ()> {
    let contains_token = |name: HeaderName, token: &[u8]| {
        headers
            .get_all(name)
            .iter()
            .flat_map(|value| value.as_bytes().split(|&byte| byte == b','))
            .any(|value| value.trim_ascii().eq_ignore_ascii_case(token))
    };
    let mut keys = headers.get_all("sec-websocket-accept").iter();
    let key = keys.next().ok_or(())?;
    if keys.next().is_some()
        || Some(key) != downstream.get("sec-websocket-accept")
        || !contains_token(header::CONNECTION, b"upgrade")
        || !headers
            .get(header::UPGRADE)
            .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"websocket"))
        || headers.contains_key("sec-websocket-extensions")
    {
        return Err(());
    }

    let mut protocols = headers.get_all("sec-websocket-protocol").iter();
    match protocols.next() {
        None if offered_protocols.is_empty() => Ok(None),
        Some(protocol)
            if protocols.next().is_none()
                && offered_protocols.iter().any(|p| p == protocol.as_bytes()) =>
        {
            Ok(Some(protocol.clone()))
        }
        _ => Err(()),
    }
}

fn looks_like_http_method(prefix: &[u8]) -> bool {
    prefix.len() == 4
        && prefix[..3].iter().all(u8::is_ascii_uppercase)
        && (prefix[3].is_ascii_uppercase() || prefix[3] == b' ')
}

fn bad_request() -> Response<Body> {
    empty_response(StatusCode::BAD_REQUEST)
}

fn empty_response(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    response
}

fn error_chain_contains<E: StdError + 'static>(
    err: &(dyn StdError + 'static),
    f: impl Fn(&E) -> bool,
) -> bool {
    let mut source = Some(err);
    while let Some(err) = source {
        if err.downcast_ref::<E>().is_some_and(&f) {
            return true;
        }
        source = err.source();
    }
    false
}

fn error_is_shutdown(err: &(dyn StdError + 'static)) -> bool {
    error_chain_contains::<hyper::Error>(err, |err| err.is_shutdown())
}

fn error_is_unexpected_eof(err: &(dyn StdError + 'static)) -> bool {
    error_chain_contains::<io::Error>(err, |err| err.kind() == io::ErrorKind::UnexpectedEof)
}

fn spawn_with_trace<T: Send + Sync + 'static>(
    fut: impl Future<Output = T> + Send + 'static,
    span: Span,
) -> JoinHandle<T> {
    tokio::spawn(fut.instrument(span))
}

/// Hyperion patch: spawns `fut` under `guard` (when present) so graceful shutdown cancels it
/// and waits for it to finish.
fn spawn_guarded(
    guard: Option<&tokio_graceful::ShutdownGuard>,
    fut: impl Future<Output = ()> + Send + 'static,
    span: Span,
) {
    match guard {
        Some(guard) => {
            let cancel = guard.clone();
            guard.spawn_task(
                async move {
                    tokio::select! {
                        () = fut => {}
                        () = cancel.cancelled() => {}
                    }
                }
                .instrument(span),
            );
        }
        None => {
            spawn_with_trace(fut, span);
        }
    }
}

pub(crate) struct InternalProxy<C, CA, H, W> {
    pub ca: Arc<CA>,
    pub client: Client<C, Body>,
    pub server: ServerBuilder<TokioExecutor>,
    pub http_handler: H,
    pub websocket_handler: W,
    pub websocket_client: Option<Client<C, Body>>,
    pub client_addr: SocketAddr,
    /// Hyperion patch: guard of the connection that spawned this proxy. Tasks spawned for
    /// upgraded connections (CONNECT tunnels, WebSockets) hold it and are cancelled on
    /// shutdown, so graceful shutdown waits for them instead of leaving them detached.
    pub shutdown_guard: Option<tokio_graceful::ShutdownGuard>,
}

impl<C, CA, H, W> Clone for InternalProxy<C, CA, H, W>
where
    C: Clone,
    H: Clone,
    W: Clone,
{
    fn clone(&self) -> Self {
        InternalProxy {
            ca: Arc::clone(&self.ca),
            client: self.client.clone(),
            server: self.server.clone(),
            http_handler: self.http_handler.clone(),
            websocket_handler: self.websocket_handler.clone(),
            websocket_client: self.websocket_client.clone(),
            client_addr: self.client_addr,
            shutdown_guard: self.shutdown_guard.clone(),
        }
    }
}

impl<C, CA, H, W> InternalProxy<C, CA, H, W>
where
    C: Connect + Clone + Send + Sync + 'static,
    CA: CertificateAuthority,
    H: HttpHandler,
    W: WebSocketHandler,
{
    fn context(&self) -> HttpContext {
        HttpContext {
            client_addr: self.client_addr,
        }
    }

    #[instrument(
        skip_all,
        fields(
            version = ?req.version(),
            method = %req.method(),
            uri = %request_log_uri(&req),
            client_addr = %self.client_addr,
        )
    )]
    pub(crate) async fn proxy(
        mut self,
        req: Request<Incoming>,
    ) -> Result<Response<Body>, Infallible> {
        let ctx = self.context();
        let original_uri = req.uri().clone();

        let req = match self
            .http_handler
            .handle_request(&ctx, req.map(Body::from))
            .instrument(info_span!("handle_request"))
            .await
        {
            RequestOrResponse::Request(req) => req,
            RequestOrResponse::Response(res) => return Ok(res),
        };

        if req.method() == Method::CONNECT {
            Ok(self.process_connect(req))
        } else if hyper_tungstenite::is_upgrade_request(&req) {
            // Hyper and Tungstenite diagnostics can include injected credentials.
            let handshake = tokio::time::timeout(
                WEBSOCKET_HANDSHAKE_TIMEOUT,
                self.upgrade_websocket(req, original_uri),
            )
            .with_subscriber(Dispatch::none())
            .await;
            let response = match handshake {
                Ok(WebSocketHandshake::Rejected(response)) => {
                    return Ok(self
                        .http_handler
                        .handle_websocket_rejection(&ctx, response)
                        .await);
                }
                Ok(WebSocketHandshake::Finished(response)) => response,
                Err(_) => empty_response(StatusCode::GATEWAY_TIMEOUT),
            };
            self.http_handler
                .handle_websocket_status(&ctx, response.status())
                .await;
            Ok(response)
        } else {
            let res = self
                .client
                .request(normalize_request(req))
                .instrument(info_span!("proxy_request"))
                .await;

            match res {
                Ok(res) => Ok(self
                    .http_handler
                    .handle_response(&ctx, res.map(Body::from))
                    .instrument(info_span!("handle_response"))
                    .await),
                Err(err) => Ok(self
                    .http_handler
                    .handle_error(&ctx, err)
                    .instrument(info_span!("handle_error"))
                    .await),
            }
        }
    }

    fn process_connect(mut self, mut req: Request<Body>) -> Response<Body> {
        match req.uri().authority().cloned() {
            Some(authority) => {
                let span = info_span!("process_connect");
                let shutdown_guard = self.shutdown_guard.clone();
                let fut = async move {
                    match hyper::upgrade::on(&mut req).await {
                        Ok(upgraded) => {
                            let mut upgraded = TokioIo::new(upgraded);
                            let mut buffer = [0; 4];
                            // Hyperion patch: fill the whole 4-byte prefix (a single read
                            // may return fewer bytes) under a bounded timeout, so protocol
                            // detection never runs on a partial prefix and a silent client
                            // cannot pin the task forever.
                            let bytes_read = match read_prefix(&mut upgraded, &mut buffer).await {
                                Ok(0) => return,
                                Ok(bytes_read) => bytes_read,
                                Err(e) => {
                                    error!(
                                        error = &e as &dyn StdError,
                                        "Failed to read from upgraded connection"
                                    );
                                    return;
                                }
                            };

                            let prefix = ArrayPrefix::new(buffer, bytes_read);
                            let mut upgraded = Rewind::new(prefix, upgraded);

                            if self
                                .http_handler
                                .should_intercept_connect(&self.context(), &req)
                                .await
                            {
                                // Hyperion patch: serve any HTTP/1 method (not only `GET `)
                                // through the handler, so plaintext requests inside a tunnel
                                // are never blindly forwarded. hyper rejects anything that
                                // turns out not to be valid HTTP.
                                if looks_like_http_method(&buffer[..bytes_read]) {
                                    if let Err(e) = self
                                        .serve_stream(
                                            TokioIo::new(upgraded),
                                            Scheme::HTTP,
                                            authority,
                                        )
                                        .await
                                    {
                                        error!(error = &e, "HTTP-in-CONNECT error");
                                    }

                                    return;
                                } else if bytes_read >= 2 && buffer[..2] == *b"\x16\x03" {
                                    let upgraded = Tee::new(upgraded);

                                    let start = match LazyConfigAcceptor::new(
                                        tokio_rustls::rustls::server::Acceptor::default(),
                                        upgraded,
                                    )
                                    .await
                                    {
                                        Ok(start) => start,
                                        Err(e) => {
                                            error!(
                                                error = &e as &dyn StdError,
                                                "Failed to read TLS client hello"
                                            );
                                            return;
                                        }
                                    };

                                    // Hyperion patch: close (neither MITM nor tunnel) when
                                    // the handler rejects this ClientHello.
                                    if self
                                        .http_handler
                                        .should_reject_tls(&self.context(), &start.client_hello())
                                        .await
                                    {
                                        return;
                                    }

                                    if !self
                                        .http_handler
                                        .should_intercept_tls(&self.context(), start.client_hello())
                                        .await
                                    {
                                        let mut server =
                                            match TcpStream::connect(authority.as_ref()).await {
                                                Ok(server) => server,
                                                Err(e) => {
                                                    error!(
                                                        error = &e as &dyn StdError,
                                                        "Failed to connect to {}", authority
                                                    );
                                                    return;
                                                }
                                            };

                                        if let Err(e) = tokio::io::copy_bidirectional(
                                            &mut start.io.rewind(),
                                            &mut server,
                                        )
                                        .await
                                        {
                                            error!(
                                                error = &e as &dyn StdError,
                                                "Failed to tunnel to {}", authority
                                            );
                                        }

                                        return;
                                    }

                                    let server_config = self
                                        .ca
                                        .gen_server_config(
                                            start
                                                .client_hello()
                                                .server_name()
                                                .and_then(|name| Authority::try_from(name).ok())
                                                .as_ref()
                                                .unwrap_or(&authority),
                                        )
                                        .instrument(info_span!("gen_server_config"))
                                        .await;

                                    let stream = match StartHandshake::from_parts(
                                        start.accepted,
                                        start.io.into_inner(),
                                    )
                                    .into_stream(server_config)
                                    .await
                                    {
                                        Ok(stream) => TokioIo::new(stream),
                                        Err(e) => {
                                            error!(
                                                error = &e as &dyn StdError,
                                                "Failed to establish TLS connection"
                                            );
                                            return;
                                        }
                                    };

                                    if let Err(e) =
                                        self.serve_stream(stream, Scheme::HTTPS, authority).await
                                    {
                                        if !error_is_shutdown(e.as_ref())
                                            && !error_is_unexpected_eof(e.as_ref())
                                        {
                                            error!(error = &e, "HTTPS connect error");
                                        }
                                    }

                                    return;
                                } else {
                                    warn!(
                                        "Unknown protocol, read '{:02X?}' from upgraded connection",
                                        &buffer[..bytes_read]
                                    );
                                    // Hyperion patch: let the handler refuse blind tunnels.
                                    if !self
                                        .http_handler
                                        .should_tunnel_unknown(
                                            &self.context(),
                                            &req,
                                            &buffer[..bytes_read],
                                        )
                                        .await
                                    {
                                        return;
                                    }
                                }
                            }

                            let mut server = match TcpStream::connect(authority.as_ref()).await {
                                Ok(server) => server,
                                Err(e) => {
                                    error!(
                                        error = &e as &dyn StdError,
                                        "Failed to connect to {}", authority
                                    );
                                    return;
                                }
                            };

                            if let Err(e) =
                                tokio::io::copy_bidirectional(&mut upgraded, &mut server).await
                            {
                                error!(
                                    error = &e as &dyn StdError,
                                    "Failed to tunnel to {}", authority
                                );
                            }
                        }
                        Err(e) => error!(error = &e as &dyn StdError, "Upgrade error"),
                    };
                };

                spawn_guarded(shutdown_guard.as_ref(), fut, span);
                Response::new(Body::empty())
            }
            None => bad_request(),
        }
    }

    /// Hyperion patch: negotiate upstream first so a rejected handshake is never reported
    /// as 101, and carry request extensions to the message handlers for this connection.
    async fn upgrade_websocket(&self, req: Request<Body>, original_uri: Uri) -> WebSocketHandshake {
        let (mut parts, _) = req.into_parts();
        let mut uri_parts = parts.uri.into_parts();
        let Some(authority) = uri_parts.authority.as_ref() else {
            return WebSocketHandshake::Finished(bad_request());
        };
        let scheme = match uri_parts.scheme.as_ref().map(Scheme::as_str) {
            None | Some("http" | "ws") => "http",
            Some("https" | "wss") => "https",
            _ => return WebSocketHandshake::Finished(bad_request()),
        };
        let Ok(scheme) = scheme.parse() else {
            return WebSocketHandshake::Finished(bad_request());
        };
        let Ok(host) = hyper::header::HeaderValue::from_str(authority.as_str()) else {
            return WebSocketHandshake::Finished(bad_request());
        };
        uri_parts.scheme = Some(scheme);
        let Ok(uri) = Uri::from_parts(uri_parts) else {
            return WebSocketHandshake::Finished(bad_request());
        };
        if parts.method != Method::GET
            || parts.version != hyper::Version::HTTP_11
            || !valid_websocket_key(&parts.headers)
            || parts
                .headers
                .get(hyper::header::CONTENT_LENGTH)
                .is_some_and(|value| value.as_bytes() != b"0")
        {
            return WebSocketHandshake::Finished(bad_request());
        }
        parts.uri = uri;
        let hop_headers: Vec<_> = websocket_hop_headers(&parts.headers).collect();
        for name in hop_headers {
            parts.headers.remove(name);
        }
        parts.headers.insert(header::HOST, host);
        parts
            .headers
            .insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
        parts
            .headers
            .insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        // Frame forwarding terminates extensions at each socket. Neither leg implements
        // compression, and compressed payloads would bypass a message scrubber.
        parts.headers.remove("sec-websocket-extensions");
        let mut req = Request::from_parts(parts, ());
        let handler = self
            .websocket_handler
            .clone()
            .with_upgrade_extensions(req.extensions());
        let span = info_span!("websocket", uri = %websocket_log_uri(&original_uri));
        let from_client = WebSocketContext::ClientToServer {
            src: self.client_addr,
            dst: original_uri.clone(),
        };
        let from_server = WebSocketContext::ServerToClient {
            src: original_uri,
            dst: self.client_addr,
        };
        let config = |ctx| {
            let mut config =
                WebSocketConfig::default().max_write_buffer_size(WEBSOCKET_WRITE_BUFFER_BYTES);
            if let Some(limit) = handler.max_websocket_message_size(ctx) {
                config = config
                    .max_message_size(Some(limit))
                    .max_frame_size(Some(limit));
            }
            config
        };
        let Ok((mut response, client_socket)) =
            hyper_tungstenite::upgrade(&mut req, Some(config(&from_client)))
        else {
            return WebSocketHandshake::Finished(bad_request());
        };
        let offered_protocols = req
            .headers()
            .get_all("sec-websocket-protocol")
            .iter()
            .flat_map(|value| value.as_bytes().split(|&byte| byte == b','))
            .map(|token| token.trim_ascii().to_vec())
            .collect::<Vec<_>>();

        // Use Hyper for the upstream handshake so that Content-Length, chunked and
        // close-delimited error bodies are read to completion. Tungstenite exposes only
        // the bytes co-read with the response head when the upgrade fails.
        let client = self.websocket_client.as_ref().unwrap_or(&self.client);
        let Ok(mut upstream) = client.request(req.map(|()| Body::empty())).await else {
            return WebSocketHandshake::Finished(empty_response(StatusCode::BAD_GATEWAY));
        };
        if upstream.status() != StatusCode::SWITCHING_PROTOCOLS {
            let max = handler
                .max_websocket_message_size(&from_server)
                .unwrap_or(DEFAULT_WEBSOCKET_ERROR_BODY_BYTES);
            let (mut parts, body) = upstream.into_parts();
            let mut transfer = parts.headers.get_all(header::TRANSFER_ENCODING).iter();
            if let Some(encoding) = transfer.next()
                && (!encoding
                    .as_bytes()
                    .trim_ascii()
                    .eq_ignore_ascii_case(b"chunked")
                    || transfer.next().is_some()
                    || parts.headers.contains_key(header::CONTENT_LENGTH))
            {
                return WebSocketHandshake::Finished(empty_response(StatusCode::BAD_GATEWAY));
            }
            let Ok(collected) = Limited::new(body, max).collect().await else {
                return WebSocketHandshake::Finished(empty_response(StatusCode::BAD_GATEWAY));
            };
            let hop: Vec<_> = websocket_hop_headers(&parts.headers).collect();
            for name in hop {
                // The scrubber must still inspect Content-Encoding, even when nominated
                // by Connection. Hyper already removed the transfer framing from the body.
                if name != header::CONTENT_ENCODING {
                    parts.headers.remove(name);
                }
            }
            parts.headers.remove(header::CONNECTION);
            parts.headers.remove(header::UPGRADE);
            parts.headers.remove(header::CONTENT_LENGTH);
            let handshake_headers: Vec<_> = parts
                .headers
                .keys()
                .filter(|name| name.as_str().starts_with("sec-websocket-"))
                .cloned()
                .collect();
            for name in handshake_headers {
                parts.headers.remove(name);
            }
            // Drop upstream metadata such as a custom HTTP reason phrase, which bypasses scrubbing.
            parts.extensions.clear();
            return WebSocketHandshake::Rejected(Response::from_parts(
                parts,
                Body::from(collected.to_bytes()),
            ));
        }
        let Ok(protocol) =
            validate_websocket_upgrade(upstream.headers(), response.headers(), &offered_protocols)
        else {
            return WebSocketHandshake::Finished(empty_response(StatusCode::BAD_GATEWAY));
        };
        if let Some(protocol) = protocol {
            response
                .headers_mut()
                .insert("sec-websocket-protocol", protocol);
        }
        let Ok(stream) = hyper::upgrade::on(&mut upstream).await else {
            return WebSocketHandshake::Finished(empty_response(StatusCode::BAD_GATEWAY));
        };
        let server_socket = WebSocketStream::from_raw_socket(
            TokioIo::new(stream),
            Role::Client,
            Some(config(&from_server)),
        )
        .await;

        spawn_guarded(
            self.shutdown_guard.as_ref(),
            async move {
                let Ok(client_socket) = client_socket.await else {
                    return;
                };
                let (mut server_sink, mut server_stream) = server_socket.split();
                let (mut client_sink, mut client_stream) = client_socket.split();

                // End data forwarding in both directions before sending either Close.
                let close = tokio::select! {
                    close = handler.clone().handle_websocket(from_server, &mut server_stream, &mut client_sink)
                        .instrument(info_span!("message_forwarder", direction = "server_to_client")) => close,
                    close = handler.handle_websocket(from_client, &mut client_stream, &mut server_sink)
                        .instrument(info_span!("message_forwarder", direction = "client_to_server")) => close,
                };
                tokio::join!(
                    close_websocket(client_stream, client_sink, close.clone()),
                    close_websocket(server_stream, server_sink, close),
                );
            },
            span,
        );

        WebSocketHandshake::Finished(response.map(Body::from))
    }

    #[instrument(skip_all)]
    async fn serve_stream<I>(
        self,
        stream: I,
        scheme: Scheme,
        authority: Authority,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
    where
        I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
    {
        let service = service_fn(|mut req: Request<Incoming>| {
            if req.method() == hyper::Method::CONNECT {
                let res = Response::builder()
                    .status(StatusCode::METHOD_NOT_ALLOWED)
                    .body(Body::from("nested CONNECT is not allowed"))
                    .unwrap_or_else(|_| Response::new(Body::empty()));
                return Box::pin(async move { Ok::<_, Infallible>(res) })
                    as std::pin::Pin<
                        Box<
                            dyn std::future::Future<Output = Result<Response<Body>, Infallible>>
                                + Send,
                        >,
                    >;
            }

            // Always pin the inner request's scheme and authority to the CONNECT tunnel's
            // target (including HTTP/2 prior-knowledge inside a tunnel), so a client cannot
            // smuggle a different `:authority` or downgrade `:scheme` to cleartext `http`.
            {
                let (mut parts, body) = req.into_parts();

                let rebuilt = {
                    let mut uri_parts = parts.uri.into_parts();
                    uri_parts.scheme = Some(scheme.clone());
                    uri_parts.authority = Some(authority.clone());
                    Uri::from_parts(uri_parts)
                };
                match rebuilt {
                    Ok(uri) => parts.uri = uri,
                    Err(_) => {
                        let res = Response::builder()
                            .status(StatusCode::BAD_REQUEST)
                            .body(Body::from("invalid request URI"))
                            .unwrap_or_else(|_| Response::new(Body::empty()));
                        return Box::pin(async move { Ok::<_, Infallible>(res) });
                    }
                }

                req = Request::from_parts(parts, body);
            }

            let this = self.clone();
            Box::pin(async move { this.proxy(req).await })
        });

        self.server
            .serve_connection_with_upgrades(stream, service)
            .await
    }
}

async fn close_websocket(
    mut stream: impl Stream<Item = Result<Message, tungstenite::Error>> + Unpin,
    mut sink: impl Sink<Message, Error = tungstenite::Error> + Unpin,
    frame: Option<CloseFrame>,
) {
    let close = async move {
        let _ = sink.send(Message::Close(frame)).await;
        // Tungstenite queues its own reply if the peer sent a Close first.
        let _ = sink.flush().await;
        while let Some(Ok(message)) = stream.next().await {
            if message.is_close() {
                break;
            }
        }
    };
    let _ = tokio::time::timeout(
        WEBSOCKET_CLOSE_TIMEOUT,
        close.with_subscriber(Dispatch::none()),
    )
    .await;
}

#[instrument(skip_all)]
fn normalize_request<T>(mut req: Request<T>) -> Request<T> {
    // Hyper will automatically add a Host header if needed.
    req.headers_mut().remove(hyper::header::HOST);

    // HTTP/2 supports multiple cookie headers, but HTTP/1.x only supports one.
    if let Entry::Occupied(mut cookies) = req.headers_mut().entry(hyper::header::COOKIE) {
        let joined_cookies = bstr::join(b"; ", cookies.iter());
        cookies.insert(joined_cookies.try_into().expect("Failed to join cookies"));
    }

    *req.version_mut() = hyper::Version::HTTP_11;
    req
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper_util::client::legacy::connect::HttpConnector;
    use tokio_rustls::rustls::ServerConfig;

    struct CA;

    impl CertificateAuthority for CA {
        async fn gen_server_config(&self, _authority: &Authority) -> Arc<ServerConfig> {
            unimplemented!();
        }
    }

    fn build_proxy() -> InternalProxy<HttpConnector, CA, crate::NoopHandler, crate::NoopHandler> {
        InternalProxy {
            ca: Arc::new(CA),
            client: Client::builder(TokioExecutor::new()).build(HttpConnector::new()),
            server: ServerBuilder::new(TokioExecutor::new()),
            http_handler: crate::NoopHandler::new(),
            websocket_handler: crate::NoopHandler::new(),
            websocket_client: None,
            client_addr: "127.0.0.1:8080".parse().unwrap(),
            shutdown_guard: None,
        }
    }

    mod bad_request {
        use super::*;

        #[test]
        fn correct_status() {
            let res = bad_request();
            assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        }
    }

    mod normalize_request {
        use super::*;

        #[test]
        fn removes_host_header() {
            let req = Request::builder()
                .uri("http://example.com/")
                .header(hyper::header::HOST, "example.com")
                .body(())
                .unwrap();

            let req = normalize_request(req);

            assert_eq!(req.headers().get(hyper::header::HOST), None);
        }

        #[test]
        fn joins_cookies() {
            let req = Request::builder()
                .uri("http://example.com/")
                .header(hyper::header::COOKIE, "foo=bar")
                .header(hyper::header::COOKIE, "baz=qux")
                .body(())
                .unwrap();

            let req = normalize_request(req);

            assert_eq!(
                req.headers().get_all(hyper::header::COOKIE).iter().count(),
                1
            );

            assert_eq!(
                req.headers().get(hyper::header::COOKIE),
                Some(&"foo=bar; baz=qux".parse().unwrap())
            );
        }
    }

    mod process_connect {
        use super::*;

        #[test]
        fn returns_bad_request_if_missing_authority() {
            let proxy = build_proxy();

            let req = Request::builder()
                .uri("/foo/bar?baz")
                .body(Body::empty())
                .unwrap();

            let res = proxy.process_connect(req);

            assert_eq!(res.status(), StatusCode::BAD_REQUEST)
        }
    }

    mod upgrade_websocket {
        use super::*;

        #[tokio::test]
        async fn returns_bad_request_if_missing_authority() {
            let proxy = build_proxy();

            let req = Request::builder()
                .uri("/foo/bar?baz")
                .body(Body::empty())
                .unwrap();

            let uri = req.uri().clone();
            let res = proxy.upgrade_websocket(req, uri).await;

            assert_eq!(res.status(), StatusCode::BAD_REQUEST)
        }

        #[tokio::test]
        async fn returns_bad_request_if_missing_headers() {
            let proxy = build_proxy();

            let req = Request::builder()
                .uri("http://example.com/foo/bar?baz")
                .body(Body::empty())
                .unwrap();

            let uri = req.uri().clone();
            let res = proxy.upgrade_websocket(req, uri).await;

            assert_eq!(res.status(), StatusCode::BAD_REQUEST)
        }
    }
}
