#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]

//! Hudsucker is a MITM HTTP/S proxy that allows you to:
//!
//! - Modify HTTP/S requests
//! - Modify HTTP/S responses
//! - Modify WebSocket messages
//!
//! ## Features
//!
//! - `decoder`: Enables [`decode_request`] and [`decode_response`] helpers
//!   (enabled by default).
//! - `full`: Enables all features.
//! - `http2`: Enables HTTP/2 support.
//! - `native-tls-client`: Enables
//!   [`ProxyBuilder::with_native_tls_connector`](builder::ProxyBuilder::with_native_tls_connector).
//! - `openssl-ca`: Enables
//!   [`OpensslAuthority`](certificate_authority::OpensslAuthority).
//! - `rcgen-ca`: Enables
//!   [`RcgenAuthority`](certificate_authority::RcgenAuthority) (enabled by
//!   default).
//! - `rustls-client`: Enables
//!   [`ProxyBuilder::with_rustls_connector`](builder::ProxyBuilder::with_rustls_connector)
//!   (enabled by default).

mod body;
#[cfg(feature = "decoder")]
mod decoder;
mod error;
mod noop;
mod proxy;
mod rewind;
mod tee;

pub mod certificate_authority;

use futures::{Sink, SinkExt, Stream, StreamExt};
use hyper::{Request, Response, StatusCode, Uri};
use std::{error::Error as StdError, net::SocketAddr};
use tokio_tungstenite::tungstenite::{
    self, Message,
    protocol::{CloseFrame, frame::coding::CloseCode},
};
use tracing::{Dispatch, error, instrument::WithSubscriber};

pub use futures;
pub use hyper;
pub use hyper_util;
#[cfg(feature = "openssl-ca")]
pub use openssl;
#[cfg(feature = "rcgen-ca")]
pub use rcgen;
pub use tokio_rustls::rustls;
pub use tokio_tungstenite;

pub use body::Body;
#[cfg(feature = "decoder")]
pub use decoder::{decode_request, decode_response};
pub use error::Error;
pub use hyper_tungstenite::is_upgrade_request as is_websocket_upgrade_request;
pub use noop::*;
pub use proxy::*;

/// Enum representing either an HTTP request or response.
#[derive(Debug)]
pub enum RequestOrResponse {
    /// HTTP Request
    Request(Request<Body>),
    /// HTTP Response
    Response(Response<Body>),
}

impl From<Request<Body>> for RequestOrResponse {
    fn from(req: Request<Body>) -> Self {
        Self::Request(req)
    }
}

impl From<Response<Body>> for RequestOrResponse {
    fn from(res: Response<Body>) -> Self {
        Self::Response(res)
    }
}

/// Context for HTTP requests and responses.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub struct HttpContext {
    /// Address of the client that is sending the request.
    pub client_addr: SocketAddr,
}

/// Context for websocket messages.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum WebSocketContext {
    #[non_exhaustive]
    ClientToServer {
        /// Address of the client.
        src: SocketAddr,
        /// URI of the server.
        dst: Uri,
    },
    #[non_exhaustive]
    ServerToClient {
        /// URI of the server.
        src: Uri,
        /// Address of the client.
        dst: SocketAddr,
    },
}

/// Handler for HTTP requests and responses.
///
/// Each request/response pair is passed to the same instance of the handler.
pub trait HttpHandler: Clone + Send + Sync + 'static {
    /// Hyperion patch: decides whether to accept a TCP peer before reading any bytes.
    fn allow_connection(&self, _peer_addr: SocketAddr) -> bool {
        true
    }

    /// This handler will be called for each HTTP request. It can either return
    /// a modified request, or a response. If a request is returned, it will
    /// be sent to the upstream server. If a response is returned, it will
    /// be sent to the client.
    fn handle_request(
        &mut self,
        _ctx: &HttpContext,
        req: Request<Body>,
    ) -> impl Future<Output = RequestOrResponse> + Send {
        async { req.into() }
    }

    /// This handler will be called for each HTTP response. It can modify a
    /// response before it is forwarded to the client.
    fn handle_response(
        &mut self,
        _ctx: &HttpContext,
        res: Response<Body>,
    ) -> impl Future<Output = Response<Body>> + Send {
        async { res }
    }

    /// Hyperion patch: observes the final HTTP status of a WebSocket handshake.
    fn handle_websocket_status(
        &mut self,
        _ctx: &HttpContext,
        _status: StatusCode,
    ) -> impl Future<Output = ()> + Send {
        async {}
    }

    /// Hyperion patch: processes a bounded HTTP response that rejected a WebSocket upgrade.
    fn handle_websocket_rejection(
        &mut self,
        ctx: &HttpContext,
        res: Response<Body>,
    ) -> impl Future<Output = Response<Body>> + Send {
        self.handle_response(ctx, res)
    }

    /// This handler will be called if a proxy request fails. Default response
    /// is a 502 Bad Gateway.
    fn handle_error(
        &mut self,
        _ctx: &HttpContext,
        err: hyper_util::client::legacy::Error,
    ) -> impl Future<Output = Response<Body>> + Send {
        async move {
            error!(error = &err as &dyn StdError, "Failed to forward request");
            Response::builder()
                .status(StatusCode::BAD_GATEWAY)
                .body(Body::empty())
                .expect("Failed to build response")
        }
    }

    /// Whether a CONNECT request should be intercepted. Defaults to `true` for
    /// all requests.
    fn should_intercept_connect(
        &mut self,
        _ctx: &HttpContext,
        _req: &Request<Body>,
    ) -> impl Future<Output = bool> + Send {
        async { true }
    }

    /// Whether an intercepted CONNECT tunnel whose payload is neither TLS nor
    /// HTTP/1 (or that sent nothing before the prefix-read timeout) should be
    /// blindly tunneled to the CONNECT authority. `prefix` holds the bytes read
    /// so far (at most 4). Defaults to `true` (upstream hudsucker behavior);
    /// return `false` to close such tunnels instead.
    ///
    /// Hyperion patch: see `HYPERION_PATCHES.md`.
    fn should_tunnel_unknown(
        &mut self,
        _ctx: &HttpContext,
        _req: &Request<Body>,
        _prefix: &[u8],
    ) -> impl Future<Output = bool> + Send {
        async { true }
    }

    /// Hyperion patch: whether a TLS connection should be closed outright, before either
    /// interception or tunneling. Consulted before `should_intercept_tls`. Defaults to
    /// `false` (upstream behavior).
    fn should_reject_tls(
        &mut self,
        _ctx: &HttpContext,
        _client_hello: &tokio_rustls::rustls::server::ClientHello<'_>,
    ) -> impl Future<Output = bool> + Send {
        async { false }
    }

    /// Whether a TLS connection should be intercepted. Defaults to `true` for
    /// all connections.
    fn should_intercept_tls(
        &mut self,
        _ctx: &HttpContext,
        _client_hello: tokio_rustls::rustls::server::ClientHello<'_>,
    ) -> impl Future<Output = bool> + Send {
        async { true }
    }
}

/// Handler for WebSocket messages.
///
/// Messages sent over the same WebSocket Stream are passed to the same instance
/// of the handler.
pub trait WebSocketHandler: Clone + Send + Sync + 'static {
    /// Hyperion patch: initializes a connection's handler from its upgrade request extensions.
    fn with_upgrade_extensions(self, _extensions: &http::Extensions) -> Self {
        self
    }

    /// Hyperion patch: overrides Tungstenite's incoming message and frame size limits
    /// for the source in `ctx`.
    fn max_websocket_message_size(&self, _ctx: &WebSocketContext) -> Option<usize> {
        None
    }

    /// Forwards messages in one direction and returns the close frame to send on both legs.
    fn handle_websocket(
        mut self,
        ctx: WebSocketContext,
        mut stream: impl Stream<Item = Result<Message, tungstenite::Error>> + Unpin + Send,
        mut sink: impl Sink<Message, Error = tungstenite::Error> + Unpin + Send,
    ) -> impl Future<Output = Option<CloseFrame>> + Send {
        async move {
            // Tungstenite can log raw frame contents before the message handler scrubs them.
            let quiet = Dispatch::none();
            while let Some(message) = stream.next().with_subscriber(quiet.clone()).await {
                let message = match message {
                    Ok(message) => message,
                    Err(tungstenite::Error::Capacity(_)) => {
                        return Some(CloseFrame {
                            code: CloseCode::Size,
                            reason: Default::default(),
                        });
                    }
                    Err(e) => {
                        error!(error = &e as &dyn StdError, "WebSocket message error");
                        return None;
                    }
                };
                let received_close = message.is_close();
                match self.handle_message(&ctx, message).await {
                    Ok(Some(Message::Close(frame))) => return frame,
                    Ok(_) if received_close => return None,
                    Ok(None) => continue,
                    Ok(Some(message)) => {
                        if let Err(error) = sink.send(message).with_subscriber(quiet.clone()).await
                        {
                            if !matches!(error, tungstenite::Error::ConnectionClosed) {
                                error!("WebSocket send error");
                            }
                            return None;
                        }
                    }
                    Err(code) => {
                        return Some(CloseFrame {
                            code,
                            reason: Default::default(),
                        });
                    }
                }
            }
            None
        }
    }

    /// This handler will be called for each WebSocket message. It can return an
    /// optional modified message. If None is returned the message will not
    /// be forwarded. Hyperion patch: returning a close code closes both legs.
    fn handle_message(
        &mut self,
        _ctx: &WebSocketContext,
        message: Message,
    ) -> impl Future<Output = Result<Option<Message>, CloseCode>> + Send {
        async { Ok(Some(message)) }
    }
}
