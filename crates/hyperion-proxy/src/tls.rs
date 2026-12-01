use std::future::{Future, poll_fn};
use std::io::{self, Read as _, Write as _};
use std::ops::DerefMut;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use http::Uri;
use hudsucker::hyper_util::client::legacy::connect::{Connected, Connection};
use hudsucker::hyper_util::rt::TokioIo;
use hudsucker::rustls::pki_types::ServerName;
use hudsucker::rustls::{ClientConfig, ClientConnection, ConnectionCommon, SideData};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tower::Service;

struct SyncAdapter<'a, 'b, T> {
    io: &'a mut T,
    cx: &'a mut Context<'b>,
}

impl<T: AsyncRead + Unpin> io::Read for SyncAdapter<'_, '_, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut read_buf = ReadBuf::new(buf);
        match Pin::new(&mut *self.io).poll_read(self.cx, &mut read_buf) {
            Poll::Ready(Ok(())) => Ok(read_buf.filled().len()),
            Poll::Ready(Err(err)) => Err(err),
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

impl<T: AsyncWrite + Unpin> io::Write for SyncAdapter<'_, '_, T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match Pin::new(&mut *self.io).poll_write(self.cx, buf) {
            Poll::Ready(res) => res,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match Pin::new(&mut *self.io).poll_flush(self.cx) {
            Poll::Ready(res) => res,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

/// Safe async TLS stream wrapper over any `AsyncRead + AsyncWrite + Unpin` transport
/// and a `rustls` client or server connection.
pub(crate) struct AsyncTlsStream<T, C> {
    io: T,
    conn: C,
    shutdown_sent: bool,
}

impl<T, C, S> AsyncTlsStream<T, C>
where
    T: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut<Target = ConnectionCommon<S>> + Unpin,
    S: SideData,
{
    pub(crate) fn new(io: T, conn: C) -> Self {
        Self {
            io,
            conn,
            shutdown_sent: false,
        }
    }

    pub(crate) async fn handshake(&mut self) -> io::Result<()> {
        poll_fn(|cx| self.poll_handshake(cx)).await
    }

    fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.conn.is_handshaking() {
            let mut progressed = false;
            while self.conn.wants_write() {
                let mut adapter = SyncAdapter {
                    io: &mut self.io,
                    cx,
                };
                match self.conn.write_tls(&mut adapter) {
                    Ok(0) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "tls write zero during handshake",
                        )));
                    }
                    Ok(_) => progressed = true,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Err(err) => return Poll::Ready(Err(err)),
                }
            }

            if !self.conn.is_handshaking() {
                break;
            }

            if self.conn.wants_read() {
                let mut adapter = SyncAdapter {
                    io: &mut self.io,
                    cx,
                };
                match self.conn.read_tls(&mut adapter) {
                    Ok(0) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "unexpected EOF during tls handshake",
                        )));
                    }
                    Ok(_) => {
                        if let Err(err) = self.conn.process_new_packets() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                err,
                            )));
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        if !progressed {
                            return Poll::Pending;
                        }
                    }
                    Err(err) => return Poll::Ready(Err(err)),
                }
            } else if !progressed {
                return Poll::Pending;
            }
        }

        while self.conn.wants_write() {
            let mut adapter = SyncAdapter {
                io: &mut self.io,
                cx,
            };
            match self.conn.write_tls(&mut adapter) {
                Ok(0) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "tls write zero flushing handshake",
                    )));
                }
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(err) => return Poll::Ready(Err(err)),
            }
        }

        Pin::new(&mut self.io).poll_flush(cx)
    }
}

impl<T, C, S> AsyncRead for AsyncTlsStream<T, C>
where
    T: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut<Target = ConnectionCommon<S>> + Unpin,
    S: SideData,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let this = self.get_mut();
        loop {
            match this.conn.reader().read(buf.initialize_unfilled()) {
                Ok(0) => return Poll::Ready(Ok(())),
                Ok(n) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) => return Poll::Ready(Err(err)),
            }

            while this.conn.wants_write() {
                let mut adapter = SyncAdapter {
                    io: &mut this.io,
                    cx,
                };
                match this.conn.write_tls(&mut adapter) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Err(err) => return Poll::Ready(Err(err)),
                }
            }

            let mut adapter = SyncAdapter {
                io: &mut this.io,
                cx,
            };
            match this.conn.read_tls(&mut adapter) {
                Ok(0) => return Poll::Ready(Ok(())),
                Ok(_) => {
                    if let Err(err) = this.conn.process_new_packets() {
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, err)));
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
    }
}

impl<T, C, S> AsyncWrite for AsyncTlsStream<T, C>
where
    T: AsyncRead + AsyncWrite + Unpin,
    C: DerefMut<Target = ConnectionCommon<S>> + Unpin,
    S: SideData,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let this = self.get_mut();
        while this.conn.wants_write() {
            let mut adapter = SyncAdapter {
                io: &mut this.io,
                cx,
            };
            match this.conn.write_tls(&mut adapter) {
                Ok(0) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "tls write zero",
                    )));
                }
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(err) => return Poll::Ready(Err(err)),
            }
        }

        let written = match this.conn.writer().write(buf) {
            Ok(n) => n,
            Err(err) => return Poll::Ready(Err(err)),
        };

        while this.conn.wants_write() {
            let mut adapter = SyncAdapter {
                io: &mut this.io,
                cx,
            };
            match this.conn.write_tls(&mut adapter) {
                Ok(0) => break,
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => return Poll::Ready(Err(err)),
            }
        }

        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.conn.wants_write() {
            let mut adapter = SyncAdapter {
                io: &mut this.io,
                cx,
            };
            match this.conn.write_tls(&mut adapter) {
                Ok(0) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "tls write zero during flush",
                    )));
                }
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(err) => return Poll::Ready(Err(err)),
            }
        }

        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.shutdown_sent {
            this.conn.send_close_notify();
            this.shutdown_sent = true;
        }

        while this.conn.wants_write() {
            let mut adapter = SyncAdapter {
                io: &mut this.io,
                cx,
            };
            match this.conn.write_tls(&mut adapter) {
                Ok(0) => break,
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(err) => return Poll::Ready(Err(err)),
            }
        }

        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

enum MaybeHttpsStream {
    Http(TcpStream),
    Https(Box<AsyncTlsStream<TcpStream, ClientConnection>>),
}

impl AsyncRead for MaybeHttpsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Http(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Https(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for MaybeHttpsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Http(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Https(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Http(stream) => Pin::new(stream).poll_flush(cx),
            Self::Https(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Http(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Https(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

pub(crate) struct ProxyUpstreamStream {
    inner: TokioIo<MaybeHttpsStream>,
}

impl ProxyUpstreamStream {
    fn http(stream: TcpStream) -> Self {
        Self {
            inner: TokioIo::new(MaybeHttpsStream::Http(stream)),
        }
    }

    fn https(stream: AsyncTlsStream<TcpStream, ClientConnection>) -> Self {
        Self {
            inner: TokioIo::new(MaybeHttpsStream::Https(Box::new(stream))),
        }
    }
}

impl hyper::rt::Read for ProxyUpstreamStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl hyper::rt::Write for ProxyUpstreamStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Connection for ProxyUpstreamStream {
    fn connected(&self) -> Connected {
        Connected::new()
    }
}

/// Custom HTTP/HTTPS upstream connector backed by an injected `rustls::ClientConfig`.
#[derive(Clone)]
pub(crate) struct CustomRustlsConnector {
    tls_config: Arc<ClientConfig>,
}

impl CustomRustlsConnector {
    pub(crate) fn new(tls_config: Arc<ClientConfig>) -> Self {
        Self { tls_config }
    }
}

impl Service<Uri> for CustomRustlsConnector {
    type Response = ProxyUpstreamStream;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let tls_config = Arc::clone(&self.tls_config);
        Box::pin(async move {
            let scheme = uri.scheme_str().unwrap_or("http");
            let is_https = scheme.eq_ignore_ascii_case("https");
            let host = uri
                .host()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing URI host"))?
                .to_owned();
            let port = uri.port_u16().unwrap_or(if is_https { 443 } else { 80 });

            let server_host = host.trim_start_matches('[').trim_end_matches(']');
            let tcp = TcpStream::connect((server_host, port)).await?;
            let _ = tcp.set_nodelay(true);

            if is_https {
                let server_name = ServerName::try_from(server_host.to_owned())
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
                let conn = ClientConnection::new(tls_config, server_name)
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
                let mut tls = AsyncTlsStream::new(tcp, conn);
                tls.handshake().await?;
                Ok(ProxyUpstreamStream::https(tls))
            } else {
                Ok(ProxyUpstreamStream::http(tcp))
            }
        })
    }
}
