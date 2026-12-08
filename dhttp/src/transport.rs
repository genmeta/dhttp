//! Adapter between qconn connections and h3x streams.

use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use h3x::{ErrorCode, Role, Transport, TransportError};
use qbase::{param::ParameterId, role::Role as QuicRole};
use qrecovery::{recv::StopSending, send::CancelStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Permit long-running handlers without application heartbeats.
pub(crate) const CONNECTION_IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);

pub(crate) fn configure_quic(
    mut endpoint: qconn::QuicEndpoint,
    allow_reverse_streams: bool,
) -> crate::Result<qconn::QuicEndpoint> {
    for role in [QuicRole::Client, QuicRole::Server] {
        endpoint
            .set_parameters(role, ParameterId::MaxIdleTimeout, CONNECTION_IDLE_TIMEOUT)
            .map_err(io::Error::other)?;
    }
    if !allow_reverse_streams {
        endpoint
            .set_parameters(QuicRole::Client, ParameterId::InitialMaxStreamsBidi, 0u32)
            .map_err(io::Error::other)?;
    }
    Ok(endpoint)
}

#[derive(Clone)]
pub(crate) struct QuicTransport {
    pub(crate) connection: qconn::ArcConnection,
    pub(crate) handshake: Arc<qtls::HandshakeSummary>,
    pub(crate) role: Role,
}

pub(crate) struct RecvStream(qtransport::StreamReader);
pub(crate) struct SendStream(qtransport::StreamWriter);

impl QuicTransport {
    pub(crate) fn new(
        connection: qconn::ArcConnection,
        local: Option<qtls::LocalAuthority>,
        remote: Option<qtls::RemoteAuthority>,
        role: Role,
    ) -> crate::Result<Self> {
        if connection.alpn() != h3x::ALPN {
            connection.close(
                qbase::varint::VarInt::try_from(ErrorCode::GeneralProtocolError.as_u64())
                    .expect("HTTP/3 error codes fit in a QUIC varint"),
                "negotiated ALPN is not h3",
            );
            return Err(
                io::Error::new(io::ErrorKind::InvalidData, "negotiated ALPN is not h3").into(),
            );
        }
        let handshake = Arc::new(qtls::HandshakeSummary {
            alpn: Some(Bytes::copy_from_slice(connection.alpn())),
            local,
            remote,
        });
        Ok(Self {
            connection,
            handshake,
            role,
        })
    }
}

impl Transport for QuicTransport {
    type StreamReader = RecvStream;
    type StreamWriter = SendStream;

    fn role(&self) -> Role {
        self.role
    }

    async fn open_bi(&self) -> h3x::Result<Option<(u64, (RecvStream, SendStream))>> {
        self.connection
            .open_bi_stream()
            .await
            .map(|stream| {
                stream.map(|(id, (recv, send))| (id.into(), (RecvStream(recv), SendStream(send))))
            })
            .map_err(|error| ErrorCode::InternalError.connection(error.to_string()))
    }

    async fn accept_bi(&self) -> h3x::Result<(u64, (RecvStream, SendStream))> {
        self.connection
            .accept_bi_stream()
            .await
            .map(|(id, (recv, send))| (id.into(), (RecvStream(recv), SendStream(send))))
            .map_err(|error| ErrorCode::InternalError.connection(error.to_string()))
    }

    async fn open_uni(&self) -> h3x::Result<Option<(u64, SendStream)>> {
        self.connection
            .open_uni_stream()
            .await
            .map(|stream| stream.map(|(id, send)| (id.into(), SendStream(send))))
            .map_err(|error| ErrorCode::InternalError.connection(error.to_string()))
    }

    async fn accept_uni(&self) -> h3x::Result<(u64, RecvStream)> {
        self.connection
            .accept_uni_stream()
            .await
            .map(|(id, recv)| (id.into(), RecvStream(recv)))
            .map_err(|error| ErrorCode::InternalError.connection(error.to_string()))
    }

    fn close(&self, reason: String, code: u64) -> h3x::Result<()> {
        let code = qbase::varint::VarInt::try_from(code)
            .map_err(|error| ErrorCode::InternalError.connection(error.to_string()))?;
        self.connection.clone().close(code, &reason);
        Ok(())
    }
}

fn map_stream_error(error: io::Error) -> h3x::Error {
    if let Some(qtransport::StreamError::Reset(reset)) = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<qtransport::StreamError>())
        && let Ok(code) = ErrorCode::try_from(reset.error_code())
    {
        return code.stream(error.to_string());
    }
    h3x::Error::from_stream_io(error)
}

impl TransportError for RecvStream {
    fn map_error(error: io::Error) -> h3x::Error {
        map_stream_error(error)
    }
}

impl TransportError for SendStream {
    fn map_error(error: io::Error) -> h3x::Error {
        map_stream_error(error)
    }
}

impl AsyncRead for RecvStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.get_mut().0), cx, buf)
    }
}

impl AsyncWrite for SendStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

impl StopSending for RecvStream {
    fn stop(&mut self, error_code: u64) {
        self.0.stop(error_code)
    }
}

impl CancelStream for SendStream {
    fn cancel(&mut self, error_code: u64) {
        self.0.cancel(error_code)
    }
}

#[cfg(test)]
#[path = "../tests/unit/transport.rs"]
mod tests;
