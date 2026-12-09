use super::*;

#[path = "../support/quic_connection.rs"]
mod quic_connection;
use quic_connection::connection;

#[test]
fn quic_stream_resets_preserve_the_http3_error_code() {
    for code in [
        ErrorCode::NoError,
        ErrorCode::RequestRejected,
        ErrorCode::RequestCancelled,
    ] {
        let reset = qtransport::StreamError::Reset(qbase::frame::ResetStreamError::new(
            qbase::varint::VarInt::try_from(code.as_u64()).unwrap(),
            0u32.into(),
        ));
        for error in [
            RecvStream::map_error(reset.clone().into()),
            SendStream::map_error(reset.clone().into()),
        ] {
            assert!(matches!(error, h3x::Error::Stream(_)));
            assert_eq!(error.code, code);
        }
    }
    let existing = ErrorCode::GeneralProtocolError.connection("connection failed");
    assert_eq!(RecvStream::map_error(existing.clone().into()), existing);
    assert_eq!(SendStream::map_error(existing.clone().into()), existing);
    let unknown = qtransport::StreamError::Reset(qbase::frame::ResetStreamError::new(
        0xffffu32.into(),
        0u32.into(),
    ));
    assert_eq!(
        SendStream::map_error(unknown.into()).code,
        ErrorCode::InternalError
    );
}

#[tokio::test(start_paused = true)]
async fn invalid_alpn_releases_the_connection_and_notifies_its_driver() {
    for alpn in [b"".as_slice(), b"h2", b"h3-29"] {
        let (connection, close) = connection(alpn);
        let result = QuicTransport::new(connection, None, None, Role::Client);
        assert!(
            matches!(result, Err(crate::Error::Io(source)) if source.kind() == io::ErrorKind::InvalidData)
        );
        let reason = tokio::time::timeout(Duration::from_secs(4), close)
            .await
            .unwrap();
        assert!(matches!(reason, qconn::Error::App(_)));
    }
}

#[tokio::test(start_paused = true)]
async fn h3_transport_keeps_the_negotiated_protocol_and_role() {
    for role in [Role::Client, Role::Server] {
        let (connection, mut close) = connection(b"h3");
        let transport = QuicTransport::new(connection, None, None, role).unwrap();
        assert_eq!(transport.role(), role);
        assert_eq!(transport.handshake.alpn.as_deref(), Some(b"h3".as_slice()));
        assert!(futures::poll!(&mut close).is_pending());
        drop(transport);
        assert!(matches!(close.await, qconn::Error::App(_)));
    }
}
