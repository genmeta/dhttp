use std::io;

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

pub(crate) async fn respond(
    socket: impl AsyncRead + AsyncWrite + Unpin,
    status: &str,
    response: &[u8],
) -> (String, Vec<u8>) {
    let mut socket = BufReader::new(socket);
    let mut headers = String::new();
    loop {
        let end = headers.len();
        assert_ne!(socket.read_line(&mut headers).await.unwrap(), 0);
        if &headers[end..] == "\r\n" {
            break;
        }
    }
    let len: usize = headers
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().unwrap())
        })
        .unwrap();
    let mut request = vec![0; len];
    socket.read_exact(&mut request).await.unwrap();
    let socket = socket.get_mut();
    socket.write_all(format!("HTTP/1.1 {status}\r\nContent-Type: application/ocsp-response\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", response.len()).as_bytes()).await.unwrap();
    match socket.write_all(response).await {
        Ok(()) => socket.shutdown().await.unwrap(),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
            ) => {}
        Err(e) => panic!("cannot send responder body: {e}"),
    }
    (headers, request)
}
