//! Proof that the server on the far end answers: a TLS greeting goes out and
//! any byte has to come back.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::error::{Error, Result};

/// Public TLS servers of separate operators; one of them answering is enough.
pub const TARGETS: [SocketAddr; 2] = [
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443),
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 443),
];

/// Time between two greetings. The earlier ones keep waiting, so a slow first
/// handshake still counts.
const REPEAT_EVERY: Duration = Duration::from_secs(2);

/// Where the core listens for [`TARGETS`] when the probe has its own inbounds
/// on `ports`.
pub fn local_addresses(ports: [u16; TARGETS.len()]) -> [SocketAddr; TARGETS.len()] {
    ports.map(|port| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
}

/// `true` when `server` sends anything back to a TLS greeting. Xray completes
/// the TCP handshake of a proxied connection by itself, so only received
/// bytes prove that the far end was reached. The certificate is not looked at.
async fn answers(server: SocketAddr) -> bool {
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let mut hello = Vec::new();
    if rustls::ClientConnection::new(Arc::new(config), server.ip().into())
        .map_err(std::io::Error::other)
        .and_then(|mut tls| tls.write_tls(&mut hello))
        .is_err()
    {
        return false;
    }
    let Ok(mut stream) = tokio::net::TcpStream::connect(server).await else {
        return false;
    };
    stream.write_all(&hello).await.is_ok() && stream.read_u8().await.is_ok()
}

/// Waits until one of `servers` answers.
///
/// # Errors
///
/// [`Error::NoAnswer`] when none does within `timeout`.
pub async fn wait_for_answer(servers: &[SocketAddr], timeout: Duration) -> Result<()> {
    crate::init_crypto();
    let answered = async {
        let mut waiting = FuturesUnordered::new();
        let mut repeat = tokio::time::interval(REPEAT_EVERY);
        loop {
            tokio::select! {
                _ = repeat.tick() => waiting.extend(servers.iter().map(|s| answers(*s))),
                Some(answered) = waiting.next() => if answered {
                    return;
                },
            }
        }
    };
    tokio::time::timeout(timeout, answered)
        .await
        .map_err(|_| Error::NoAnswer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn accepted_connection_is_no_answer() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap();
        let err = wait_for_answer(&[silent_addr], Duration::from_millis(300))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::NoAnswer));

        let talking = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let talking_addr = talking.local_addr().unwrap();
        tokio::spawn(async move {
            // Closed without an answer first, as Xray does for a server that
            // is not reachable yet.
            drop(talking.accept().await.unwrap());
            let (mut sock, _) = talking.accept().await.unwrap();
            // A TLS handshake record is what opens a greeting.
            assert_eq!(sock.read_u8().await.unwrap(), 0x16);
            sock.write_all(b"\x15").await.unwrap();
        });
        wait_for_answer(&[silent_addr, talking_addr], Duration::from_secs(8))
            .await
            .unwrap();
    }
}
