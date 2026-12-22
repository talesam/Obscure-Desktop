//! Latency test: a TCP handshake with the server.

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use tokio::net::TcpSocket;

use crate::error::{Error, Result};
use crate::links::Server;

/// Colour buckets used by the UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LatencyClass {
    Good,
    Fair,
    Poor,
}

pub fn classify(ms: u32) -> LatencyClass {
    match ms {
        0..150 => LatencyClass::Good,
        150..400 => LatencyClass::Fair,
        _ => LatencyClass::Poor,
    }
}

/// Time to complete a TCP handshake with `host:port`, in milliseconds.
///
/// # Errors
///
/// [`Error::Latency`] when the connection fails or `timeout` passes.
pub async fn tcp_ping(host: &str, port: u16, timeout: Duration) -> Result<u32> {
    let start = Instant::now();
    let addr = format!("{host}:{port}");
    let connect = tokio::net::TcpStream::connect(&addr);
    match tokio::time::timeout(timeout, connect).await {
        Ok(Ok(_stream)) => Ok(u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX)),
        Ok(Err(e)) => Err(Error::Latency(format!("{addr}: {e}"))),
        Err(_) => Err(Error::Latency(format!("{addr}: timed out"))),
    }
}

/// Picks `N` different free TCP ports on localhost. While the second value
/// lives, the system hands them to no one else, and a program told their
/// numbers can listen on them.
///
/// # Errors
///
/// [`Error::Latency`] when no local port can be bound.
pub fn free_ports<const N: usize>() -> Result<([u16; N], Vec<TcpSocket>)> {
    let bind = || {
        let socket = TcpSocket::new_v4()?;
        // Two sockets with this option share a port until one listens.
        socket.set_reuseaddr(true)?;
        socket.bind((Ipv4Addr::LOCALHOST, 0).into())?;
        Ok((socket.local_addr()?.port(), socket))
    };
    let mut held = Vec::with_capacity(N);
    let mut ports = [0; N];
    for port in &mut ports {
        let (number, socket) = bind().map_err(|e: std::io::Error| Error::Latency(e.to_string()))?;
        *port = number;
        held.push(socket);
    }
    Ok((ports, held))
}

/// Runs [`tcp_ping`] for many servers with bounded concurrency, handing each
/// result to `publish` with the server's index as soon as it arrives. Returns
/// the indexes of the servers that answered, the fastest first. With
/// `stop_after`, the test ends that long after the first one.
pub async fn tcp_ping_all(
    servers: &[Server],
    concurrency: usize,
    timeout: Duration,
    stop_after: Option<Duration>,
    mut publish: impl FnMut(usize, Result<u32>),
) -> Vec<usize> {
    use futures_util::StreamExt;
    let pings: Vec<_> = servers
        .iter()
        .enumerate()
        .map(|(i, server)| {
            let (host, port) = (server.address.clone(), server.port);
            async move { (i, tcp_ping(&host, port, timeout).await) }
        })
        .collect();
    let mut results = futures_util::stream::iter(pings).buffer_unordered(concurrency.max(1));
    let mut answered: Vec<(u32, usize)> = Vec::new();
    let mut deadline: Option<tokio::time::Instant> = None;
    loop {
        let next = match deadline {
            Some(at) => tokio::time::timeout_at(at, results.next())
                .await
                .unwrap_or(None),
            None => results.next().await,
        };
        let Some((i, result)) = next else {
            answered.sort_unstable();
            return answered.into_iter().map(|(_, i)| i).collect();
        };
        if let Ok(ms) = result {
            answered.push((ms, i));
            if deadline.is_none() {
                deadline = stop_after.map(|wait| tokio::time::Instant::now() + wait);
            }
        }
        publish(i, result);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes() {
        assert_eq!(classify(0), LatencyClass::Good);
        assert_eq!(classify(149), LatencyClass::Good);
        assert_eq!(classify(150), LatencyClass::Fair);
        assert_eq!(classify(400), LatencyClass::Poor);
    }

    #[tokio::test]
    async fn tcp_ping_local_listener_and_failure() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let ms = tcp_ping("127.0.0.1", port, Duration::from_secs(2))
            .await
            .unwrap();
        assert!(ms < 1000);
        // Held without listening, so no other test gets it.
        let ([port], _held) = free_ports().unwrap();
        let err = tcp_ping("127.0.0.1", port, Duration::from_millis(500))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Latency(_)));
    }

    #[tokio::test]
    async fn free_port_waits_for_its_listener() {
        let ([port], held) = free_ports().unwrap();
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await;
        assert!(listener.is_ok());
        drop(held);
        assert!(
            tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                .await
                .is_ok()
        );
    }

    fn server(port: u16) -> Server {
        crate::links::parse_link(&format!(
            "vless://2b1e4a3c-6f7d-4e8a-9b0c-1d2e3f4a5b6c@127.0.0.1:{port}?security=none#s"
        ))
        .unwrap()
    }

    /// Fills the queue of a listener that never accepts: from then on a
    /// connection hangs, like one to a server that is off.
    async fn silent_port() -> (u16, tokio::net::TcpListener, Vec<tokio::net::TcpStream>) {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(0).unwrap();
        let addr = listener.local_addr().unwrap();
        let mut queued = Vec::new();
        while let Ok(stream) = tokio::time::timeout(
            Duration::from_millis(100),
            tokio::net::TcpStream::connect(addr),
        )
        .await
        {
            queued.push(stream.unwrap());
        }
        (addr.port(), listener, queued)
    }

    #[tokio::test]
    async fn results_published_as_they_arrive() {
        let live = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_port = live.local_addr().unwrap().port();
        let (silent, _listener, _queued) = silent_port().await;
        let servers = [server(silent), server(live_port), server(1)];
        let start = Instant::now();
        let mut seen = Vec::new();
        let answered = tcp_ping_all(&servers, 8, Duration::from_secs(1), None, |i, r| {
            seen.push((i, r.is_ok(), start.elapsed()));
        })
        .await;
        assert_eq!(answered, [1]);
        assert_eq!(seen.len(), 3);
        for (i, ok, at) in seen {
            assert_eq!(ok, i == 1);
            assert_eq!(at < Duration::from_millis(900), i != 0, "#{i} after {at:?}");
        }
    }

    #[tokio::test]
    async fn stops_after_first_answer() {
        let live = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_port = live.local_addr().unwrap().port();
        let (silent, _listener, _queued) = silent_port().await;
        let mut servers = vec![server(silent); 20];
        servers.push(server(live_port));
        let start = Instant::now();
        let answered = tcp_ping_all(
            &servers,
            21,
            Duration::from_secs(10),
            Some(Duration::from_millis(100)),
            |_, _| {},
        )
        .await;
        assert_eq!(answered, [20]);
        assert!(start.elapsed() < Duration::from_secs(5));
    }
}
