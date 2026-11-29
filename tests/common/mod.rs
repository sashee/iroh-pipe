//! Helpers shared by the loopback tests: endpoints that reach each other over
//! 127.0.0.1 with no relay and no address lookup, so the tests run offline (and
//! inside the nix build sandbox), plus echo backends that count connections.
#![allow(dead_code)] // each test crate uses a different subset

use std::{
    future::Future,
    net::SocketAddr,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use iroh::{
    Endpoint, EndpointAddr,
    endpoint::{Connection, presets},
};
use iroh_pipe::{ALPN, HANDSHAKE};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, UnixListener},
    sync::oneshot,
    task::JoinHandle,
};

/// Upper bound for anything a test waits on. Generous: the point is to fail
/// instead of hanging, not to measure.
pub const TIMEOUT: Duration = Duration::from_secs(20);

pub async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(TIMEOUT, future)
        .await
        .expect("timed out")
}

/// A loopback-only endpoint: no relay, no address lookup, IPv4 on 127.0.0.1.
pub async fn endpoint(alpns: Vec<Vec<u8>>) -> Endpoint {
    Endpoint::builder(presets::Minimal)
        .bind_addr("127.0.0.1:0")
        .unwrap()
        .alpns(alpns)
        .bind()
        .await
        .unwrap()
}

/// A listening endpoint accepting the dumbpipe ALPN.
pub async fn listener() -> Endpoint {
    endpoint(vec![ALPN.to_vec()]).await
}

/// A dialing endpoint.
pub async fn dialer() -> Endpoint {
    endpoint(Vec::new()).await
}

/// Where `endpoint` can be dialed directly over loopback.
pub fn loopback_addr(endpoint: &Endpoint) -> EndpointAddr {
    let socket = endpoint
        .bound_sockets()
        .into_iter()
        .find(SocketAddr::is_ipv4)
        .expect("an IPv4 socket");
    EndpointAddr::new(endpoint.id()).with_ip_addr(socket)
}

/// Deterministic, non-repeating-looking bytes, so a misordered or truncated
/// copy cannot pass by accident.
pub fn payload(len: usize, seed: u8) -> Vec<u8> {
    let mut state = u32::from(seed).wrapping_mul(2_654_435_761).wrapping_add(1);
    (0..len)
        .map(|_| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (state >> 16) as u8
        })
        .collect()
}

/// One stream on `connection` the way every dialer does it: handshake, data,
/// finish, then everything the far side sends back.
pub async fn stream_round_trip(connection: &Connection, data: &[u8]) -> Option<Vec<u8>> {
    let (mut send, mut recv) = connection.open_bi().await.ok()?;
    send.write_all(&HANDSHAKE).await.ok()?;
    send.write_all(data).await.ok()?;
    send.finish().ok()?;
    recv.read_to_end(usize::MAX).await.ok()
}

/// A stream that sends the wrong handshake. Returns what came back, if anything.
pub async fn bad_handshake(connection: &Connection) -> Option<Vec<u8>> {
    let (mut send, mut recv) = connection.open_bi().await.ok()?;
    send.write_all(b"HELLO").await.ok()?;
    send.write_all(b"data").await.ok()?;
    send.finish().ok()?;
    recv.read_to_end(usize::MAX).await.ok()
}

/// A backend that echoes every connection back and counts them. Stops when dropped.
pub struct Echo {
    accepted: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Echo {
    pub fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }
}

impl Drop for Echo {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn echo(stream: impl AsyncRead + AsyncWrite) {
    let (mut read, mut write) = tokio::io::split(stream);
    let _ = tokio::io::copy(&mut read, &mut write).await;
    let _ = write.shutdown().await;
}

pub async fn tcp_echo() -> (SocketAddr, Echo) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = accepted.clone();
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(echo(stream));
        }
    });
    (addr, Echo { accepted, task })
}

/// An echo backend on a unix socket at `path`, replacing any socket file left there.
pub fn unix_echo(path: &Path) -> Echo {
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path).unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = accepted.clone();
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(echo(stream));
        }
    });
    Echo { accepted, task }
}

/// A serve loop running on its own task, stopped through `stop`.
pub struct Serving {
    pub addr: EndpointAddr,
    stop: Option<oneshot::Sender<()>>,
    pub task: JoinHandle<()>,
}

impl Serving {
    /// Run `serve(endpoint, shutdown)` on a fresh listening endpoint.
    pub async fn start<F, Fut>(serve: F) -> Self
    where
        F: FnOnce(Endpoint, oneshot::Receiver<()>) -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let endpoint = listener().await;
        let addr = loopback_addr(&endpoint);
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(serve(endpoint, stopped));
        Serving {
            addr,
            stop: Some(stop),
            task,
        }
    }

    pub fn stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}
