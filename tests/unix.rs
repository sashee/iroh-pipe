//! The unix-socket pair over loopback: `iroh-pipe-listen-unix`'s serve loop,
//! and `iroh-pipe-connect-unix`'s dial / bind / serve_local.
mod common;

use std::{io::Cursor, os::unix::fs::PermissionsExt, path::Path, time::Duration};

use common::*;
use iroh::{Endpoint, endpoint::Connection};
use iroh_pipe::{
    ALPN, closed_normally,
    connect::{bind, dial, pipe, serve_local},
    listen::serve_unix,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    sync::oneshot,
    task::JoinHandle,
};

async fn serve_unix_to(backend: &Path) -> Serving {
    let backend = backend.to_owned();
    Serving::start(
        move |endpoint, stopped| async move { serve_unix(&endpoint, backend, stopped).await },
    )
    .await
}

/// A connection to `serving`, with the endpoint it lives on (which must outlive it).
async fn connect_to(serving: &Serving) -> (Endpoint, Connection) {
    let dialer = dialer().await;
    let connection = dialer.connect(serving.addr.clone(), ALPN).await.unwrap();
    (dialer, connection)
}

// --- the listening side ---

#[tokio::test]
async fn one_stream_dialer_round_trips() {
    // How stock dumbpipe and iroh-pipe-connect dial: a connection per stream.
    let dir = tempfile::tempdir().unwrap();
    let backend = dir.path().join("backend.sock");
    let echo = unix_echo(&backend);
    let serving = serve_unix_to(&backend).await;

    let dialer = dialer().await;
    let data = payload(256 * 1024, 7);
    let (to, mut received) = tokio::io::duplex(64 * 1024);
    let sent = Cursor::new(data.clone());
    let addr = serving.addr.clone();
    let piped = tokio::spawn(async move { pipe(&dialer, addr, sent, to).await });
    let mut out = Vec::new();
    within(received.read_to_end(&mut out)).await.unwrap();
    within(piped).await.unwrap().unwrap();
    assert!(out == data, "echoed bytes differ");
    assert_eq!(echo.accepted(), 1);
}

#[tokio::test]
async fn every_stream_on_one_connection_is_served() {
    let dir = tempfile::tempdir().unwrap();
    let backend = dir.path().join("backend.sock");
    let echo = unix_echo(&backend);
    let serving = serve_unix_to(&backend).await;
    let (_dialer, connection) = connect_to(&serving).await;

    let mut streams = tokio::task::JoinSet::new();
    for i in 0..8u8 {
        let connection = connection.clone();
        streams.spawn(async move {
            let data = payload(32 * 1024, i);
            (stream_round_trip(&connection, &data).await, data)
        });
    }
    for (echoed, data) in within(streams.join_all()).await {
        assert!(
            echoed.expect("stream failed") == data,
            "echoed bytes differ"
        );
    }
    assert_eq!(echo.accepted(), 8);
    assert!(connection.close_reason().is_none());
}

#[tokio::test]
async fn bad_stream_does_not_end_the_connection() {
    let dir = tempfile::tempdir().unwrap();
    let backend = dir.path().join("backend.sock");
    let echo = unix_echo(&backend);
    let serving = serve_unix_to(&backend).await;
    let (_dialer, connection) = connect_to(&serving).await;

    let echoed = within(bad_handshake(&connection)).await;
    assert!(echoed.unwrap_or_default().is_empty());
    assert_eq!(echo.accepted(), 0, "a bad handshake reached the backend");

    let echoed = within(stream_round_trip(&connection, b"next")).await;
    assert_eq!(echoed.as_deref(), Some(&b"next"[..]));
    assert!(connection.close_reason().is_none());
}

#[tokio::test]
async fn backend_coming_and_going_costs_streams_not_the_connection() {
    let dir = tempfile::tempdir().unwrap();
    let backend = dir.path().join("backend.sock");
    let serving = serve_unix_to(&backend).await;
    let (_dialer, connection) = connect_to(&serving).await;

    // No backend yet: the stream fails...
    let echoed = within(stream_round_trip(&connection, b"early")).await;
    assert!(echoed.unwrap_or_default().is_empty());
    // ...and once it is up, the same connection reaches it.
    let echo = unix_echo(&backend);
    let echoed = within(stream_round_trip(&connection, b"up")).await;
    assert_eq!(echoed.as_deref(), Some(&b"up"[..]));
    // Backend restarts underneath the tunnel.
    drop(echo);
    let _echo = unix_echo(&backend);
    let echoed = within(stream_round_trip(&connection, b"again")).await;
    assert_eq!(echoed.as_deref(), Some(&b"again"[..]));
    assert!(connection.close_reason().is_none());
}

#[tokio::test]
async fn shutdown_closes_dialers_promptly() {
    let dir = tempfile::tempdir().unwrap();
    let backend = dir.path().join("backend.sock");
    let _echo = unix_echo(&backend);
    let mut serving = serve_unix_to(&backend).await;
    let (_dialer, connection) = connect_to(&serving).await;
    // Make sure the listener has accepted the connection before stopping it.
    assert!(
        within(stream_round_trip(&connection, b"hi"))
            .await
            .is_some()
    );

    serving.stop();
    // Well inside the idle timeout: the listener said goodbye.
    let reason = tokio::time::timeout(Duration::from_secs(5), connection.closed())
        .await
        .expect("the dialer only learned of the shutdown from its idle timeout");
    assert!(closed_normally(&reason), "abnormal close: {reason}");
    within(serving.task).await.unwrap();
}

// --- the dialing side: the local socket ---

#[tokio::test]
async fn bind_reclaims_a_stale_socket() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("local.sock");
    drop(std::os::unix::net::UnixListener::bind(&path).unwrap()); // file left behind
    assert!(path.exists());

    let listener = bind(&path).await.unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o660);
    let (connected, accepted) = tokio::join!(UnixStream::connect(&path), listener.accept());
    connected.unwrap();
    accepted.unwrap();
}

#[tokio::test]
async fn bind_refuses_a_live_socket() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("local.sock");
    let live = std::os::unix::net::UnixListener::bind(&path).unwrap();

    let err = bind(&path).await.unwrap_err().to_string();
    assert!(err.contains("already served"), "{err}");
    // The running instance keeps its socket.
    let _client = std::os::unix::net::UnixStream::connect(&path).unwrap();
    live.accept().unwrap();
}

#[tokio::test]
async fn bind_never_replaces_something_that_is_not_a_socket() {
    // A mistyped socket path pointing at a real file must fail, not delete the file.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("precious");
    std::fs::write(&path, "keep me").unwrap();

    let err = bind(&path).await.unwrap_err().to_string();
    assert!(err.contains("not a socket"), "{err}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "keep me");
}

#[tokio::test]
async fn bind_reports_an_unusable_path() {
    let err = bind(Path::new("/nonexistent/dir/local.sock"))
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("failed to bind"), "{err}");
}

// --- the dialing side: end to end ---

/// The dialing half wired up as iroh-pipe-connect-unix wires it, on `local`.
struct Dialing {
    _endpoint: Endpoint,
    connection: Connection,
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<n0_error::Result<()>>,
}

async fn dial_and_serve(serving: &Serving, local: &Path) -> Dialing {
    let endpoint = dialer().await;
    let connection = dial(&endpoint, serving.addr.clone(), TIMEOUT)
        .await
        .unwrap();
    let listener = bind(local).await.unwrap();
    let (stop, stopped) = oneshot::channel();
    let served = connection.clone();
    let task = tokio::spawn(async move { serve_local(listener, &served, stopped).await });
    Dialing {
        _endpoint: endpoint,
        connection,
        stop: Some(stop),
        task,
    }
}

async fn local_round_trip(local: &Path, data: &[u8]) -> Vec<u8> {
    let mut client = UnixStream::connect(local).await.unwrap();
    client.write_all(data).await.unwrap();
    client.shutdown().await.unwrap();
    let mut out = Vec::new();
    let _ = client.read_to_end(&mut out).await;
    out
}

#[tokio::test]
async fn local_clients_ride_one_connection() {
    let dir = tempfile::tempdir().unwrap();
    let (backend, local) = (
        dir.path().join("backend.sock"),
        dir.path().join("local.sock"),
    );
    let echo = unix_echo(&backend);
    let serving = serve_unix_to(&backend).await;
    let dialing = dial_and_serve(&serving, &local).await;

    let mut clients = tokio::task::JoinSet::new();
    for i in 0..6u8 {
        let local = local.clone();
        clients.spawn(async move {
            let data = payload(64 * 1024, i);
            (local_round_trip(&local, &data).await, data)
        });
    }
    for (out, data) in within(clients.join_all()).await {
        assert!(out == data, "echoed bytes differ");
    }
    assert_eq!(echo.accepted(), 6);
    assert!(dialing.connection.close_reason().is_none());
    assert!(!dialing.task.is_finished());
}

#[tokio::test]
async fn local_client_is_released_when_its_stream_fails() {
    // A socket held open after a failed stream reads as a healthy peer gone quiet.
    let dir = tempfile::tempdir().unwrap();
    let (backend, local) = (
        dir.path().join("backend.sock"),
        dir.path().join("local.sock"),
    );
    let serving = serve_unix_to(&backend).await; // no backend behind it
    let dialing = dial_and_serve(&serving, &local).await;

    let out = within(local_round_trip(&local, b"hello?")).await;
    assert!(out.is_empty());
    assert!(dialing.connection.close_reason().is_none());
    assert!(!dialing.task.is_finished());
}

#[tokio::test]
async fn serve_local_fails_when_the_far_side_goes_away() {
    let dir = tempfile::tempdir().unwrap();
    let (backend, local) = (
        dir.path().join("backend.sock"),
        dir.path().join("local.sock"),
    );
    let _echo = unix_echo(&backend);
    let mut serving = serve_unix_to(&backend).await;
    let dialing = dial_and_serve(&serving, &local).await;
    assert_eq!(within(local_round_trip(&local, b"hi")).await, b"hi");

    serving.stop();
    let err = within(dialing.task).await.unwrap().unwrap_err().to_string();
    assert!(err.contains("closed"), "{err}");
}

#[tokio::test]
async fn serve_local_returns_on_shutdown() {
    let dir = tempfile::tempdir().unwrap();
    let (backend, local) = (
        dir.path().join("backend.sock"),
        dir.path().join("local.sock"),
    );
    let serving = serve_unix_to(&backend).await;
    let mut dialing = dial_and_serve(&serving, &local).await;

    let _ = dialing.stop.take().unwrap().send(());
    within(dialing.task).await.unwrap().unwrap();
}

#[tokio::test]
async fn dial_gives_up_after_its_timeout() {
    // An address that swallows every packet: nothing ever answers the handshake.
    let black_hole = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let nobody = iroh::SecretKey::generate().public();
    let addr = iroh::EndpointAddr::new(nobody).with_ip_addr(black_hole.local_addr().unwrap());
    let dialer = dialer().await;

    let err = within(dial(&dialer, addr, Duration::from_secs(1)))
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("timed out"), "{err}");
}
