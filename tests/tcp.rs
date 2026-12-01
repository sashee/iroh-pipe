//! `iroh-pipe-listen-tcp`'s serve loop and `iroh-pipe-connect`'s pipe, over loopback.
mod common;

use std::{io::Cursor, net::SocketAddr, time::Duration};

use common::*;
use iroh::EndpointAddr;
use iroh_pipe::{ALPN, closed_normally, connect::pipe, listen::serve_tcp};
use tokio::{io::AsyncReadExt, net::TcpListener};

async fn serve_tcp_to(target: SocketAddr) -> Serving {
    Serving::start(move |endpoint, stopped| async move {
        serve_tcp(&endpoint, vec![target], stopped).await
    })
    .await
}

/// Pipe `data` through a fresh dialer, returning what came back and how the pipe ended.
async fn pipe_through(addr: EndpointAddr, data: Vec<u8>) -> (Vec<u8>, n0_error::Result<()>) {
    let dialer = dialer().await;
    let (to, mut received) = tokio::io::duplex(64 * 1024);
    let piped = tokio::spawn(async move { pipe(&dialer, addr, Cursor::new(data), to).await });
    let mut out = Vec::new();
    let _ = within(received.read_to_end(&mut out)).await;
    (out, within(piped).await.unwrap())
}

#[tokio::test]
async fn data_round_trips_and_eof_propagates() {
    // The echo only answers EOF with EOF, so getting everything back and then the end of
    // the stream proves the half-close travelled both ways.
    let (target, echo) = tcp_echo().await;
    let serving = serve_tcp_to(target).await;
    let data = payload(1 << 20, 1);
    let (out, piped) = pipe_through(serving.addr.clone(), data.clone()).await;
    piped.unwrap();
    assert_eq!(out.len(), data.len());
    assert!(out == data, "echoed bytes differ");
    assert_eq!(echo.accepted(), 1);
}

#[tokio::test]
async fn concurrent_sessions_are_independent() {
    let (target, echo) = tcp_echo().await;
    let serving = serve_tcp_to(target).await;
    let mut sessions = tokio::task::JoinSet::new();
    for i in 0..4u8 {
        let addr = serving.addr.clone();
        sessions.spawn(async move {
            let data = payload(256 * 1024, i);
            (pipe_through(addr, data.clone()).await, data)
        });
    }
    for ((out, piped), data) in within(sessions.join_all()).await {
        piped.unwrap();
        assert!(out == data, "echoed bytes differ");
    }
    assert_eq!(echo.accepted(), 4);
}

#[tokio::test]
async fn invalid_handshake_never_reaches_the_target() {
    let (target, echo) = tcp_echo().await;
    let serving = serve_tcp_to(target).await;
    let dialer = dialer().await;
    let connection = dialer.connect(serving.addr.clone(), ALPN).await.unwrap();
    let echoed = within(bad_handshake(&connection)).await;
    assert!(echoed.unwrap_or_default().is_empty());
    // The listener drops the connection rather than leaving it open.
    within(connection.closed()).await;
    assert_eq!(echo.accepted(), 0);
}

#[tokio::test]
async fn dead_target_fails_the_session_promptly() {
    let target = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    }; // dropped: connections to it are refused
    let serving = serve_tcp_to(target).await;
    let (out, piped) = pipe_through(serving.addr.clone(), b"anyone there?".to_vec()).await;
    assert!(out.is_empty());
    assert!(
        piped.is_err(),
        "a session to a dead target reported success"
    );
}

#[tokio::test]
async fn listener_keeps_serving_after_junk() {
    let (target, _echo) = tcp_echo().await;
    let serving = serve_tcp_to(target).await;
    let socket = *serving.addr.ip_addrs().next().unwrap();

    // Datagrams that are not QUIC, and ones shaped like a QUIC v1 Initial (long header,
    // version 1, 8-byte connection ids) whose contents are noise.
    let junk = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    for i in 0..32u8 {
        junk.send_to(&payload(64 + usize::from(i), i), socket)
            .unwrap();
        let mut initial = vec![0xc3, 0, 0, 0, 1, 8];
        initial.extend(payload(8, i));
        initial.push(8);
        initial.extend(payload(8, i.wrapping_add(100)));
        initial.extend(payload(1200, i.wrapping_add(200)));
        junk.send_to(&initial, socket).unwrap();
    }
    // A real iroh connection offering a protocol the listener does not speak.
    let stranger = dialer().await;
    assert!(stranger.connect(serving.addr.clone(), b"h3").await.is_err());

    let (out, piped) = pipe_through(serving.addr.clone(), b"still there?".to_vec()).await;
    piped.unwrap();
    assert_eq!(out, b"still there?");
}

#[tokio::test]
async fn shutdown_closes_dialers_promptly() {
    let (target, _echo) = tcp_echo().await;
    let mut serving = serve_tcp_to(target).await;
    let dialer = dialer().await;
    let connection = dialer.connect(serving.addr.clone(), ALPN).await.unwrap();
    // A finished session: the listener now holds the connection, waiting for the dialer.
    assert_eq!(
        within(stream_round_trip(&connection, b"hi"))
            .await
            .as_deref(),
        Some(&b"hi"[..])
    );

    serving.stop();
    // Well inside the idle timeout: the listener said goodbye.
    let reason = tokio::time::timeout(Duration::from_secs(5), connection.closed())
        .await
        .expect("the dialer only learned of the shutdown from its idle timeout");
    assert!(closed_normally(&reason), "abnormal close: {reason}");
    within(serving.task).await.unwrap();
}

#[tokio::test]
async fn serve_returns_on_shutdown() {
    let (target, _echo) = tcp_echo().await;
    let mut serving = serve_tcp_to(target).await;
    serving.stop();
    within(serving.task).await.unwrap();
}
