//! `iroh-pipe-connect` as ssh runs it: a ProxyCommand that ssh ends by writing its
//! goodbye, closing both pipes and sending SIGHUP, all at once and without waiting
//! for the process (OpenSSH's `ssh_kill_proxy_command`).
//!
//! The real binary, so a stock dialer endpoint: offline (the nix build sandbox) its
//! relay and address lookups fail in the background and it dials the loopback
//! address in the ticket; online they reach the n0 servers, as any run of it does.
mod common;

use std::{
    io::{Read, Write},
    process::{Child, Command, ExitStatus, Stdio},
    thread::sleep,
    time::{Duration, Instant},
};

use common::*;
use iroh::{Endpoint, endpoint::ConnectionError};
use iroh_pipe::{HANDSHAKE, closed_normally};
use iroh_tickets::endpoint::EndpointTicket;
use tokio::task::spawn_blocking;

const CONNECT: &str = env!("CARGO_BIN_EXE_iroh-pipe-connect");
const PING: &[u8] = b"ping";
/// Stands in for ssh's SSH2_MSG_DISCONNECT: the last thing it writes.
const GOODBYE: &[u8] = b"goodbye";

/// Start the proxy dialing `listener` over loopback, stdin and stdout piped as ssh has them.
fn spawn_proxy(listener: &Endpoint) -> Child {
    let ticket = EndpointTicket::from(loopback_addr(listener));
    Command::new(CONNECT)
        .arg(ticket.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// One session through `proxy` as ssh has it: an exchange, the goodbye, then the
/// hangup with both pipes closed. Returns how the proxy ended. Blocking.
///
/// The hangup goes ahead of the pipes closing rather than just after, as ssh has it:
/// the two land together either way, and this order leaves a proxy that dies on
/// SIGHUP no chance of finishing first.
fn ssh_session(mut proxy: Child) -> (ExitStatus, String) {
    let mut stdin = proxy.stdin.take().unwrap();
    let mut stdout = proxy.stdout.take().unwrap();
    let mut echoed = [0; PING.len()];
    let exchanged = stdin
        .write_all(PING)
        .and_then(|()| stdout.read_exact(&mut echoed))
        .and_then(|()| stdin.write_all(GOODBYE));
    if let Err(cause) = exchanged {
        let status = wait(&mut proxy);
        panic!(
            "no session ({cause}); the proxy {status}: {}",
            stderr(&mut proxy)
        );
    }
    assert_eq!(echoed, PING);
    let hangup = Command::new("kill")
        .args(["-HUP", &proxy.id().to_string()])
        .status()
        .unwrap();
    assert!(hangup.success());
    drop((stdin, stdout));
    let status = wait(&mut proxy);
    (status, stderr(&mut proxy))
}

/// Everything `proxy` wrote to stderr; for once it has exited.
fn stderr(proxy: &mut Child) -> String {
    let mut stderr = String::new();
    proxy
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    stderr
}

/// Wait for `proxy` to exit, killing it if it has not within [`TIMEOUT`].
fn wait(proxy: &mut Child) -> ExitStatus {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if let Some(status) = proxy.try_wait().unwrap() {
            return status;
        }
        if Instant::now() > deadline {
            proxy.kill().unwrap();
            panic!("the proxy outlived the hangup");
        }
        sleep(Duration::from_millis(20));
    }
}

/// The far side of one session, as the listener and sshd behind it play it: echo
/// the ping, take everything up to the dialer's end of the stream, then answer with
/// `reply` and end its own side -- or, given no reply, never end it. Returns what
/// came after the ping and how the connection then ended.
async fn far_side(listener: Endpoint, reply: Option<&[u8]>) -> (Vec<u8>, ConnectionError) {
    let connection = listener
        .accept()
        .await
        .unwrap()
        .accept()
        .unwrap()
        .await
        .unwrap();
    let (mut send, mut recv) = connection.accept_bi().await.unwrap();
    let mut first = [0; HANDSHAKE.len() + PING.len()];
    recv.read_exact(&mut first).await.unwrap();
    assert_eq!(first[..], [HANDSHAKE.as_slice(), PING].concat());
    send.write_all(PING).await.unwrap();
    let rest = recv.read_to_end(usize::MAX).await.unwrap();
    if let Some(reply) = reply {
        send.write_all(reply).await.unwrap();
        send.finish().unwrap();
    }
    let reason = connection.closed().await;
    // Only now: dropping a send stream ends it, which is the reply-less case's point not to.
    drop(send);
    (rest, reason)
}

#[tokio::test]
async fn a_hangup_ends_the_session_cleanly() {
    // The far side answers the goodbye, to the stdout ssh has already closed: the write fails,
    // and that is just how the session ends -- not an error to print on the terminal ssh has
    // handed back.
    let listener = listener().await;
    let proxy = spawn_proxy(&listener);
    let far = tokio::spawn(far_side(listener.clone(), Some(b"late reply")));
    let (status, stderr) = spawn_blocking(move || ssh_session(proxy)).await.unwrap();
    let (rest, reason) = within(far).await.unwrap();
    assert_eq!(rest, GOODBYE, "the goodbye, then the end of the stream");
    assert!(closed_normally(&reason), "connection ended by: {reason}");
    assert!(status.success(), "{status}; stderr: {stderr}");
    assert_eq!(stderr, "");
}

#[tokio::test]
async fn after_a_hangup_a_far_side_that_never_ends_is_cut_off() {
    let listener = listener().await;
    let proxy = spawn_proxy(&listener);
    let far = tokio::spawn(far_side(listener.clone(), None));
    let (status, stderr) = spawn_blocking(move || ssh_session(proxy)).await.unwrap();
    let (rest, reason) = within(far).await.unwrap();
    assert_eq!(rest, GOODBYE, "the goodbye, then the end of the stream");
    assert!(closed_normally(&reason), "connection ended by: {reason}");
    assert!(status.success(), "{status}; stderr: {stderr}");
}
