//! The accepting side: serve incoming iroh connections by forwarding their
//! streams to a TCP target (`iroh-pipe-listen-tcp`) or a local unix socket
//! (`iroh-pipe-listen-unix`).
//!
//! This authenticates nobody: anyone holding the endpoint id can open the pipe.
//! What sits behind it does the authenticating (sshd's keys, a service's API
//! key, ...).
use std::{future::Future, net::SocketAddr, path::PathBuf};

use iroh::{
    Endpoint,
    endpoint::{Accepting, RecvStream, SendStream},
};
use n0_error::{Result, StdResultExt, bail_any, ensure_any};
use tokio::{pin, select};

use crate::{HANDSHAKE, closed_normally, describe_incoming, forward_bidi};

/// Forward each incoming connection's first bidi stream to a new TCP connection
/// to `target`, until `shutdown` resolves or the endpoint stops accepting. Then
/// close the endpoint.
///
/// One stream per connection, as dumbpipe's `listen-tcp` does: the dialing side
/// (`iroh-pipe-connect`, stock dumbpipe) opens a connection per session.
pub async fn serve_tcp(endpoint: &Endpoint, target: Vec<SocketAddr>, shutdown: impl Future) {
    accept_loop(endpoint, shutdown, |accepting| {
        let target = target.clone();
        async move {
            if let Err(cause) = handle_tcp(accepting, target).await {
                eprintln!("error handling connection: {cause}");
            }
        }
    })
    .await;
    // As in serve_unix: without the CONNECTION_CLOSE a dialer mid-session (an
    // ssh ProxyCommand) would hang until its idle timeout instead of ending now.
    endpoint.close().await;
}

/// Forward every bidi stream of every incoming connection to a fresh connection
/// to the unix socket at `socket_path`, until `shutdown` resolves or the
/// endpoint stops accepting. Then close the endpoint.
///
/// Every stream a connection carries is served, not just its first: the dialing
/// half (`iroh-pipe-connect-unix`) keeps one connection up and opens a stream
/// per local client. A dialer that opens a connection per stream instead --
/// stock dumbpipe, or `iroh-pipe-connect` -- is the one-stream case of the same
/// thing.
pub async fn serve_unix(endpoint: &Endpoint, socket_path: PathBuf, shutdown: impl Future) {
    accept_loop(endpoint, shutdown, |accepting| {
        let socket_path = socket_path.clone();
        async move {
            if let Err(cause) = handle_unix_connection(accepting, socket_path).await {
                eprintln!("{cause}");
            }
        }
    })
    .await;
    // Close every connection with a CONNECTION_CLOSE on the way out. A dialer
    // exits when its connection does, so this is what turns a restart here into
    // an immediate reconnect there rather than one an idle timeout later.
    endpoint.close().await;
}

/// Accept connections until `shutdown` resolves or the endpoint stops
/// accepting, running `handle` on a task of its own for each.
async fn accept_loop<Fut>(
    endpoint: &Endpoint,
    shutdown: impl Future,
    handle: impl Fn(Accepting) -> Fut,
) where
    Fut: Future<Output = ()> + Send + 'static,
{
    pin!(shutdown);
    loop {
        let incoming = select! {
            incoming = endpoint.accept() => incoming,
            _ = &mut shutdown => break,
        };
        let Some(incoming) = incoming else {
            eprintln!("endpoint stopped accepting connections; exiting");
            break;
        };
        // A failed accept is one bad datagram, not a dead endpoint: anything that can reach
        // the UDP socket can send a packet that looks like a QUIC Initial (iroh's own docs
        // on Incoming::accept say to log and carry on). Breaking here ended the process and
        // with it every live connection -- the 2026-11 restart storms.
        let origin = describe_incoming(&incoming);
        match incoming.accept() {
            Ok(accepting) => {
                tokio::spawn(handle(accepting));
            }
            Err(cause) => eprintln!("refused incoming connection {origin}: {cause}"),
        }
    }
}

async fn handle_tcp(accepting: Accepting, target: Vec<SocketAddr>) -> Result<()> {
    let connection = accepting.await.std_context("error accepting connection")?;
    let (s, mut r) = connection
        .accept_bi()
        .await
        .std_context("error accepting stream")?;
    let mut buf = [0u8; HANDSHAKE.len()];
    r.read_exact(&mut buf).await.anyerr()?;
    ensure_any!(buf == HANDSHAKE, "invalid handshake");
    let tcp = tokio::net::TcpStream::connect(target.as_slice())
        .await
        .std_context(format!("error connecting to {target:?}"))?;
    let (read, write) = tcp.into_split();
    forward_bidi(read, write, r, s).await?;
    // Let the dialing side close the connection, for the reason handle_unix_stream gives: closing
    // it here, with our end of the stream possibly still in flight, has the dialer's last read
    // fail with "connection lost" after a session that went fine.
    connection.closed().await;
    Ok(())
}

/// Serve every stream one connection carries, until it closes.
async fn handle_unix_connection(accepting: Accepting, socket_path: PathBuf) -> Result<()> {
    let connection = accepting.await.std_context("error accepting connection")?;
    let remote = connection.remote_id();
    // Once per connection, which with a dialer that keeps one up is once per
    // dialer start: rare enough to log, and what shows a dialer reconnecting.
    eprintln!("Accepted connection from {remote}.");
    loop {
        let (s, r) = match connection.accept_bi().await {
            Ok(streams) => streams,
            // How a connection is meant to end: the dialer closed it, stopping or
            // restarting, or this side is shutting down. Nothing to report.
            Err(reason) if closed_normally(&reason) => return Ok(()),
            // Anything else ended it without a goodbye -- typically the idle
            // timeout after the dialer vanished.
            Err(cause) => bail_any!("connection from {remote} lost: {cause}"),
        };
        let socket_path = socket_path.clone();
        let connection = connection.clone();
        tokio::spawn(async move {
            if let Err(cause) = handle_unix_stream(s, r, socket_path).await {
                // A stream cut short by its connection ending normally -- a kept
                // HTTP connection, whenever its dialer restarts -- is that ending,
                // which the loop above already deals with, and not a failure of
                // the stream.
                if !connection
                    .close_reason()
                    .is_some_and(|reason| closed_normally(&reason))
                {
                    eprintln!("error handling connection: {cause}");
                }
            }
        });
    }
}

/// Forward one stream to a fresh connection to the local socket.
async fn handle_unix_stream(s: SendStream, mut r: RecvStream, socket_path: PathBuf) -> Result<()> {
    let mut buf = [0u8; HANDSHAKE.len()];
    r.read_exact(&mut buf).await.anyerr()?;
    ensure_any!(buf == HANDSHAKE, "invalid handshake");
    // Connected per stream rather than once at startup, so the far side may come
    // and go underneath us: nothing here is ordered against the service behind
    // the socket, and a restart of it costs the streams in flight, not the tunnel.
    let uds = tokio::net::UnixStream::connect(&socket_path)
        .await
        .std_context(format!("error connecting to {}", socket_path.display()))?;
    let (read, write) = uds.into_split();
    // Returning does not close anything beyond this stream: the connection stays
    // up for the next one, so our end of the stream is delivered after we drop
    // it. (Closing the connection per request instead is what used to lose that
    // end, failing the dialer's last read with "connection lost".)
    forward_bidi(read, write, r, s).await
}
