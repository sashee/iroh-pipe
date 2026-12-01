//! The dialing side: one stream over a fresh connection (`iroh-pipe-connect`),
//! or one long-lived connection carrying a stream per local unix-socket client
//! (`iroh-pipe-connect-unix`).
use std::{
    future::Future,
    io::ErrorKind,
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::Path,
    time::Duration,
};

use iroh::{Endpoint, EndpointAddr, endpoint::Connection};
use n0_error::{Result, StdResultExt, bail_any};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{UnixListener, UnixStream},
    pin, select,
    time::timeout,
};

use crate::{ALPN, HANDSHAKE, closed_normally, forward_bidi};

/// Dial `addr` and forward `from`/`to` over a single bidi stream, until both
/// directions are done. The stdin/stdout pipe of `iroh-pipe-connect`, which is
/// what an ssh ProxyCommand needs.
pub async fn pipe(
    endpoint: &Endpoint,
    addr: EndpointAddr,
    from: impl AsyncRead + Send + Sync + Unpin + 'static,
    to: impl AsyncWrite + Send + Sync + Unpin + 'static,
) -> Result<()> {
    let connection = endpoint.connect(addr, ALPN).await.anyerr()?;
    let (mut s, r) = connection.open_bi().await.anyerr()?;
    // the connecting side must write first
    s.write_all(&HANDSHAKE).await.anyerr()?;
    forward_bidi(from, to, r, s).await
}

/// Dial `addr`, giving up after `within`.
///
/// Bounded so that a far side that is not answering ends the attempt rather
/// than leaving it waiting: the caller is a process whose service manager
/// starts a fresh attempt, which is cheaper than waiting out a dial that is
/// going nowhere.
pub async fn dial(endpoint: &Endpoint, addr: EndpointAddr, within: Duration) -> Result<Connection> {
    let remote = addr.id;
    match timeout(within, endpoint.connect(addr, ALPN)).await {
        Ok(Ok(connection)) => Ok(connection),
        Ok(Err(cause)) => bail_any!("error connecting to {remote}: {cause}"),
        Err(_) => bail_any!("dial to {remote} timed out after {within:?}"),
    }
}

/// Bind the local socket, clearing a leftover inode from a previous run.
///
/// A unix socket's file outlives the process that bound it, so an address
/// already in use here is more often our own corpse -- a crash, a kill -9, a
/// directory the service manager did not clean up -- than a live peer.
pub async fn bind(path: &Path) -> Result<UnixListener> {
    match UnixListener::bind(path) {
        Err(e) if e.kind() == ErrorKind::AddrInUse => {
            clear_stale_socket(path).await?;
            finish_bind(UnixListener::bind(path), path)
        }
        result => finish_bind(result, path),
    }
}

/// Remove `path` if, and only if, it is a socket nothing is listening on.
///
/// Anything else at the path is an error, not something to clear: a regular
/// file or a symlink there means the path is misconfigured (and bind() reports
/// every existing file as "in use"), and deleting it would make a typo destroy
/// data. Only a *refused* connect proves a socket stale: a successful one means
/// a second instance is running, and any other failure -- EAGAIN from a live
/// listener with a full backlog, EACCES -- leaves the question open.
async fn clear_stale_socket(path: &Path) -> Result<()> {
    let metadata = std::fs::symlink_metadata(path)
        .with_std_context(|_| format!("failed to inspect {}", path.display()))?;
    if !metadata.file_type().is_socket() {
        bail_any!(
            "{} exists and is not a socket; refusing to replace it",
            path.display()
        );
    }
    match UnixStream::connect(path).await {
        Ok(_) => bail_any!("{} is already served by a running instance", path.display()),
        Err(e) if e.kind() == ErrorKind::ConnectionRefused => std::fs::remove_file(path)
            .with_std_context(|_| format!("failed to clear stale socket {}", path.display())),
        Err(e) => Err(e).with_std_context(|_| {
            format!(
                "{} is in use, and connecting to it to check whether it is stale failed",
                path.display()
            )
        }),
    }
}

fn finish_bind(result: std::io::Result<UnixListener>, path: &Path) -> Result<UnixListener> {
    let listener = result.with_std_context(|_| format!("failed to bind {}", path.display()))?;
    // Defence in depth only. Between bind() and here the socket carries
    // 0777 & ~umask, so real access control is the containing directory's mode.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
        .with_std_context(|_| format!("failed to set the mode of {}", path.display()))?;
    Ok(listener)
}

/// Forward every client accepted on `listener` as a stream of its own over
/// `connection`, until `shutdown` resolves (`Ok`) or the connection closes
/// (`Err`, carrying the reason).
///
/// The connection closing is fatal by design: the process is the reconnect
/// loop, and its service manager hands every attempt a fresh endpoint. The
/// reason goes in the error because it is what tells a far side that went away
/// ("closed by peer") from a path that died ("timed out").
pub async fn serve_local(
    listener: UnixListener,
    connection: &Connection,
    shutdown: impl Future,
) -> Result<()> {
    let remote = connection.remote_id();
    let closed = connection.closed();
    pin!(closed);
    pin!(shutdown);
    loop {
        let accepted = select! {
            accepted = listener.accept() => accepted,
            reason = &mut closed => bail_any!("connection to {remote} closed: {reason}"),
            _ = &mut shutdown => return Ok(()),
        };
        // Deliberately fatal rather than logged-and-retried: a listener that has
        // stopped accepting does not recover by being asked again, and spinning
        // on the error would burn a core to hide it. Exiting hands the problem
        // to the service manager, which restarts on a delay.
        let (uds, _) = accepted.std_context("error accepting a local connection")?;

        // Cheap: Connection is a handle, so every stream rides the one
        // connection rather than dialing its own.
        let connection = connection.clone();
        tokio::spawn(async move {
            // The local connection is dropped with this task, which is what tells
            // the client to stop waiting -- a socket held open after a failed
            // stream reads as a healthy peer that has simply gone quiet.
            if let Err(cause) = forward_local(uds, &connection).await {
                // Not when the connection ended normally under it: the accept loop
                // reports that once, rather than once per client it cut off.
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

async fn forward_local(uds: UnixStream, connection: &Connection) -> Result<()> {
    // Fails only once the connection itself has, which the accept loop is about
    // to act on too; this just releases the local client promptly.
    let (mut s, r) = connection.open_bi().await.anyerr()?;
    // the connecting side must write first
    s.write_all(&HANDSHAKE).await.anyerr()?;
    let (read, write) = uds.into_split();
    forward_bidi(read, write, r, s).await
}
