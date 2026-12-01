//! Listen on a local unix socket and forward each accepted connection, as a
//! stream of its own, over one iroh connection to the endpoint named by a
//! ticket. The dialing half of a UDS-over-iroh tunnel: whatever connects here
//! reaches the socket `iroh-pipe-listen-unix` fronts on the far side, and needs to
//! know nothing about iroh.
//!
//! One QUIC connection per process, and the process is the reconnect loop: it
//! dials once, binds the local socket only once that dial has succeeded, and
//! exits the moment the connection closes, for whatever reason. Restarting it
//! is the service manager's job, which hands every attempt a fresh endpoint --
//! nothing that went wrong inside the last one can outlive it. Dialing per local
//! connection instead had this hold one iroh endpoint for days while cycling a
//! connection a minute through it, and on 2026-10-11 that endpoint wedged: every
//! dial from 04:50 on timed out without sending a packet, while a fresh process
//! dialing the same ticket got straight through.
//!
//! Under systemd (`Type=notify`) the unit is active exactly while the connection
//! is up and the socket is bound, and the socket's existence says the same thing
//! to its clients: with the far side unreachable they are refused at once rather
//! than left waiting on a dial.
//!
//! Usage: iroh-pipe-connect-unix <socket-path> [ticket]
//! The ticket is read from $CREDENTIALS_DIRECTORY/iroh-ticket (set by systemd
//! via LoadCredentialEncrypted) or the IROH_TICKET env var. Unlike the
//! listener's secret it is not itself a secret -- it is an address -- so an
//! explicit one on the command line is fine, and is how an operator dials by hand.
use std::path::PathBuf;
use std::time::Duration;

use iroh_pipe::{
    ONLINE_TIMEOUT,
    connect::{bind, dial, serve_local},
    create_dialer_endpoint, load_ticket, notify, shutdown_signal,
};
use n0_error::{Result, bail_any};
use tokio::time::timeout;

/// How long the one dial may take before this process gives up and exits.
///
/// Bounds how long the unit sits in `activating` against a far side that is not
/// answering. Giving up is cheap -- the service manager starts a fresh attempt
/// after its restart delay -- so this only needs to be comfortably longer than a
/// dial that is merely slow: discovery plus a relayed handshake.
const DIAL_TIMEOUT: Duration = Duration::from_secs(30);

fn main() -> ! {
    iroh_pipe::run(connect())
}

async fn connect() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let Some(socket_path) = args.next().map(PathBuf::from) else {
        bail_any!("usage: iroh-pipe-connect-unix <socket-path> [ticket]");
    };
    let addr = load_ticket(args.next())?.endpoint_addr().clone();
    let remote = addr.id;

    let endpoint = create_dialer_endpoint().await?;
    // As dumbpipe does before it dials: until the home relay is known, a far side
    // reachable only through a relay has nowhere for the handshake to go. Bounded,
    // because a direct path may well work without one.
    if timeout(ONLINE_TIMEOUT, endpoint.online()).await.is_err() {
        eprintln!("Warning: Failed to connect to the home relay");
    }
    let connection = dial(&endpoint, addr, DIAL_TIMEOUT).await?;

    let listener = bind(&socket_path).await?;
    eprintln!(
        "Connected to {remote}; forwarding connections on '{}'.",
        socket_path.display()
    );
    // READY: the connection is up and the socket bound, which is what `active`
    // promises. RESTART_RESET: this attempt worked, so the restart backoff starts
    // over -- the next outage begins at RestartSec rather than wherever the last
    // one left the delay. Not fatal if it fails: the tunnel works either way.
    if let Err(cause) = notify("READY=1\nRESTART_RESET=1") {
        eprintln!("Warning: failed to notify the service manager: {cause}");
    }

    serve_local(listener, &connection, shutdown_signal()).await?;
    // Stopped on purpose, so say so: without the CONNECTION_CLOSE this sends, the
    // listener would only find out at its idle timeout, and would log that as an
    // error.
    endpoint.close().await;
    Ok(())
}
