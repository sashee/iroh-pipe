//! Listen on an iroh endpoint and forward each incoming bidi stream to a new
//! connection to a local unix socket. The receiving half of a UDS-over-iroh
//! tunnel; iroh-pipe-listen-tcp is the same thing over TCP. See
//! `iroh_pipe::listen::serve_unix` for how streams and connections are served.
//!
//! Usage: iroh-pipe-listen-unix <socket-path>
//! The secret key is read from $CREDENTIALS_DIRECTORY/iroh-secret (set by
//! systemd via LoadCredentialEncrypted) or the IROH_SECRET env var.
use std::path::PathBuf;

use iroh_pipe::{
    ALPN, ONLINE_TIMEOUT, create_listener_endpoint, listen::serve_unix, load_secret, short_ticket,
    shutdown_signal,
};
use iroh_tickets::endpoint::EndpointTicket;
use n0_error::{Result, bail_any};
use tokio::time::timeout;

fn main() -> ! {
    iroh_pipe::run(listen())
}

async fn listen() -> Result<()> {
    // No default: there is no conventional path for the far side, so guessing
    // one would only turn a misconfiguration into a tunnel that silently
    // forwards nowhere.
    let Some(socket_path) = std::env::args().nth(1).map(PathBuf::from) else {
        bail_any!("usage: iroh-pipe-listen-unix <socket-path>");
    };

    let secret_key = load_secret(None)?;
    let endpoint = create_listener_endpoint(secret_key, vec![ALPN.to_vec()]).await?;
    // wait for the endpoint to figure out its addresses before making a ticket
    if (timeout(ONLINE_TIMEOUT, endpoint.online()).await).is_err() {
        eprintln!("Warning: Failed to connect to the home relay");
    }
    let addr = endpoint.addr();
    let short = short_ticket(&addr);
    let ticket = EndpointTicket::new(addr);

    // tickets go to stderr so they don't interfere with any data on stdout
    eprintln!(
        "Forwarding incoming requests to '{}'.",
        socket_path.display()
    );
    eprintln!("To connect, use e.g.:");
    eprintln!("iroh-pipe-connect-unix <local-socket> {ticket}");
    eprintln!("or:\niroh-pipe-connect-unix <local-socket> {short}");

    serve_unix(&endpoint, socket_path, shutdown_signal()).await;
    Ok(())
}
