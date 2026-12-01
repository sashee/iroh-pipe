//! Listen on an iroh endpoint and forward each incoming bidi stream to a new
//! TCP connection to the target, e.g. 127.0.0.1:22 for the local sshd.
//!
//! Usage: iroh-pipe-listen-tcp <host:port>
//! The secret key is read from $CREDENTIALS_DIRECTORY/iroh-secret (set by
//! systemd via LoadCredentialEncrypted) or the IROH_SECRET env var.
use std::net::ToSocketAddrs;

use iroh_pipe::{
    ALPN, ONLINE_TIMEOUT, create_listener_endpoint, listen::serve_tcp, load_secret, short_ticket,
    shutdown_signal,
};
use iroh_tickets::endpoint::EndpointTicket;
use n0_error::{Result, bail_any};
use tokio::time::timeout;

fn main() -> ! {
    iroh_pipe::run(listen())
}

async fn listen() -> Result<()> {
    // No default, for the reason iroh-pipe-listen-unix gives: a guessed target
    // turns a misconfiguration into a tunnel that forwards somewhere unintended.
    let Some(host) = std::env::args().nth(1) else {
        bail_any!("usage: iroh-pipe-listen-tcp <host:port>");
    };
    let addrs = match host.to_socket_addrs() {
        Ok(addrs) => addrs.collect::<Vec<_>>(),
        Err(e) => bail_any!("invalid host string {}: {}", host, e),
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
    eprintln!("Forwarding incoming requests to '{host}'.");
    eprintln!("To connect, use e.g.:");
    eprintln!("iroh-pipe-connect {ticket}");
    eprintln!("or:\niroh-pipe-connect {short}");

    // SIGTERM as well as ctrl-c: `systemctl stop` sends the former, and without a
    // handler for it the process dies before serve_tcp can close the endpoint.
    serve_tcp(&endpoint, addrs, shutdown_signal()).await;
    Ok(())
}
