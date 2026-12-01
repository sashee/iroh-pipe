//! Connect to a listener and forward stdin/stdout to a bidi stream, for use as
//! an ssh ProxyCommand:
//!
//!   ssh -o ProxyCommand='iroh-pipe-connect <ticket>' user@host
use std::{str::FromStr, time::Duration};

use iroh_pipe::{connect::pipe, create_dialer_endpoint};
use iroh_tickets::endpoint::EndpointTicket;
use n0_error::{Result, StdResultExt, bail_any};
use tokio::{
    io::AsyncWriteExt,
    pin, select,
    signal::unix::{SignalKind, signal},
    time::timeout,
};

/// How long the session may take to wind down once ssh has hung up. By then ssh has
/// written its last message and closed both pipes, so all that is left is a round
/// trip or two handing that message and our end of the stream over; this bounds a
/// far side that never ends its own.
const HANGUP_GRACE: Duration = Duration::from_secs(5);

fn main() -> ! {
    iroh_pipe::run(connect())
}

async fn connect() -> Result<()> {
    let ticket = match std::env::args().nth(1) {
        Some(t) => EndpointTicket::from_str(&t).std_context("invalid ticket")?,
        None => bail_any!("usage: iroh-pipe-connect <ticket>"),
    };

    // ssh ends a session by writing its goodbye to our stdin, closing both pipes and sending
    // SIGHUP, all at once and without waiting for us (ssh_kill_proxy_command). Left at its
    // default that SIGHUP kills us with the goodbye, our end of the stream and the
    // CONNECTION_CLOSE still unsent, and the listener -- and sshd behind it -- hold the session
    // until the idle timeout. Handled from before the dial, so a hangup during it counts too.
    let mut hangup = signal(SignalKind::hangup()).anyerr()?;
    let endpoint = create_dialer_endpoint().await?;
    let addr = ticket.endpoint_addr().clone();
    let session = pipe(&endpoint, addr, tokio::io::stdin(), tokio::io::stdout());
    pin!(session);
    let outcome = select! {
        // A hangup that has arrived wins over the session failing because of it.
        biased;
        _ = hangup.recv() => {
            // What the session comes to from here has nowhere to go: ssh does not wait for our
            // exit status, and our stderr is the terminal it has just handed back. A write to
            // the stdout it closed failing is the usual way the session ends.
            let _ = timeout(HANGUP_GRACE, &mut session).await;
            Ok(())
        }
        piped = &mut session => match piped {
            Ok(()) => tokio::io::stdout().flush().await.anyerr(),
            failed => failed,
        },
    };
    // On every path: `run` exits the process the moment we return, before the endpoint has sent
    // the CONNECTION_CLOSE a dropped connection only queues, and the listener would hold the
    // connection until the idle timeout. Quick normally; iroh bounds it at ~3s on a bad link.
    endpoint.close().await;
    outcome
}
