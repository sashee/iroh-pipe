//! Shared machinery for the iroh-pipe binaries: a minimal pipe over iroh.
//! `iroh-pipe-connect` carries stdin/stdout, `iroh-pipe-listen-tcp` a TCP
//! connection, and the `*-unix` pair a unix socket. Nothing below is specific
//! to any of them -- the forwarding is generic over any reader/writer pair.
//!
//! The binaries are thin: each builds its endpoint with the n0 preset here and
//! hands it to [`listen`] or [`connect`], which take the endpoint as an argument
//! so the tests can drive the same code over a loopback-only one.
//!
//! Wire-compatible with dumbpipe (same ALPN and handshake), so a stock
//! `dumbpipe connect <ticket>` also works against the listener. Adapted from
//! dumbpipe 0.39 (MIT OR Apache-2.0, n0-computer/dumbpipe), reduced to this
//! use case with two changes: the key is read from a file (a systemd
//! credential) rather than only the environment, and relay TLS is verified
//! against the operating system trust store instead of dumbpipe's compiled-in
//! Mozilla roots. The latter lets the hermetic VM test impersonate the n0 relay
//! hostnames with its own CA (and lets hosts trust self-hosted relays).
use std::{
    ffi::OsStr,
    io,
    os::{
        linux::net::SocketAddrExt,
        unix::{
            ffi::OsStrExt,
            net::{SocketAddr, UnixDatagram},
        },
    },
    path::PathBuf,
    str::FromStr,
    time::Duration,
};

use iroh::{
    Endpoint, EndpointAddr, SecretKey,
    address_lookup::{DnsAddressLookup, PkarrResolver},
    dns::DnsResolver,
    endpoint::{Builder, ConnectionError, Incoming, presets},
    tls::CaTlsConfig,
};
use iroh_tickets::endpoint::EndpointTicket;
use n0_error::{Result, StdResultExt, bail_any};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    signal::unix::{SignalKind, signal},
};
use tokio_util::sync::CancellationToken;

pub mod connect;
pub mod listen;

/// The dumbpipe ALPN, for wire compatibility with stock dumbpipe clients.
pub const ALPN: &[u8] = b"DUMBPIPEV0";

/// The handshake the connecting side sends after open_bi, consumed by the
/// accepting side (same convention as dumbpipe).
pub const HANDSHAKE: [u8; 5] = *b"hello";

/// How long to wait for the home relay before printing the ticket anyway.
pub const ONLINE_TIMEOUT: Duration = Duration::from_secs(5);

/// The credential filename the listener reads under `$CREDENTIALS_DIRECTORY`.
const SECRET_FILE: &str = "iroh-secret";

/// The credential filename the dialing side reads under `$CREDENTIALS_DIRECTORY`.
const TICKET_FILE: &str = "iroh-ticket";

fn parse_secret(hex: &str) -> Result<SecretKey> {
    SecretKey::from_str(hex.trim()).std_context("invalid secret key")
}

/// Load the iroh secret key, trying in order: an explicit file path, the
/// systemd-exported `$CREDENTIALS_DIRECTORY/iroh-secret` (how the service gets
/// it), then the `IROH_SECRET` environment variable (manual runs).
pub fn load_secret(explicit: Option<PathBuf>) -> Result<SecretKey> {
    secret_from(
        explicit,
        credentials_directory(),
        std::env::var("IROH_SECRET").ok(),
    )
}

/// [`load_secret`] with the environment passed in rather than read.
fn secret_from(
    explicit: Option<PathBuf>,
    credentials_directory: Option<PathBuf>,
    env: Option<String>,
) -> Result<SecretKey> {
    if let Some(path) = explicit {
        let hex = std::fs::read_to_string(&path)
            .with_std_context(|_| format!("failed to read secret file {}", path.display()))?;
        return parse_secret(&hex);
    }
    if let Some(dir) = credentials_directory {
        let path = dir.join(SECRET_FILE);
        let hex = std::fs::read_to_string(&path)
            .with_std_context(|_| format!("failed to read credential {}", path.display()))?;
        return parse_secret(&hex);
    }
    match env {
        Some(hex) => parse_secret(&hex),
        None => bail_any!(
            "no secret key: set $CREDENTIALS_DIRECTORY, pass a key file, or set IROH_SECRET"
        ),
    }
}

/// `$CREDENTIALS_DIRECTORY`, where systemd puts a unit's decrypted credentials.
fn credentials_directory() -> Option<PathBuf> {
    std::env::var("CREDENTIALS_DIRECTORY")
        .ok()
        .map(PathBuf::from)
}

/// Load the ticket naming the endpoint to dial, trying in order: an explicit
/// ticket, the systemd-exported `$CREDENTIALS_DIRECTORY/iroh-ticket` (how the
/// service gets it), then the `IROH_TICKET` environment variable (manual runs).
///
/// The explicit form is the ticket itself rather than a path to one, unlike
/// [`load_secret`]: a ticket is public, so it is the sort of thing that belongs
/// on a command line, and passing one is how an operator dials by hand.
///
/// As with the secret there is no fallback: a credential that is present but
/// unreadable or malformed fails the service rather than leaving it dialing
/// somewhere else.
pub fn load_ticket(explicit: Option<String>) -> Result<EndpointTicket> {
    ticket_from(
        explicit,
        credentials_directory(),
        std::env::var("IROH_TICKET").ok(),
    )
}

/// [`load_ticket`] with the environment passed in rather than read.
fn ticket_from(
    explicit: Option<String>,
    credentials_directory: Option<PathBuf>,
    env: Option<String>,
) -> Result<EndpointTicket> {
    if let Some(ticket) = explicit {
        return parse_ticket(&ticket);
    }
    if let Some(dir) = credentials_directory {
        let path = dir.join(TICKET_FILE);
        let ticket = std::fs::read_to_string(&path)
            .with_std_context(|_| format!("failed to read credential {}", path.display()))?;
        return parse_ticket(&ticket);
    }
    match env {
        Some(ticket) => parse_ticket(&ticket),
        None => {
            bail_any!("no ticket: set $CREDENTIALS_DIRECTORY, pass a ticket, or set IROH_TICKET")
        }
    }
}

fn parse_ticket(ticket: &str) -> Result<EndpointTicket> {
    EndpointTicket::from_str(ticket.trim()).std_context("invalid ticket")
}

/// A placeholder published alongside this endpoint's addresses, whose *content*
/// is deliberately meaningless and whose *presence* is load-bearing. Do not
/// remove it, and do not put anything identifying in it: the value is world
/// readable by anyone holding the endpoint id.
///
/// Without it a restarting endpoint erases its own discovery record. iroh skips
/// publishing only when relay, addresses and user data are *all* absent
/// (`publish_my_addr`), and that check runs before `PkarrPublisher` applies its
/// default `AddrFilter::relay_only()` -- so in the boot-time window where the
/// interface addresses are known but the home relay is not, the filtered set is
/// empty and iroh signs a packet with zero records. The pkarr relay accepts it
/// and `_iroh.<id>.dns.iroh.link` starts answering NXDOMAIN, which is not a
/// value any resolver should cache (`dns.iroh.link`'s SOA carries MINIMUM=0) but
/// which DNS4EU and some Cloudflare shards cache for the SOA's own 14-day TTL.
/// On 2026-08-28 that cost this host two weeks of intermittent tunnel failures
/// from a window a few seconds wide.
///
/// One attribute is enough to make the packet non-empty, so the name always
/// resolves and there is never a negative answer to mis-cache. The endpoint may
/// still publish a record carrying no addresses -- a dial against that fails the
/// same way -- but it expires with the record's 30s TTL instead of persisting in
/// a third party's cache.
const PUBLISHED_USER_DATA: &str = ".";

/// The n0 preset (relays, endpoint-id discovery) with relay TLS verified against
/// the OS trust store (`rustls-platform-verifier`) rather than compiled-in
/// Mozilla roots, so `security.pki`-installed CAs are honored.
///
/// DNS goes through the system resolver only. Since iroh 1.3 the endpoint's
/// default resolver keeps Cloudflare, Google and Quad9 (UDP and DoH) as a
/// fallback tier, queried whenever the system resolver fails -- which on these
/// hosts means dnscrypt-proxy down, starting or wedged. modules/doh.nix rejects
/// the UDP leg but not DoH on 443, so the fallback would carry lookups past the
/// curated upstream set (including Quad9's filtering resolver, which
/// `require_nofilter` excludes) exactly when dnscrypt-proxy is broken. Failing
/// the lookup is the honest outcome then.
fn endpoint_builder() -> Builder {
    Endpoint::builder(presets::N0)
        .dns_resolver(
            DnsResolver::builder()
                .with_system_defaults()
                .disable_fallback()
                .build(),
        )
        .ca_tls_config(CaTlsConfig::system())
}

/// The listening side: a stable identity, published to the pkarr relay so that
/// id-only tickets resolve.
pub async fn create_listener_endpoint(
    secret_key: SecretKey,
    alpns: Vec<Vec<u8>>,
) -> Result<Endpoint> {
    let user_data = PUBLISHED_USER_DATA
        .parse()
        .expect("one byte, well inside UserData's 245 byte limit");
    endpoint_builder()
        .secret_key(secret_key)
        .alpns(alpns)
        .user_data_for_address_lookup(user_data)
        .bind()
        .await
        .anyerr()
}

/// The dialing side: a throwaway identity that resolves the far side the same
/// two ways the n0 preset does (DNS TXT and an HTTPS fetch from the pkarr relay)
/// but publishes nothing. The preset's publisher would sign and PUT a record for
/// every dialer endpoint -- one per failsafe recheck, per operator session, per
/// iroh-pipe-connect-unix (re)connect -- naming a key nobody will ever look up.
///
/// The lookup list is a hand copy of `presets::N0` as of iroh 1.5.0, minus its
/// `PkarrPublisher`; the listener takes the preset as-is. Nothing flags a
/// divergence, so Cargo.toml pins iroh exactly: every bump is an edit there,
/// and this list gets re-diffed against the new preset as part of it.
pub async fn create_dialer_endpoint() -> Result<Endpoint> {
    endpoint_builder()
        .clear_address_lookup()
        .address_lookup(PkarrResolver::n0_dns())
        .address_lookup(DnsAddressLookup::n0_dns())
        .bind()
        .await
        .anyerr()
}

/// The canonical connect ticket: the endpoint id and nothing else. A pure
/// function of the key -- no endpoint is bound and no network is touched -- so
/// it is stable across restarts, networks and relay changes, and the connecting
/// side resolves the id through discovery. This is the form operators
/// distribute, and the form the failsafe probes.
pub fn id_ticket(key: &SecretKey) -> EndpointTicket {
    EndpointTicket::from(EndpointAddr::new(key.public()))
}

/// A ticket carrying the endpoint id plus the relay urls in use at the time it
/// was made. It survives the endpoint's addresses changing, but it pins the
/// dialing side to those relays -- and stops working once one of them goes away
/// -- so prefer `id_ticket` for anything distributed or probed. The listener
/// logs this form as a fallback for when discovery is unavailable.
pub fn short_ticket(addr: &EndpointAddr) -> EndpointTicket {
    let mut short = EndpointAddr::new(addr.id);
    for relay_url in addr.relay_urls() {
        short = short.with_relay_url(relay_url.clone());
    }
    short.into()
}

/// Copy from a reader to a noq send stream, resetting it on cancellation.
async fn copy_to_stream(
    mut from: impl AsyncRead + Unpin,
    mut send: noq::SendStream,
    token: CancellationToken,
) -> io::Result<u64> {
    tokio::select! {
        res = tokio::io::copy(&mut from, &mut send) => {
            let size = res?;
            send.finish()?;
            Ok(size)
        }
        _ = token.cancelled() => {
            send.reset(0u8.into()).ok();
            Err(io::Error::other("cancelled"))
        }
    }
}

/// Copy from a noq recv stream to a writer, stopping it on cancellation.
async fn copy_from_stream(
    mut recv: noq::RecvStream,
    mut to: impl AsyncWrite + Unpin,
    token: CancellationToken,
) -> io::Result<u64> {
    tokio::select! {
        res = tokio::io::copy(&mut recv, &mut to) => Ok(res?),
        _ = token.cancelled() => {
            recv.stop(0u8.into()).ok();
            Err(io::Error::other("cancelled"))
        }
    }
}

fn cancel_token<T>(token: CancellationToken) -> impl Fn(T) -> T {
    move |x| {
        token.cancel();
        x
    }
}

/// Forward bidirectionally between a reader/writer pair and a bidi stream,
/// aborting both directions when either finishes or on ctrl-c.
pub async fn forward_bidi(
    from1: impl AsyncRead + Send + Sync + Unpin + 'static,
    to1: impl AsyncWrite + Send + Sync + Unpin + 'static,
    from2: noq::RecvStream,
    to2: noq::SendStream,
) -> Result<()> {
    let token1 = CancellationToken::new();
    let token2 = token1.clone();
    let token3 = token1.clone();
    let forward_out = tokio::spawn(async move {
        copy_to_stream(from1, to2, token1.clone())
            .await
            .map_err(cancel_token(token1))
    });
    let forward_in = tokio::spawn(async move {
        copy_from_stream(from2, to1, token2.clone())
            .await
            .map_err(cancel_token(token2))
    });
    let control_c = tokio::spawn(async move {
        tokio::signal::ctrl_c().await?;
        token3.cancel();
        io::Result::Ok(())
    });
    let forwarded = async {
        forward_in.await.anyerr()?.anyerr()?;
        forward_out.await.anyerr()?.anyerr()?;
        Ok(())
    }
    .await;
    // Dropping a JoinHandle detaches the task rather than stopping it, and this one only ends on
    // ctrl-c -- so without the abort every forwarded stream would leave a task behind for the life
    // of the process, which for iroh-pipe-connect-unix is one a minute for as long as it stays up.
    control_c.abort();
    forwarded
}

/// Whether a connection ended the way connections are meant to: closed by the application on
/// either side -- a dialer stopping or restarting, a listener shutting down. Anything else (an
/// idle timeout, a reset) means a peer went away without saying so.
pub fn closed_normally(reason: &ConnectionError) -> bool {
    matches!(
        reason,
        ConnectionError::ApplicationClosed(_) | ConnectionError::LocallyClosed
    )
}

/// Resolves on the first SIGINT or SIGTERM: ctrl-c by hand, `systemctl stop` under the service
/// manager. Lets a binary close its endpoint on the way out, so the far side learns of it from a
/// CONNECTION_CLOSE straight away instead of from its idle timeout.
pub async fn shutdown_signal() -> io::Result<()> {
    let mut terminate = signal(SignalKind::terminate())?;
    tokio::select! {
        res = tokio::signal::ctrl_c() => res,
        _ = terminate.recv() => Ok(()),
    }
}

/// Send `state` to the service manager's notification socket, as sd_notify(3) does. A no-op when
/// there is none, so the binaries stay usable by hand.
///
/// Hand-rolled rather than a crate: it is one datagram to one address, and `$NOTIFY_SOCKET` is
/// either a path or, with a leading `@`, a name in the abstract namespace.
pub fn notify(state: &str) -> io::Result<()> {
    notify_to(std::env::var_os("NOTIFY_SOCKET").as_deref(), state)
}

/// [`notify`] with `$NOTIFY_SOCKET` passed in rather than read.
fn notify_to(target: Option<&OsStr>, state: &str) -> io::Result<()> {
    let Some(target) = target else {
        return Ok(());
    };
    let target = target.as_bytes();
    let addr = match target.strip_prefix(b"@") {
        Some(name) => SocketAddr::from_abstract_name(name)?,
        None => SocketAddr::from_pathname(OsStr::from_bytes(target))?,
    };
    UnixDatagram::unbound()?.send_to_addr(state.as_bytes(), &addr)?;
    Ok(())
}

/// Where an incoming connection attempt came from and which protocols its ClientHello offered,
/// for the log line when accepting it fails. Taken before `accept()`, which consumes the
/// Incoming. The sender says who is dialing: an IP:port is a direct datagram, a relay
/// carries the dialer's endpoint id. The ALPNs say what it wanted: ours, another iroh
/// protocol, or plain QUIC (h3...) from something that is not iroh at all.
pub fn describe_incoming(incoming: &Incoming) -> String {
    let alpns = incoming
        .decrypt()
        .and_then(|initial| initial.alpns())
        .map(|alpns| {
            alpns
                .map(|alpn| match alpn {
                    Ok(alpn) => String::from_utf8_lossy(&alpn).into_owned(),
                    Err(_) => "<truncated>".to_owned(),
                })
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_else(|| "<unparsed>".to_owned());
    format!(
        "from {:?} (address validated: {}), alpn [{alpns}]",
        incoming.remote_addr(),
        incoming.remote_addr_validated(),
    )
}

/// Run `f`, printing its error to stderr and exiting non-zero on failure.
/// Shared entry point for the binaries so each `main` stays tiny.
pub fn run(f: impl std::future::Future<Output = Result<()>>) -> ! {
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    match rt.block_on(f) {
        Ok(()) => std::process::exit(0),
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use iroh::{RelayUrl, endpoint::ApplicationClose};

    use super::*;

    const SECRET_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    /// `id_ticket` of `SECRET_HEX`, as produced by iroh 1.5.0.
    const SECRET_TICKET: &str = "endpointaab2cb576phbbpq5odorrz2lycmwpzgwgcn2kdk7dxoimzaskuy3qaa";

    fn secret() -> SecretKey {
        parse_secret(SECRET_HEX).unwrap()
    }

    fn key(n: u8) -> SecretKey {
        SecretKey::from_bytes(&[n; 32])
    }

    fn hex(key: &SecretKey) -> String {
        key.to_bytes().iter().map(|b| format!("{b:02x}")).collect()
    }

    fn write(dir: &Path, name: &str, contents: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, contents).unwrap();
        path
    }

    #[test]
    fn wire_contract_matches_dumbpipe() {
        // What makes a stock `dumbpipe connect` work against our listeners and vice versa
        // (dumbpipe's src/lib.rs ALPN, and the bytes its connecting side writes first).
        assert_eq!(ALPN, b"DUMBPIPEV0");
        assert_eq!(&HANDSHAKE, b"hello");
    }

    #[test]
    fn id_ticket_encoding_is_stable() {
        // Tickets are handed out and stored. An iroh bump that changed their encoding would
        // strand every distributed one, so a change here has to be a deliberate decision.
        assert_eq!(id_ticket(&secret()).to_string(), SECRET_TICKET);
    }

    #[test]
    fn id_ticket_names_the_key_and_nothing_else() {
        let ticket = id_ticket(&secret());
        let addr = ticket.endpoint_addr();
        assert_eq!(addr.id, secret().public());
        assert!(addr.is_empty(), "id ticket carries addresses: {addr:?}");
    }

    #[test]
    fn id_ticket_round_trips_through_its_string_form() {
        let ticket = id_ticket(&secret());
        assert_eq!(parse_ticket(&ticket.to_string()).unwrap(), ticket);
    }

    #[test]
    fn short_ticket_keeps_relays_and_drops_direct_addresses() {
        let relay: RelayUrl = "https://relay.example.".parse().unwrap();
        let addr = EndpointAddr::new(secret().public())
            .with_relay_url(relay.clone())
            .with_ip_addr("192.0.2.1:1234".parse().unwrap());
        let short = short_ticket(&addr);
        let short = short.endpoint_addr();
        assert_eq!(short.id, addr.id);
        assert_eq!(short.relay_urls().collect::<Vec<_>>(), vec![&relay]);
        assert_eq!(short.ip_addrs().count(), 0);
    }

    #[test]
    fn secret_tolerates_surrounding_whitespace() {
        // `systemd-creds decrypt` and `echo` both end the plaintext with a newline.
        for input in [format!("{SECRET_HEX}\n"), format!("  {SECRET_HEX}\t\n")] {
            assert_eq!(parse_secret(&input).unwrap().public(), secret().public());
        }
    }

    #[test]
    fn secret_rejects_malformed_keys() {
        let too_long = format!("{SECRET_HEX}00");
        for input in ["", "not a key", &SECRET_HEX[..62], &too_long] {
            assert!(parse_secret(input).is_err(), "accepted {input:?}");
        }
    }

    #[test]
    fn secret_sources_apply_in_priority_order() {
        let dir = tempfile::tempdir().unwrap();
        let (explicit, credential, env) = (key(1), key(2), key(3));
        let explicit_file = write(dir.path(), "explicit", &hex(&explicit));
        let credentials = dir.path().join("credentials");
        std::fs::create_dir(&credentials).unwrap();
        write(
            &credentials,
            SECRET_FILE,
            &format!("{}\n", hex(&credential)),
        );

        let pick = |explicit: bool, credential: bool| {
            secret_from(
                explicit.then(|| explicit_file.clone()),
                credential.then(|| credentials.clone()),
                Some(hex(&env)),
            )
            .unwrap()
            .public()
        };
        assert_eq!(pick(true, true), explicit.public());
        assert_eq!(pick(false, true), credential.public());
        assert_eq!(pick(false, false), env.public());
    }

    #[test]
    fn broken_secret_credential_does_not_fall_back() {
        let dir = tempfile::tempdir().unwrap();
        let env = Some(hex(&key(3)));
        // Credential directory set, but no key in it.
        assert!(secret_from(None, Some(dir.path().to_owned()), env.clone()).is_err());
        // A key that does not parse.
        write(dir.path(), SECRET_FILE, "garbage");
        assert!(secret_from(None, Some(dir.path().to_owned()), env.clone()).is_err());
        // An explicit file that is not there.
        assert!(secret_from(Some(dir.path().join("missing")), None, env).is_err());
    }

    #[test]
    fn no_secret_source_is_an_error() {
        let err = secret_from(None, None, None).unwrap_err().to_string();
        assert!(err.contains("no secret key"), "{err}");
    }

    #[test]
    fn ticket_sources_apply_in_priority_order() {
        let dir = tempfile::tempdir().unwrap();
        let (explicit, credential, env) =
            (id_ticket(&key(1)), id_ticket(&key(2)), id_ticket(&key(3)));
        write(dir.path(), TICKET_FILE, &format!("{credential}\n"));

        let pick = |explicit_set: bool, credential_set: bool| {
            ticket_from(
                explicit_set.then(|| explicit.to_string()),
                credential_set.then(|| dir.path().to_owned()),
                Some(env.to_string()),
            )
            .unwrap()
        };
        assert_eq!(pick(true, true), explicit);
        assert_eq!(pick(false, true), credential);
        assert_eq!(pick(false, false), env);
    }

    #[test]
    fn broken_ticket_credential_does_not_fall_back() {
        let dir = tempfile::tempdir().unwrap();
        let env = Some(id_ticket(&key(3)).to_string());
        assert!(ticket_from(None, Some(dir.path().to_owned()), env.clone()).is_err());
        write(dir.path(), TICKET_FILE, "garbage");
        assert!(ticket_from(None, Some(dir.path().to_owned()), env.clone()).is_err());
        assert!(ticket_from(Some("garbage".into()), None, env).is_err());
    }

    #[test]
    fn no_ticket_source_is_an_error() {
        let err = ticket_from(None, None, None).unwrap_err().to_string();
        assert!(err.contains("no ticket"), "{err}");
    }

    #[test]
    fn only_application_closes_are_normal() {
        let application = ConnectionError::ApplicationClosed(ApplicationClose {
            error_code: 0u8.into(),
            reason: Vec::new().into(),
        });
        assert!(closed_normally(&application));
        assert!(closed_normally(&ConnectionError::LocallyClosed));
        assert!(!closed_normally(&ConnectionError::TimedOut));
        assert!(!closed_normally(&ConnectionError::Reset));
    }

    fn receive(socket: &UnixDatagram) -> Vec<u8> {
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut buf = [0u8; 256];
        let n = socket.recv(&mut buf).unwrap();
        buf[..n].to_vec()
    }

    #[test]
    fn notify_sends_to_a_socket_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        let socket = UnixDatagram::bind(&path).unwrap();
        notify_to(Some(path.as_os_str()), "READY=1\nRESTART_RESET=1").unwrap();
        assert_eq!(receive(&socket), b"READY=1\nRESTART_RESET=1");
    }

    #[test]
    fn notify_sends_to_an_abstract_name() {
        // systemd hands out abstract names as "@..." in $NOTIFY_SOCKET.
        let name = format!("iroh-pipe-test-notify-{}", std::process::id());
        let socket =
            UnixDatagram::bind_addr(&SocketAddr::from_abstract_name(name.as_bytes()).unwrap())
                .unwrap();
        notify_to(Some(OsStr::new(&format!("@{name}"))), "READY=1").unwrap();
        assert_eq!(receive(&socket), b"READY=1");
    }

    #[test]
    fn notify_without_a_socket_is_a_no_op() {
        notify_to(None, "READY=1").unwrap();
    }

    #[test]
    fn notify_to_a_missing_socket_fails() {
        assert!(notify_to(Some(OsStr::new("/nonexistent/notify")), "READY=1").is_err());
    }
}
