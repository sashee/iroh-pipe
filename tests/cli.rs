//! The binaries as processes: argument handling, the secret and ticket plumbing
//! through the real environment, and the offline commands end to end. Nothing
//! here touches the network.
use std::process::{Command, Output};

const GENERATE_SECRET: &str = env!("CARGO_BIN_EXE_iroh-pipe-generate-secret");
const TICKET: &str = env!("CARGO_BIN_EXE_iroh-pipe-ticket");
const LISTEN_TCP: &str = env!("CARGO_BIN_EXE_iroh-pipe-listen-tcp");
const LISTEN_UNIX: &str = env!("CARGO_BIN_EXE_iroh-pipe-listen-unix");
const CONNECT: &str = env!("CARGO_BIN_EXE_iroh-pipe-connect");
const CONNECT_UNIX: &str = env!("CARGO_BIN_EXE_iroh-pipe-connect-unix");

/// Run `bin` with exactly `env` as its environment.
fn run(bin: &str, args: &[&str], env: &[(&str, &str)]) -> Output {
    Command::new(bin)
        .args(args)
        .env_clear()
        .envs(env.iter().copied())
        .output()
        .unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

/// Expect failure with exit code 1 and `message` on stderr.
fn assert_fails_with(output: &Output, message: &str) {
    assert_eq!(output.status.code(), Some(1), "stderr: {}", stderr(output));
    assert!(
        stderr(output).contains(message),
        "expected {message:?} in: {}",
        stderr(output)
    );
}

fn generate_secret() -> (String, String) {
    let output = run(GENERATE_SECRET, &[], &[]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let secret = stdout(&output).trim_end().to_owned();
    let stderr = stderr(&output);
    let ticket = stderr
        .split_once("ProxyCommand='iroh-pipe-connect ")
        .and_then(|(_, rest)| rest.split_once('\''))
        .map(|(ticket, _)| ticket.to_owned())
        .unwrap_or_else(|| panic!("no connect command in: {stderr}"));
    (secret, ticket)
}

fn ticket_for(secret: &str) -> String {
    let output = run(TICKET, &[], &[("IROH_SECRET", secret)]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    stdout(&output).trim_end().to_owned()
}

#[test]
fn generated_secret_is_bare_hex_on_stdout() {
    // stdout goes straight into `systemd-creds encrypt`, so nothing else may be on it.
    let output = run(GENERATE_SECRET, &[], &[]);
    let out = stdout(&output);
    assert_eq!(out.len(), 65, "{out:?}");
    assert!(out.ends_with('\n'));
    assert!(
        out.trim_end()
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    );
}

#[test]
fn generated_ticket_matches_the_ticket_command() {
    // What the operator configures at generation time is what the provisioned host
    // later derives: both are the id-only ticket of the same secret.
    let (secret, ticket) = generate_secret();
    assert_eq!(ticket_for(&secret), ticket);
}

#[test]
fn generated_secrets_are_fresh() {
    assert_ne!(generate_secret().0, generate_secret().0);
}

#[test]
fn ticket_reads_the_secret_the_way_the_listener_does() {
    let dir = tempfile::tempdir().unwrap();
    let ((explicit, explicit_ticket), (credential, credential_ticket), (env, env_ticket)) =
        (generate_secret(), generate_secret(), generate_secret());
    let explicit_file = dir.path().join("explicit");
    std::fs::write(&explicit_file, &explicit).unwrap();
    let credentials = dir.path().join("credentials");
    std::fs::create_dir(&credentials).unwrap();
    std::fs::write(credentials.join("iroh-secret"), format!("{credential}\n")).unwrap();
    let credentials = credentials.to_str().unwrap();

    let all = [
        ("CREDENTIALS_DIRECTORY", credentials),
        ("IROH_SECRET", env.as_str()),
    ];
    let output = run(TICKET, &[explicit_file.to_str().unwrap()], &all);
    assert_eq!(stdout(&output).trim_end(), explicit_ticket);
    let output = run(TICKET, &[], &all);
    assert_eq!(stdout(&output).trim_end(), credential_ticket);
    let output = run(TICKET, &[], &all[1..]);
    assert_eq!(stdout(&output).trim_end(), env_ticket);
}

#[test]
fn ticket_reports_a_missing_or_malformed_secret() {
    assert_fails_with(&run(TICKET, &[], &[]), "error: no secret key");
    assert_fails_with(
        &run(TICKET, &[], &[("IROH_SECRET", "garbage")]),
        "invalid secret key",
    );
    let dir = tempfile::tempdir().unwrap();
    let credentials = dir.path().to_str().unwrap();
    let (env, _) = generate_secret();
    // A credential directory without the key fails rather than falling back to the env var.
    assert_fails_with(
        &run(
            TICKET,
            &[],
            &[
                ("CREDENTIALS_DIRECTORY", credentials),
                ("IROH_SECRET", &env),
            ],
        ),
        "failed to read credential",
    );
}

#[test]
fn binaries_print_usage_without_arguments() {
    for (bin, usage) in [
        (LISTEN_TCP, "usage: iroh-pipe-listen-tcp <host:port>"),
        (LISTEN_UNIX, "usage: iroh-pipe-listen-unix <socket-path>"),
        (CONNECT, "usage: iroh-pipe-connect <ticket>"),
        (
            CONNECT_UNIX,
            "usage: iroh-pipe-connect-unix <socket-path> [ticket]",
        ),
    ] {
        assert_fails_with(&run(bin, &[], &[]), usage);
    }
}

#[test]
fn listen_tcp_rejects_an_invalid_target() {
    assert_fails_with(
        &run(LISTEN_TCP, &["nonsense"], &[]),
        "invalid host string nonsense",
    );
}

#[test]
fn listeners_require_a_secret() {
    assert_fails_with(&run(LISTEN_TCP, &["127.0.0.1:22"], &[]), "no secret key");
    assert_fails_with(
        &run(LISTEN_UNIX, &["/run/backend.sock"], &[]),
        "no secret key",
    );
}

#[test]
fn dialers_reject_an_invalid_ticket() {
    assert_fails_with(&run(CONNECT, &["garbage"], &[]), "invalid ticket");
    assert_fails_with(
        &run(CONNECT_UNIX, &["/tmp/local.sock", "garbage"], &[]),
        "invalid ticket",
    );
    assert_fails_with(&run(CONNECT_UNIX, &["/tmp/local.sock"], &[]), "no ticket");
}
