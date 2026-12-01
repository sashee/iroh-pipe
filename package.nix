{
  lib,
  rustPlatform,
  cacert,
}:

let
  # Cargo.toml is the single source of truth for name, version and description.
  cargoPackage = (lib.importTOML ./Cargo.toml).package;
in
rustPlatform.buildRustPackage {
  pname = cargoPackage.name;
  inherit (cargoPackage) version;

  src = lib.sourceByRegex ./. [
    "Cargo\\.(toml|lock)"
    "src(/.*)?"
    # Integration tests: run by the checkPhase (offline, loopback only).
    "tests(/.*)?"
  ];

  cargoLock.lockFile = ./Cargo.lock;

  # tests/proxy_command.rs runs iroh-pipe-connect itself, whose endpoint takes its
  # TLS roots from the system trust store and will not start without one. cacert's
  # setup hook points SSL_CERT_FILE at its bundle.
  nativeCheckInputs = [ cacert ];

  meta = {
    inherit (cargoPackage) description;
    license = with lib.licenses; [ mit asl20 ];
    mainProgram = "iroh-pipe-connect";
    # src/lib.rs uses std::os::linux (abstract unix socket addresses).
    platforms = lib.platforms.linux;
  };
}
