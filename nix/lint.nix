# Style and lint gates, as flake checks so CI runs them like any other check.
# Both work on the package's own source, so they see exactly what it builds.
{ pkgs, iroh-pipe }:

{
  # `cargo fmt --check`. Copied out of the store: cargo wants a writable tree.
  fmt =
    pkgs.runCommand "${iroh-pipe.pname}-fmt"
      {
        nativeBuildInputs = [
          pkgs.cargo
          pkgs.rustfmt
        ];
      }
      ''
        cp -r ${iroh-pipe.src} src && chmod -R u+w src && cd src
        export HOME=$TMPDIR
        cargo fmt --check
        touch $out
      '';

  # `cargo clippy` over every target, warnings fatal. Reuses the package's
  # vendored dependencies; only the build step differs.
  clippy = iroh-pipe.overrideAttrs (old: {
    pname = "${old.pname}-clippy";
    nativeBuildInputs = old.nativeBuildInputs ++ [ pkgs.clippy ];
    buildPhase = ''
      runHook preBuild
      cargo clippy --all-targets --offline -- -D warnings
      runHook postBuild
    '';
    doCheck = false;
    installPhase = "touch $out";
  });
}
