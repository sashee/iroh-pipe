{
  description = "iroh-pipe: a minimal dumbpipe-compatible pipe over iroh";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";

  outputs =
    { self, nixpkgs }:
    let
      inherit (nixpkgs) lib;
      irohPipeFor = pkgs: pkgs.callPackage ./package.nix { };
      # Every system nixpkgs exposes to flakes that package.nix's meta.platforms (linux) accepts.
      # Not read from the package itself: that would instantiate nixpkgs for every non-linux
      # system on each evaluation. `nix flake check --all-systems` fails if the two drift apart.
      systems = lib.intersectLists lib.systems.flakeExposed lib.platforms.linux;
      forAllSystems = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      vmSystems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
    in
    {
      # For consumers that want it built against their own nixpkgs.
      overlays.default = final: _prev: {
        iroh-pipe = irohPipeFor final;
      };

      packages = forAllSystems (
        pkgs:
        let
          iroh-pipe = irohPipeFor pkgs;
        in
        {
          inherit iroh-pipe;
          default = iroh-pipe;
        }
      );

      # The checks that say whether iroh-pipe works, built with the given package set: the
      # package, whose build runs the Rust tests (unit, loopback, CLI), and the NixOS VM tests
      # (`vm-*`, for the systems in vmSystems). For a consumer that builds iroh-pipe with its
      # own nixpkgs (overlays.default, or package.nix directly) and so has to test it with that
      # nixpkgs too: `checks` below pins them to this flake's lock.
      #
      # fmt and clippy are left out. They judge the source, which is the same whichever
      # nixpkgs builds it, and a toolchain bump that adds a lint is no reason to fail a
      # consumer's update.
      lib.checksFor =
        pkgs:
        let
          iroh-pipe = irohPipeFor pkgs;
        in
        { inherit iroh-pipe; }
        // lib.mapAttrs' (name: test: lib.nameValuePair "vm-${name}" test) (
          import ./nix/vm-tests { inherit pkgs iroh-pipe; }
        );

      # checksFor plus the style and lint gates. The VM tests boot NixOS machines, so they
      # are only wired up where NixOS tests run.
      checks = forAllSystems (
        pkgs:
        let
          inherit (pkgs.stdenv.hostPlatform) system;
          works = self.lib.checksFor pkgs;
        in
        (if lib.elem system vmSystems then works else { inherit (works) iroh-pipe; })
        // import ./nix/lint.nix {
          inherit pkgs;
          inherit (works) iroh-pipe;
        }
      );

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          inputsFrom = [ self.packages.${pkgs.stdenv.hostPlatform.system}.iroh-pipe ];
          packages = with pkgs; [
            clippy
            rustfmt
            rust-analyzer
          ];
        };
      });
    };
}
