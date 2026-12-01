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

      # The package's own build runs the Rust tests (unit, loopback, CLI); fmt and clippy
      # gate style and lints; the VM tests boot NixOS machines, so they are only wired up
      # where NixOS tests run with KVM.
      checks = forAllSystems (
        pkgs:
        let
          inherit (pkgs.stdenv.hostPlatform) system;
          iroh-pipe = self.packages.${system}.iroh-pipe;
          vmTests = import ./nix/vm-tests { inherit pkgs iroh-pipe; };
        in
        { inherit iroh-pipe; }
        // import ./nix/lint.nix { inherit pkgs iroh-pipe; }
        // lib.optionalAttrs (lib.elem system vmSystems) (
          lib.mapAttrs' (name: test: lib.nameValuePair "vm-${name}" test) vmTests
        )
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
