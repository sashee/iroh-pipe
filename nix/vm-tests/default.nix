# NixOS VM tests: the binaries as deployed, against stand-ins for the n0 relay
# and discovery infrastructure (see n0.nix). Run with `nix flake check`, or one
# at a time with `nix build .#checks.<system>.vm-<name>`.
{ pkgs, iroh-pipe }:

{
  ssh = import ./ssh.nix { inherit pkgs iroh-pipe; };
  unix = import ./unix.nix { inherit pkgs iroh-pipe; };
}
