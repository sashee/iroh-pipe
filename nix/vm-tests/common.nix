# Settings shared by every VM test (the test itself, not its nodes).
{ pkgs }:

{
  # GitHub's arm64 runners have no /dev/kvm, and NixOS tests require the `kvm`
  # builder feature by default, so Nix would refuse to run them there at all.
  # Dropping the requirement only lets them schedule: QEMU still asks for KVM
  # first (accel=kvm:tcg) and Nix exposes /dev/kvm wherever the machine has it,
  # so emulation (TCG, ~8x slower) happens only where KVM is truly missing.
  # x86 keeps the requirement, so a slow emulated run never happens by accident.
  requiredFeatures.kvm = !pkgs.stdenv.hostPlatform.isAarch64;
}
