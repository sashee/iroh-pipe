# ssh over the TCP pair: iroh-pipe-listen-tcp in front of sshd on `server`,
# iroh-pipe-connect as the ProxyCommand on `client`, both stock, dialing the
# listener by its id-only ticket through the impersonated n0 relay and discovery.
{ pkgs, iroh-pipe }:

let
  n0 = import ./n0.nix { inherit pkgs; };
  # A test-only identity, fixed so the ticket can be derived at build time --
  # which iroh-pipe-ticket can do, because the ticket is a pure function of it.
  secret = pkgs.writeText "iroh-secret" "5b8c1fd0a4e3726915d0c87e2fb64a1390de5c27a8f41b6e0d93c5728ea14f06";
  ticket = pkgs.runCommand "iroh-ticket" { } "${iroh-pipe}/bin/iroh-pipe-ticket ${secret} > $out";
in
pkgs.testers.runNixOSTest {
  name = "iroh-pipe-ssh";
  imports = [ (import ./common.nix { inherit pkgs; }) ];
  nodes = n0.nodes // {
    server = {
      imports = [ n0.peer ];
      # Key-only, and port 22 stays closed: the tunnel is the only way in.
      services.openssh = {
        enable = true;
        openFirewall = false;
        settings.PasswordAuthentication = false;
        settings.KbdInteractiveAuthentication = false;
      };
      systemd.services.iroh-pipe-listen-tcp = {
        wantedBy = [ "multi-user.target" ];
        wants = [ "network-online.target" ];
        after = [ "network-online.target" ];
        serviceConfig = {
          ExecStart = "${iroh-pipe}/bin/iroh-pipe-listen-tcp 127.0.0.1:22";
          LoadCredential = "iroh-secret:${secret}";
          Restart = "always";
          RestartSec = 1;
        };
      };
    };
    client = {
      imports = [ n0.peer ];
      environment.systemPackages = [ iroh-pipe ];
      environment.etc."iroh-pipe/ticket".source = ticket;
    };
  };

  testScript =
    { nodes, ... }:
    n0.preamble nodes
    + ''
      import time

      boot()
      server.wait_for_unit("sshd.service")
      server.wait_for_unit("iroh-pipe-listen-tcp.service")
      client.wait_for_unit("multi-user.target")

      ticket = client.succeed("cat /etc/iroh-pipe/ticket").strip()
      client.succeed("install -d -m 0700 /root/.ssh && ssh-keygen -q -t ed25519 -N ''' -f /root/.ssh/id_ed25519")
      pubkey = client.succeed("cat /root/.ssh/id_ed25519.pub").strip()
      server.succeed(f"install -d -m 0700 /root/.ssh && echo '{pubkey}' > /root/.ssh/authorized_keys")

      SSH_OPTS = (
          "-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
          f"-o ProxyCommand='iroh-pipe-connect {ticket}'"
      )
      # -n, because stdin would otherwise be the driver's console. The driver writes its
      # exit-status query there as soon as the command's stdout closes, and ssh closes
      # stdout on the remote's EOF but reads stdin until the channel closes -- so it can
      # swallow the query and leave the driver waiting until the global timeout. Only the
      # upload below feeds the remote, from a file.
      SSH = f"ssh -n {SSH_OPTS} root@via-iroh"


      # Timeouts sized for emulated (TCG) runs, where everything is ~8x slower.
      def wait_for(predicate, what, timeout=300):
          deadline = time.monotonic() + timeout
          while not predicate():
              assert time.monotonic() < deadline, f"timed out waiting for {what}"
              time.sleep(1)


      with subtest("the build-time ticket is what the listener's credential derives"):
          derived = server.succeed(
              "systemd-run --quiet --pipe --wait -p LoadCredential=iroh-secret:${secret} "
              "${iroh-pipe}/bin/iroh-pipe-ticket"
          ).strip()
          assert derived == ticket, f"{derived} != {ticket}"

      with subtest("sshd is not reachable directly"):
          client.fail("ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no root@server true")

      with subtest("the listener publishes its record to the pkarr relay"):
          wait_for(lambda: packets_published() >= 1, "the listener's record")

      with subtest("ssh through the tunnel with the id-only ticket"):
          hostname = client.wait_until_succeeds(f"{SSH} hostname", timeout=300).strip()
          assert hostname == "server", hostname

      with subtest("bulk data crosses intact in both directions"):
          client.succeed("head -c 16M /dev/urandom > /tmp/up")
          client.succeed(f"ssh {SSH_OPTS} root@via-iroh 'cat > /tmp/up' < /tmp/up")
          server.succeed("head -c 16M /dev/urandom > /tmp/down")
          client.succeed(f"{SSH} 'cat /tmp/down' > /tmp/down")
          for blob in ["/tmp/up", "/tmp/down"]:
              ours = client.succeed(f"sha256sum < {blob}")
              theirs = server.succeed(f"sha256sum < {blob}")
              assert ours == theirs, f"{blob} differs: {ours} vs {theirs}"

      with subtest("without discovery the id-only ticket cannot be dialed"):
          # The control for the two subtests below: with both paths off nothing else
          # finds the listener, so what works there works through the path left on.
          https_discovery_off(client)
          dns_discovery_off()
          client.fail(f"timeout 60 {SSH} hostname")
          https_discovery_on(client)
          dns_discovery_on()

      with subtest("discovery over DNS alone"):
          https_discovery_off(client)
          client.fail("curl -s --max-time 5 https://dns.iroh.link/")
          hostname = client.succeed(f"{SSH} hostname").strip()
          assert hostname == "server", hostname
          https_discovery_on(client)

      with subtest("discovery over HTTPS alone"):
          dns_discovery_off()
          dns.fail("dig +tries=1 +time=2 @127.0.0.1 -p 5300 dns.iroh.link A")
          hostname = client.succeed(f"{SSH} hostname").strip()
          assert hostname == "server", hostname
          dns_discovery_on()

      with subtest("dialers publish nothing"):
          # Every dial above came from a fresh throwaway key; one that published would
          # have inserted a record of its own.
          assert packets_published() == 1, f"{packets_published()} identities published"

      with subtest("a listener restart keeps its identity"):
          server.systemctl("restart iroh-pipe-listen-tcp.service")
          server.wait_for_unit("iroh-pipe-listen-tcp.service")
          hostname = client.wait_until_succeeds(f"{SSH} hostname", timeout=300).strip()
          assert hostname == "server", hostname
          assert packets_published() == 1, f"{packets_published()} identities published"
    '';
}
