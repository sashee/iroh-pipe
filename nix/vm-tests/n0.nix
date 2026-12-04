# Stand-ins for the n0 infrastructure the binaries are hardwired to, so the VM
# tests run hermetically while the binaries run completely stock:
#
# - `relay`: iroh-relay serving every `*.relay.n0.iroh.link` name.
# - `dns`: the real iroh-dns-server as `dns.iroh.link` -- the pkarr relay the
#   listener publishes to over HTTPS and dialers fetch from, and the DNS server
#   for `_iroh.<z32>.dns.iroh.link` TXT lookups -- behind a dnsmasq that answers
#   the relay names and forwards the discovery zone to it.
#
# Nodes using them import `peer`: trust the two test CAs and resolve through
# `dns`. That works because relay TLS is verified against the OS trust store.
#
# Both discovery paths can be switched off at runtime (see `preamble`) to show
# that each works on its own.
{ pkgs }:

let
  inherit (pkgs) lib;
  mkCert = import ./cert.nix { inherit pkgs; };

  relayDomain = "relay.n0.iroh.link";
  discoveryDomain = "dns.iroh.link";
  # iroh-dns-server's own DNS port, behind dnsmasq on 53.
  discoveryDnsPort = 5300;

  relayCert = mkCert {
    name = "iroh-relay";
    sans = [ "*.${relayDomain}" ];
  };
  discoveryCert = mkCert {
    name = "iroh-dns-server";
    sans = [ discoveryDomain ];
  };
in
{
  nodes = {
    relay = {
      virtualisation.memorySize = 512;
      networking.firewall.allowedTCPPorts = [ 443 ];
      systemd.services.iroh-relay = {
        description = "iroh relay impersonating the n0 relays";
        wantedBy = [ "multi-user.target" ];
        after = [ "network.target" ];
        serviceConfig.ExecStart = "${pkgs.iroh-relay}/bin/iroh-relay -c ${pkgs.writeText "iroh-relay.toml" ''
          http_bind_addr = "127.0.0.1:3340"

          [tls]
          https_bind_addr = "0.0.0.0:443"
          cert_mode = "Manual"
          manual_cert_path = "${relayCert.certFile}"
          manual_key_path = "${relayCert.keyFile}"
        ''}";
      };
    };

    dns =
      { config, nodes, ... }:
      {
        virtualisation.memorySize = 512;
        networking.firewall = {
          allowedTCPPorts = [ 53 443 ];
          allowedUDPPorts = [ 53 ];
        };
        networking.nftables.enable = true;
        environment.systemPackages = [
          pkgs.curl
          pkgs.dnsutils
        ];

        systemd.services.iroh-dns-server = {
          description = "iroh-dns-server impersonating ${discoveryDomain}";
          wantedBy = [ "multi-user.target" ];
          after = [ "network.target" ];
          serviceConfig = {
            StateDirectory = "iroh-dns";
            # Manual cert mode reads <domain>.crt/.key from <data_dir>/cert_cache.
            ExecStartPre = pkgs.writeShellScript "iroh-dns-certs" ''
              install -d -m 0700 /var/lib/iroh-dns/cert_cache
              install -m 0600 ${discoveryCert.certFile} /var/lib/iroh-dns/cert_cache/${discoveryDomain}.crt
              install -m 0600 ${discoveryCert.keyFile} /var/lib/iroh-dns/cert_cache/${discoveryDomain}.key
            '';
            ExecStart = "${pkgs.iroh-dns-server}/bin/iroh-dns-server --config ${pkgs.writeText "iroh-dns-server.toml" ''
              pkarr_put_rate_limit = "disabled"
              data_dir = "/var/lib/iroh-dns"

              [https]
              port = 443
              domains = ["${discoveryDomain}"]
              cert_mode = "manual"

              [dns]
              port = ${toString discoveryDnsPort}
              bind_addr = "127.0.0.1"
              default_soa = "${discoveryDomain} hostmaster.${discoveryDomain} 0 10800 3600 604800 3600"
              default_ttl = 1
              # "." as well, like upstream's configs: the static records are served
              # from a zone rooted at ".", which hickory >= 0.26 refuses to create
              # without a SOA there. dnsmasq only forwards ${discoveryDomain} anyway.
              origins = ["${discoveryDomain}.", "."]
              rr_a = "${config.networking.primaryIPAddress}"
              rr_ns = "${discoveryDomain}."

              [mainline]
              enabled = false
            ''}";
          };
        };

        services.dnsmasq = {
          enable = true;
          settings = {
            no-resolv = true;
            # Nothing cached, so switching a discovery path off takes effect at once.
            cache-size = 0;
            no-negcache = true;
            address = [ "/${relayDomain}/${nodes.relay.networking.primaryIPAddress}" ];
            # Answered here rather than forwarded, so blocking the forward (the DNS
            # discovery path) leaves the pkarr relay's own name resolvable.
            host-record = [ "${discoveryDomain},${config.networking.primaryIPAddress}" ];
            server = [ "/${discoveryDomain}/127.0.0.1#${toString discoveryDnsPort}" ];
          };
        };
      };
  };

  peer =
    { nodes, ... }:
    {
      security.pki.certificateFiles = [
        relayCert.caFile
        discoveryCert.caFile
      ];
      networking.nameservers = [ nodes.dns.networking.primaryIPAddress ];
      # Otherwise dhcpcd on QEMU's user-mode NIC adds its resolver (10.0.2.3), which
      # has no upstream inside the build sandbox and answers in competition with `dns`.
      networking.useDHCP = lib.mkForce false;
      networking.nftables.enable = true;
      environment.systemPackages = [
        pkgs.curl
        pkgs.dnsutils
      ];
    };

  # Python for the start of every testScript; `nodes` as testScript receives it.
  preamble = nodes: ''
    import re


    def boot():
        """Start every VM at once (sequential boots cost minutes under emulation),
        then wait for the n0 stand-ins."""
        start_all()
        relay.wait_for_unit("iroh-relay.service")
        relay.wait_for_open_port(443)
        dns.wait_for_unit("iroh-dns-server.service")
        dns.wait_for_unit("dnsmasq.service")
        dns.wait_for_open_port(443)
        dns.wait_for_open_port(53)


    def packets_published():
        """Distinct endpoint ids that ever published a record to the pkarr relay."""
        metrics = dns.succeed("curl -sf http://127.0.0.1:9117/metrics")
        match = re.search(r"^\S*store_packets_inserted\S*\s+(\d+)", metrics, re.M)
        assert match, "no store_packets_inserted metric in:\n" + metrics
        return int(match.group(1))


    def https_discovery_off(node):
        """Reject `node`'s connections to the pkarr relay: discovery over DNS only."""
        node.succeed(
            "nft add table inet no-https-discovery && "
            "nft add chain inet no-https-discovery output '{ type filter hook output priority 0; }' && "
            "nft add rule inet no-https-discovery output "
            f"ip daddr {dns_ip} tcp dport 443 reject with tcp reset"
        )


    def https_discovery_on(node):
        node.succeed("nft delete table inet no-https-discovery")


    def dns_discovery_off():
        """Cut dnsmasq off from iroh-dns-server: `_iroh` TXT lookups fail, while the
        relay names and dns.iroh.link itself still resolve. Discovery over HTTPS only."""
        dns.succeed(
            "nft add table inet no-dns-discovery && "
            "nft add chain inet no-dns-discovery output '{ type filter hook output priority 0; }' && "
            "nft add rule inet no-dns-discovery output udp dport ${toString discoveryDnsPort} drop && "
            "nft add rule inet no-dns-discovery output tcp dport ${toString discoveryDnsPort} drop"
        )


    def dns_discovery_on():
        dns.succeed("nft delete table inet no-dns-discovery")


    dns_ip = "${nodes.dns.networking.primaryIPAddress}"
  '';
}
