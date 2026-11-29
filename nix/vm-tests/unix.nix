# The unix-socket pair as systemd units: iroh-pipe-listen-unix on `server` in
# front of an HTTP backend on a unix socket, iroh-pipe-connect-unix on `client`
# as a Type=notify service with a restart policy, which is how it is meant to
# be deployed -- the process is the reconnect loop, the service manager restarts it.
{ pkgs, iroh-pipe }:

let
  n0 = import ./n0.nix { inherit pkgs; };
  secret = pkgs.writeText "iroh-secret" "e1d24f7a90c35b68d2f1a0e4c7b9358621fd0ae47c3b958d16e2a0f749c3b851";
  ticket = pkgs.runCommand "iroh-ticket" { } "${iroh-pipe}/bin/iroh-pipe-ticket ${secret} > $out";

  # Answers every GET with its own pid and the path, so the test can tell a
  # restarted backend from the old one. HTTP/1.0: one request per connection,
  # so every curl is one stream through the tunnel.
  backend = pkgs.writeText "backend.py" ''
    import http.server, json, os, socketserver, sys


    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps({"pid": os.getpid(), "path": self.path}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass


    class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        daemon_threads = True


    path = sys.argv[1]
    if os.path.exists(path):
        os.unlink(path)
    with Server(path, Handler) as server:
        server.serve_forever()
  '';

  backendSocket = "/run/backend/backend.sock";
  localSocket = "/run/tunnel/backend.sock";
in
pkgs.testers.runNixOSTest {
  name = "iroh-pipe-unix";
  imports = [ (import ./common.nix { inherit pkgs; }) ];
  nodes = n0.nodes // {
    server = {
      imports = [ n0.peer ];
      systemd.services.backend = {
        wantedBy = [ "multi-user.target" ];
        serviceConfig = {
          ExecStart = "${pkgs.python3}/bin/python3 ${backend} ${backendSocket}";
          RuntimeDirectory = "backend";
        };
      };
      systemd.services.iroh-pipe-listen-unix = {
        wantedBy = [ "multi-user.target" ];
        wants = [ "network-online.target" ];
        after = [ "network-online.target" ];
        serviceConfig = {
          ExecStart = "${iroh-pipe}/bin/iroh-pipe-listen-unix ${backendSocket}";
          LoadCredential = "iroh-secret:${secret}";
          Restart = "always";
          RestartSec = 1;
        };
      };
    };
    client = {
      imports = [ n0.peer ];
      environment.systemPackages = [ iroh-pipe ];
      # Not a RuntimeDirectory: the socket file must outlive a killed process for
      # the stale-socket case to be the real one.
      systemd.tmpfiles.rules = [ "d /run/tunnel 0750 root root -" ];
      systemd.services.tunnel = {
        wantedBy = [ "multi-user.target" ];
        wants = [ "network-online.target" ];
        after = [ "network-online.target" ];
        serviceConfig = {
          Type = "notify";
          ExecStart = "${iroh-pipe}/bin/iroh-pipe-connect-unix ${localSocket}";
          LoadCredential = "iroh-ticket:${ticket}";
          Restart = "always";
          RestartSec = 1;
        };
      };
    };
  };

  testScript =
    { nodes, ... }:
    n0.preamble nodes
    + ''
      import json
      import time

      boot()
      server.wait_for_unit("backend.service")
      server.wait_for_unit("iroh-pipe-listen-unix.service")

      CURL = "curl -sf --max-time 10 --unix-socket ${localSocket}"


      def get(path="/"):
          return json.loads(client.succeed(f"{CURL} http://backend{path}"))


      def main_pid(node, unit):
          return int(node.succeed(f"systemctl show -P MainPID {unit}").strip())


      def listener_log(since="@0"):
          return server.succeed(f"journalctl -u iroh-pipe-listen-unix.service --since {since} -o cat --no-pager")


      def accepted_connections():
          return listener_log().count("Accepted connection from")


      # Timeouts sized for emulated (TCG) runs, where everything is ~8x slower.
      def wait_for_new_tunnel(old_pid, timeout=300):
          deadline = time.monotonic() + timeout
          while True:
              state = client.succeed("systemctl is-active tunnel.service || true").strip()
              if state == "active" and main_pid(client, "tunnel.service") != old_pid:
                  return
              assert time.monotonic() < deadline, f"tunnel not back up (state {state})"
              time.sleep(0.5)


      with subtest("the tunnel unit turns active once connected, with its socket bound"):
          client.wait_for_unit("tunnel.service", timeout=300)
          mode = client.succeed("stat -c %a ${localSocket}").strip()
          assert mode == "660", mode

      with subtest("requests reach the backend"):
          assert get("/hello")["path"] == "/hello"

      with subtest("many concurrent requests ride one connection"):
          client.succeed(f"seq 1 40 | xargs -P 8 -I{{}} {CURL} -o /dev/null http://backend/{{}}")
          assert accepted_connections() == 1, listener_log()

      with subtest("a backend restart costs the tunnel nothing"):
          tunnel_pid = main_pid(client, "tunnel.service")
          listener_pid = main_pid(server, "iroh-pipe-listen-unix.service")
          old_backend = get()["pid"]
          server.systemctl("restart backend.service")
          server.wait_for_file("${backendSocket}")
          new_backend = json.loads(client.wait_until_succeeds(f"{CURL} http://backend/", timeout=90))["pid"]
          assert new_backend != old_backend
          assert main_pid(client, "tunnel.service") == tunnel_pid, "the tunnel restarted"
          assert main_pid(server, "iroh-pipe-listen-unix.service") == listener_pid, "the listener restarted"

      with subtest("a listener restart makes the dialer reconnect"):
          tunnel_pid = main_pid(client, "tunnel.service")
          since = client.succeed("date +%s").strip()
          server.systemctl("restart iroh-pipe-listen-unix.service")
          wait_for_new_tunnel(tunnel_pid)
          # The listener closed the connection on its way out, so the dialer heard it
          # from the peer rather than from its idle timeout.
          exit_log = client.succeed(f"journalctl -u tunnel.service --since @{since} -o cat --no-pager")
          assert "closed by peer" in exit_log, exit_log
          assert get()["path"] == "/"
          assert accepted_connections() == 2, listener_log()

      with subtest("a killed dialer's leftover socket is reclaimed by its successor"):
          tunnel_pid = main_pid(client, "tunnel.service")
          since = client.succeed("date +%s").strip()
          listener_since = server.succeed("date +%s").strip()
          client.succeed("systemctl kill --signal=KILL tunnel.service")
          wait_for_new_tunnel(tunnel_pid)
          tunnel_log = client.succeed(f"journalctl -u tunnel.service --since @{since} -o cat --no-pager")
          assert "failed to bind" not in tunnel_log, tunnel_log
          assert get()["path"] == "/"
          # The control for the clean-stop subtest below: a dialer that dies without a
          # goodbye is noticed only by the idle timeout (30s), and logged as lost.
          server.wait_until_succeeds(
              "journalctl -u iroh-pipe-listen-unix.service "
              f"--since @{listener_since} -o cat --no-pager | grep -q ' lost: '",
              timeout=150,
          )

      with subtest("a second instance does not steal a live socket"):
          out = client.fail("IROH_TICKET=$(cat ${ticket}) iroh-pipe-connect-unix ${localSocket} 2>&1")
          assert "already served by a running instance" in out, out
          assert get()["path"] == "/"

      with subtest("with the far side down, clients are refused at once"):
          tunnel_pid = main_pid(client, "tunnel.service")
          server.systemctl("stop iroh-pipe-listen-unix.service")
          # Wait for the successor to be running and dialing: started, not yet ready.
          deadline = time.monotonic() + 90
          while not (
              client.succeed("systemctl show -P SubState tunnel.service").strip() == "start"
              and main_pid(client, "tunnel.service") not in (0, tunnel_pid)
          ):
              assert time.monotonic() < deadline, "no successor dialing"
              time.sleep(0.5)
          # Past its relay wait (5s) and well inside its 30s dial: a dialer that bound
          # its socket before dialing would be accepting by now, leaving clients hanging.
          time.sleep(7)
          assert client.succeed("systemctl show -P SubState tunnel.service").strip() == "start"
          # Refused (curl exit 7), not left hanging on a socket nobody serves.
          status, _ = client.execute("timeout 5 curl -s --unix-socket ${localSocket} http://backend/")
          assert status == 7, f"curl exited {status}"
          server.systemctl("start iroh-pipe-listen-unix.service")
          client.wait_for_unit("tunnel.service", timeout=300)
          assert get()["path"] == "/"

      with subtest("stopping the dialer ends its connection cleanly"):
          since = server.succeed("date +%s").strip()
          client.systemctl("stop tunnel.service")
          # Past the idle timeout: had the dialer gone without closing, the listener
          # would have logged the connection as lost by now (see the control above).
          time.sleep(40)
          lines = listener_log(f"@{since}")
          assert " lost: " not in lines, lines
    '';
}
