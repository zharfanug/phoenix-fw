# A client reaches a server through the firewall: DHCP, DNS, policy and NAT,
# then the same after a reboot and after an undone commit.
#
#   client (DHCP) --- eth1 [firewall] eth2 --- 198.51.100.2 server
{ phoenix }:
{ lib, ... }:
{
  name = "gateway";

  nodes = {
    firewall = {
      imports = [ phoenix ];
      virtualisation.vlans = [ 1 2 ];
      # phoenixd configures the network, not the test framework.
      networking.interfaces = lib.mkForce { };
      networking.primaryIPAddress = lib.mkForce "";
      networking.primaryIPv6Address = lib.mkForce "";
      networking.extraHosts = lib.mkForce "";
    };
    client = { pkgs, ... }: {
      virtualisation.vlans = [ 1 ];
      networking.useNetworkd = true;
      # Without this the client also has a default route through eth0.
      networking.useDHCP = false;
      networking.interfaces = lib.mkForce { };
      networking.firewall.enable = false;
      systemd.network.networks."01-lan" = {
        matchConfig.Name = "eth1";
        networkConfig.DHCP = "ipv4";
      };
      services.resolved.enable = false;
      networking.resolvconf.enable = false;
      environment.systemPackages = [ pkgs.dnsutils ];
    };
    server = { pkgs, ... }: {
      virtualisation.vlans = [ 2 ];
      networking.interfaces = lib.mkForce {
        eth1.ipv4.addresses = [{ address = "198.51.100.2"; prefixLength = 24; }];
      };
      networking.firewall.enable = false;
      # Answers with the address the request came from.
      services.nginx = {
        enable = true;
        virtualHosts.default = {
          listen = [ { addr = "0.0.0.0"; port = 80; } { addr = "0.0.0.0"; port = 81; } ];
          locations."/".return = "200 $remote_addr";
        };
      };
    };
  };

  testScript = ''
    import json

    ANY = ["any"]


    def api(method, path, body=None, tag=None):
        """Calls the API on the firewall and returns the reply and its ETag."""
        firewall.succeed("cat > /tmp/body <<'EOF'\n" + json.dumps(body) + "\nEOF")
        head = f"-H 'If-Match: {tag}'" if tag else ""
        out = firewall.succeed(
            f"curl -sSk --fail-with-body -b /tmp/jar -c /tmp/jar -D /tmp/head -X {method} {head} "
            f"-H 'Content-Type: application/json' -d @/tmp/body https://127.0.0.1/api/v1/{path}"
        )
        tag = firewall.succeed("sed -n 's/^etag: //Ip' /tmp/head | tr -d '\\r'").strip()
        return json.loads(out), tag


    def commit(change, undo=None):
        config, tag = api("GET", "candidate")
        change(config)
        api("PUT", "candidate", config, tag)
        return api("POST", "commit", {"undo_after_seconds": undo})[0]["version"]


    def fetch(port):
        return f"curl -sf --max-time 3 http://198.51.100.2:{port}"


    start_all()
    server.wait_for_unit("nginx.service")

    with subtest("first boot"):
        firewall.wait_for_unit("phoenixd.service")
        firewall.wait_for_open_port(443)
        page = firewall.succeed("curl -sSkf https://127.0.0.1/")
        script = page.split('src="')[1].split('"')[0]
        firewall.succeed(f"curl -sSkf https://127.0.0.1{script} | grep -q Phoenix")
        issue = firewall.succeed("cat /var/lib/phoenix/issue")
        password = issue.split("First login: admin / ")[1].split()[0]
        api("POST", "login", {"user": "admin", "password": password})
        assert api("GET", "status")[0]["running"] == 1
        assert api("GET", "candidate")[0]["interfaces"][0]["name"] == "eth0"

    def gateway(c):
        c["hostname"] = "fw1"
        c["zones"] = [{"id": "lan", "name": "LAN"}, {"id": "wan", "name": "WAN"}]
        c["interfaces"] += [
            {"name": "eth1", "zone": "lan", "mode": "static", "address": "10.1.0.1/24", "allow": ["ping", "dns", "dhcp"]},
            {"name": "eth2", "zone": "wan", "mode": "static", "address": "198.51.100.1/24"},
        ]
        c["dhcp"] = [{"interface": "eth1", "ranges": ["10.1.0.100-10.1.0.150"], "domain": "lan.example.com"}]
        c["dns"]["records"] = [{"name": "www.example.com", "ip": "198.51.100.2"}]
        c["services"] = [{"id": "http", "name": "HTTP", "protocol": "tcp", "ports": "80"}]
        c["policy"] = [{"id": "web", "name": "Web", "from": ["lan"], "to": ["wan"], "source": ANY, "destination": ANY, "services": ["http"], "action": "allow", "log": True}]
        c["nat"] = [{"id": "out", "name": "Out", "from": ["lan"], "to": ["wan"], "source": ANY, "destination": ANY, "services": ANY, "snat": "interface"}]

    with subtest("gateway"):
        assert commit(gateway) == 2
        assert firewall.succeed("hostname").strip() == "fw1"
        client.wait_until_succeeds("ip -4 addr show eth1 | grep -E 'inet 10.1.0.1[0-5][0-9]/'", timeout=60)
        client.succeed("ping -c1 -W2 10.1.0.1")
        assert client.wait_until_succeeds("dig +short +time=2 www.example.com @10.1.0.1", timeout=30).strip() == "198.51.100.2"
        print(client.succeed("ip route; ip route get 198.51.100.2"))
        assert client.succeed(fetch(80)) == "198.51.100.1"
        client.fail(fetch(81))
        client.fail("curl -sk --max-time 3 https://10.1.0.1/")

    with subtest("traffic log"):
        def logged(query):
            return api("GET", f"traffic?{query}")[0]

        allowed = logged("action=allow&port=80")
        assert allowed and allowed[0]["rule"] == "Web" and allowed[0]["from"] == "LAN" and allowed[0]["to"] == "WAN", allowed
        assert logged("port=81&source=10.1.0.0/24")[0]["action"] == "deny"
        assert api("GET", "hits")[0]["web"] >= 1
        firewall.succeed("conntrack -D -p tcp --dport 80")
        firewall.sleep(2)
        ended = logged("action=allow&port=80")[0]
        assert ended["nat_source"] == "198.51.100.1" and ended["received"] > 0 and not ended["open"], ended

    with subtest("rules and names follow DHCP clients"):
        mac = client.succeed("cat /sys/class/net/eth1/address").strip()

        def follow(c):
            c["addresses"] = [{"id": "pc", "name": "PC", "type": "mac", "value": mac}]
            c["policy"][0]["source"] = ["pc"]
            c["dhcp"][0].update({"register_names": True, "lease_seconds": 120})

        commit(follow)
        client.succeed(fetch(80))
        client.wait_until_succeeds("dig +short +time=2 client.lan.example.com @10.1.0.1 | grep 10.1.0.1", timeout=30)
        address = client.succeed("dig +short +time=2 client.lan.example.com @10.1.0.1").strip()
        assert client.succeed(f"dig +short -x {address} @10.1.0.1").strip() == "client.lan.example.com."
        assert api("GET", "leases")[0][0]["mac"] == mac
        firewall.succeed(f"conntrack -L -p tcp -s {address} | grep {address}")
        # Without DHCP the client keeps using the address, but the lease ends.
        client.succeed("networkctl reconfigure eth1; sleep 3; systemctl stop systemd-networkd.socket systemd-networkd.service")
        client.succeed(f"ip addr replace {address}/24 dev eth1; ip route replace default via 10.1.0.1")
        firewall.wait_until_fails(f"nft list set ip phoenix dyn_pc | grep {address}", timeout=150)
        # Its old sessions are gone too, and would otherwise linger for 2 minutes.
        firewall.wait_until_succeeds(f"test -z \"$(conntrack -L -p tcp -s {address} 2>/dev/null)\"", timeout=5)
        client.fail(fetch(80))
        assert client.succeed("dig +short +time=2 client.lan.example.com @10.1.0.1").strip() == ""
        client.succeed("systemctl start systemd-networkd")
        client.wait_until_succeeds(fetch(80), timeout=30)

    with subtest("unconfirmed commit is undone"):
        def lock_out(c):
            c["policy"][0]["action"] = "deny"

        before = api("GET", "status")[0]["running"]
        assert commit(lock_out, undo=10) == before + 1
        client.fail(fetch(80))
        client.wait_until_succeeds(fetch(80), timeout=40)
        assert api("GET", "status")[0]["running"] == before

    with subtest("reboot"):
        firewall.shutdown()
        firewall.start()
        client.wait_until_succeeds(fetch(80), timeout=90)
        client.fail(fetch(81))
        client.wait_until_succeeds("dig +short +time=2 www.example.com @10.1.0.1 | grep 198.51.100.2", timeout=30)
        assert firewall.succeed("systemctl --failed --no-legend").strip() == ""
  '';
}
