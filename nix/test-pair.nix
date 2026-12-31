# Two firewalls take over from each other while a client keeps its connection
# and its address.
#
#   client (DHCP) --- eth1 [fw1, fw2] eth2 --- 198.51.100.2 server
#                 eth3: link between them, eth4: management
{ common }:
{ lib, pkgs, ... }:
let
  # Sends a line each time it gets one, and tells how often on the same connection.
  talk = ''
    import socket, sys, time
    s = socket.create_connection(("198.51.100.2", 7), 5)
    s.settimeout(20)
    for n in range(100000):
        s.sendall(b"x\n")
        if s.recv(10) != b"x\n":
            sys.exit("closed")
        with open("/tmp/talked", "w") as f:
            f.write(str(n))
        time.sleep(0.2)
  '';
in
{
  name = "pair";

  nodes = {
    fw1 = common.firewall [ 1 2 3 4 ];
    fw2 = common.firewall [ 1 2 3 4 ];
    client = { pkgs, ... }: {
      virtualisation.vlans = [ 1 ];
      virtualisation.memorySize = 512;
      networking.useNetworkd = true;
      networking.useDHCP = false;
      networking.interfaces = lib.mkForce { };
      networking.firewall.enable = false;
      systemd.network.networks."01-lan" = {
        matchConfig.Name = "eth1";
        networkConfig.DHCP = "ipv4";
      };
      services.resolved.enable = false;
      networking.resolvconf.enable = false;
      environment.etc."talk.py".text = talk;
      environment.systemPackages = [ pkgs.python3 pkgs.dnsutils ];
    };
    server = { pkgs, ... }: {
      imports = [ common.acme ];
      virtualisation.vlans = [ 2 4 ];
      virtualisation.memorySize = 512;
      networking.interfaces = lib.mkForce {
        eth1.ipv4.addresses = [{ address = "198.51.100.2"; prefixLength = 24; }];
        eth2.ipv4.addresses = [{ address = "10.9.0.254"; prefixLength = 24; }];
      };
      networking.firewall.enable = false;
      environment.systemPackages = [ pkgs.wireguard-tools pkgs.openssl ];
      services.caddy = { enable = true; virtualHosts."http://:8080".extraConfig = "respond hello"; virtualHosts."http://:8081".extraConfig = "respond 203.0.113.50"; };
      # Management addresses by DHCP, as after an installation.
      systemd.services.management = {
        wantedBy = [ "multi-user.target" ];
        after = [ "network.target" ];
        serviceConfig = { Restart = "always"; ExecStart = "${pkgs.dnsmasq}/bin/dnsmasq -k -p 0 -i eth2 --bind-interfaces --dhcp-range=10.9.0.10,10.9.0.50 --dhcp-option=3 --dhcp-leasefile=/tmp/leases"; };
      };
      services.frr.ospfd.enable = true;
      services.frr.config = ''
        interface eth1
         ip ospf area 0
         ip ospf dead-interval 4
         ip ospf hello-interval 1
        router ospf
         ospf router-id 198.51.100.2
         redistribute kernel
      '';
      systemd.services.echo = {
        wantedBy = [ "multi-user.target" ];
        serviceConfig.ExecStart = "${pkgs.socat}/bin/socat TCP-LISTEN:7,fork,reuseaddr EXEC:cat";
      };
    };
  };

  testScript = common.script + ''
    import time

    ANY = ["any"]


    def ask(machine, method, path, body=None):
        return api(method, path, body, machine=machine)[0]


    def state(machine):
        return ask(machine, "GET", "ha")


    def wait_active(machine, timeout=30):
        machine.wait_until_succeeds("ip -4 addr show eth1 | grep -F 10.1.0.1/24 && grep 20 /run/phoenix/ha/active", timeout=timeout)


    def wait_standby(machine, timeout=30):
        machine.wait_until_fails("ip -4 addr show eth1 | grep -F 10.1.0.1/24", timeout=timeout)


    def wait_seen(machine, test, timeout=30):
        """Waits for what a firewall says about its pair."""
        for _ in range(timeout):
            s = state(machine)
            if test(s):
                return s
            time.sleep(1)
        raise Exception(f"still {s}")


    def talked():
        return int(client.succeed("cat /tmp/talked"))


    def still_talks(what):
        """The same connection goes on."""
        before = talked()
        time.sleep(1)
        for _ in range(20):
            if talked() > before + 2:
                break
            time.sleep(1)
        else:
            for m in [fw1, fw2]:
                print(m.succeed("conntrack -L -p tcp --dport 7; ip -4 -br addr; journalctl -b -u phoenix-conntrackd -n 20 --no-pager"))
            raise Exception(f"the connection hangs: {what}")
        client.succeed("systemctl is-active talk")
        # The peer finds whichever is active, with the same key.
        client.wait_until_succeeds("ping -c1 -W1 10.8.0.2", timeout=30)
        # So does the router next to it, whose networks the active one learns.
        client.wait_until_succeeds("ping -c1 -W1 10.60.0.1", timeout=40)
        for m in [fw1, fw2]:
            if m.booted:
                # Up on the active one, and only there.
                m.wait_until_succeeds("test $(ip -4 addr show wg0 | grep -c 10.8.0.1/24) = $(grep -c 20 /run/phoenix/ha/active)", timeout=5)


    def wait_copied(machine):
        """The standby firewall knows the connection."""
        for _ in range(15):
            entries = machine.succeed("conntrackd -C /run/phoenix/conntrackd.conf -e | grep 'dport=7 ' || true")
            if "ESTABLISHED" in entries:
                return
            time.sleep(1)
        raise Exception(f"not copied: {entries}")


    def refused(machine, method, path, body, words):
        out = machine.succeed(
            f"curl -sSk -b /tmp/jar -X {method} -H 'Content-Type: application/json' -d '{json.dumps(body)}' https://127.0.0.1/api/v1/{path}"
        )
        assert words in out, out


    def shown():
        """Which certificate the site has now."""
        out = server.wait_until_succeeds(
            "openssl s_client -connect 198.51.100.1:443 -servername www.example.com < /dev/null 2>/dev/null | openssl x509 -noout -serial -issuer", timeout=60
        )
        assert "Pebble" in out, out
        assert server.succeed("curl -sk --resolve www.example.com:443:198.51.100.1 https://www.example.com/") == "hello"
        return out


    start_all()
    server.wait_for_unit("echo.service")
    server.succeed("ip addr add 10.60.0.1/32 dev lo; ip route add blackhole 10.60.0.0/24")
    server.succeed("umask 077; wg genkey > /tmp/key; wg pubkey < /tmp/key > /tmp/pub")
    server_key = server.succeed("cat /tmp/pub").strip()
    password = first_login(fw1)
    first_login(fw2)

    def pair(c):
        c["hostname"] = "fw1"
        c["ha"] = {"link": "eth3", "second_hostname": "fw2"}
        c["zones"] = [{"id": "lan", "name": "LAN"}, {"id": "wan", "name": "WAN"}]
        c["interfaces"] += [
            {"name": "eth1", "zone": "lan", "mode": "static", "address": "10.1.0.1/24", "allow": ["ping", "dns", "dhcp"]},
            {"name": "eth2", "zone": "wan", "mode": "static", "address": "198.51.100.1/24"},
            {"name": "eth3", "mode": "static", "address": "169.254.7.1/30", "second_address": "169.254.7.2/30"},
            {"name": "eth4", "mode": "dhcp", "allow": ["https"]},
        ]
        c["zones"].append({"id": "vpn", "name": "VPN"})
        c["tunnels"] = [{"name": "wg0", "zone": "vpn", "address": "10.8.0.1/24", "port": 51820}]
        c["ospf_interfaces"] = [{"interface": "eth2", "area": "0.0.0.0", "dead_seconds": 4}]
        c["peers"] = [{"id": "server", "name": "Server", "tunnel": "wg0", "public_key": server_key, "networks": ["10.8.0.2/32"]}]
        c["addresses"] = [{"id": "feed", "name": "Feed", "type": "list", "value": "http://198.51.100.2:8081/feed"}]
        c["routes"] = [{"destination": "203.0.113.0/24", "gateway": "198.51.100.254"}]
        c["dhcp"] = [{"interface": "eth1", "ranges": ["10.1.0.100-10.1.0.150"], "domain": "lan.example.com", "register_names": True}]
        c["policy"] = [{"id": "all", "name": "All", "from": ["lan"], "to": ["wan", "vpn"], "source": ANY, "destination": ANY, "services": ANY, "action": "allow", "log": True}]
        c["proxy"] = {"interfaces": ["eth2"], "acme_server": "https://198.51.100.2:14000/dir", "acme_ca": open("${common.acmeCertificate pkgs}/acme.pem").read()}
        c["sites"] = [{"id": "www", "name": "WWW", "hosts": ["www.example.com"], "servers": ["http://198.51.100.2:8080"], "certificate": "acme"}]
        c["nat"] = [{"id": "out", "name": "Out", "from": ["lan"], "to": ["wan"], "source": ANY, "destination": ANY, "services": ANY, "snat": "interface"}]

    with subtest("the first one works alone"):
        commit(pair, machine=fw1)
        wait_active(fw1)
        client.wait_until_succeeds("ip -4 addr show eth1 | grep -E 'inet 10.1.0.1[0-5][0-9]/'", timeout=60)
        client.succeed("ping -c1 -W2 10.1.0.1")
        key = ask(fw1, "GET", "vpn")["public_key"]
        server.succeed(
            f"ip link add wg0 type wireguard && wg set wg0 private-key /tmp/key peer {key} endpoint 198.51.100.1:51820 "
            "persistent-keepalive 2 allowed-ips 10.8.0.0/24,10.1.0.0/24 && ip addr add 10.8.0.2/24 dev wg0 && "
            "ip link set wg0 up && ip route add 10.1.0.0/24 dev wg0"
        )
        client.wait_until_succeeds("ping -c1 -W1 10.8.0.2", timeout=30)
        fw1.succeed("ip route | grep '203.0.113.0/24 via 198.51.100.254 dev eth2'")

    with subtest("the second one joins"):
        def reachable(c):
            c["interfaces"].append({"name": "eth4", "mode": "dhcp", "allow": ["https"]})

        commit(reachable, machine=fw2)
        code = ask(fw1, "POST", "ha/code", {})["code"]
        there = fw1.wait_until_succeeds("ip -4 -o addr show eth4 | grep -o '10.9.0.[0-9]*/24'", timeout=30).split("/")[0]
        fw2.wait_until_succeeds(f"curl -sk https://{there}/", timeout=30)
        ask(fw2, "POST", "ha/join", {"address": there, "code": code})
        # The accounts are those of the first one now.
        fw2.fail("curl -sSkf -b /tmp/jar https://127.0.0.1/api/v1/me")
        ask(fw2, "POST", "login", {"user": "admin", "password": password})
        s = wait_seen(fw2, lambda s: s["peer"] and s["peer"]["on_link"])
        assert s["report"]["hostname"] == "fw2" and not s["report"]["active"] and s["peer"]["active"], s
        wait_seen(fw1, lambda s: s["peer"] and s["peer"]["hostname"] == "fw2")
        assert fw2.succeed("hostname").strip() == "fw2"
        wait_standby(fw2)
        time.sleep(5)
        wait_standby(fw2)
        wait_active(fw1)
        refused(fw2, "POST", "commit", {}, "make changes on fw1")
        fw2.fail("systemctl is-active phoenix-kea")

    with subtest("changes arrive"):
        def rename(c):
            c["policy"][0]["name"] = "Everything"

        n = commit(rename, machine=fw1)
        ask(fw1, "PUT", "admins/eve", {"role": "readonly", "password": "a long enough password"})
        wait_seen(fw2, lambda s: s["report"]["version"][0] == n)
        fw2.wait_until_succeeds("grep Everything /var/lib/phoenix/versions/*.json", timeout=5)
        assert [a["name"] for a in ask(fw2, "GET", "admins")] == ["admin", "eve"]
        fw2.wait_until_succeeds("grep 10.1.0.1 /var/lib/kea/dhcp4.leases", timeout=10)
        assert ask(fw1, "GET", "leases") == ask(fw2, "GET", "leases")
        assert ask(fw2, "GET", "vpn")["public_key"] == key
        certificate = shown()
        ask(fw1, "POST", "blocked", {"address": "203.0.113.9", "hours": 1, "reason": "test"})
        fw2.wait_until_succeeds("nft list set ip phoenix blocked | grep 203.0.113.9", timeout=5)
        assert ask(fw1, "GET", "blocked") == ask(fw2, "GET", "blocked") != []
        refused(fw2, "DELETE", "blocked/203.0.113.9", None, "standby")
        fw2.wait_until_succeeds("nft list set ip phoenix dyn_feed | grep 203.0.113.50", timeout=20)
        assert ask(fw1, "GET", "lists") == ask(fw2, "GET", "lists") and ask(fw2, "GET", "lists")[0]["entries"] == 1
        fw2.fail("systemctl is-active phoenix-traefik")
        serial = "sha256sum < /var/lib/phoenix-traefik/acme.json"
        fw2.wait_until_succeeds(f"test \"$({serial})\" = '{fw1.succeed(serial).strip()}'", timeout=10)
        # Would leave two active ones.
        config, tag = api("GET", "candidate", machine=fw1)
        config["ha"] = {}
        api("PUT", "candidate", config, tag, machine=fw1)
        refused(fw1, "POST", "commit", {}, "shut the other firewall down")
        ask(fw1, "DELETE", "candidate")

    address = client.succeed("ip -4 -o addr show eth1").split("inet ")[1].split("/")[0]
    client.succeed("systemd-run --unit talk python3 /etc/talk.py")
    client.wait_until_succeeds("test -s /tmp/talked", timeout=10)
    still_talks("before anything failed")
    wait_copied(fw2)

    with subtest("suspended on purpose"):
        ask(fw1, "POST", "ha/suspend", {"suspended": True})
        wait_active(fw2)
        wait_standby(fw1)
        still_talks("suspended")
        assert shown() == certificate, "it was copied, not made again"
        fw1.fail("systemctl is-active phoenix-traefik")
        ask(fw1, "POST", "ha/suspend", {"suspended": False})
        time.sleep(5)
        wait_active(fw2, timeout=1)
        wait_seen(fw2, lambda s: s["report"]["active"] and not s["peer"]["active"])
        # Changes work here now, and arrive there.
        ask(fw2, "DELETE", "blocked/203.0.113.9")
        fw1.wait_until_fails("nft list set ip phoenix blocked | grep 203.0.113.9", timeout=5)
        assert ask(fw1, "GET", "blocked") == []
        def back(c):
            c["policy"][0]["name"] = "Changed on the second"

        n = commit(back, machine=fw2)
        wait_seen(fw1, lambda s: s["report"]["version"][0] == n)
        still_talks("commit on the second")
        fw2.succeed("systemctl is-active phoenix-kea")

    with subtest("crash of the active one"):
        wait_copied(fw1)
        start = time.monotonic()
        fw2.crash()
        wait_active(fw1)
        print(f"took over after {time.monotonic() - start:.1f} s")
        still_talks("crash")
        assert shown() == certificate
        fw1.wait_until_succeeds("systemctl is-active phoenix-kea", timeout=10)
        # The client gets the same address from the other one.
        client.succeed("networkctl renew eth1; networkctl reconfigure eth1")
        client.wait_until_succeeds(f"ip -4 addr show eth1 | grep -F {address}/", timeout=30)
        assert client.wait_until_succeeds("dig +short +time=2 client.lan.example.com @10.1.0.1", timeout=30).strip() == address

    with subtest("the crashed one returns with an old configuration"):
        def newer(c):
            c["policy"][0]["name"] = "Changed meanwhile"

        n = commit(newer, machine=fw1)
        fw2.start()
        first = fw2.wait_until_succeeds("curl -sSk https://127.0.0.1/", timeout=120)
        ask(fw2, "POST", "login", {"user": "admin", "password": password})
        wait_seen(fw2, lambda s: s["report"]["version"] and s["report"]["version"][0] == n)
        time.sleep(5)
        wait_active(fw1, timeout=1)
        wait_standby(fw2, timeout=1)
        assert fw2.succeed("systemctl --failed --no-legend").strip() == ""
        still_talks("the other one returned")

    with subtest("a dead network"):
        wait_copied(fw2)
        fw1.succeed("ip link set eth2 down")
        wait_active(fw2)
        wait_standby(fw1)
        still_talks("dead network")
        fw1.succeed("ip link set eth2 up")

    with subtest("a silent link does not make both active"):
        # fw1 is on standby and would take over.
        fw1.succeed("ip link set eth3 down")
        wait_seen(fw1, lambda s: s["peer"] and not s["peer"]["on_link"])
        time.sleep(8)
        wait_standby(fw1, timeout=1)
        wait_active(fw2, timeout=1)
        still_talks("silent link")
        fw1.succeed("ip link set eth3 up; networkctl reconfigure eth3")
        wait_seen(fw1, lambda s: s["peer"]["on_link"])
        time.sleep(5)
        wait_active(fw2, timeout=1)
        wait_standby(fw1, timeout=1)

    with subtest("nothing is left to complain about"):
        for m in [fw1, fw2]:
            m.wait_until_succeeds("curl -sSkf -b /tmp/jar https://127.0.0.1/api/v1/status | grep '\"alerts\":0'", timeout=60)
        actions = [e["action"] for e in ask(fw1, "GET", "audit")]
        assert "became active" in actions and "configuration copied" in actions, actions
  '';
}
