# Attackers are found and dropped, the web application firewall refuses bad
# requests, and limits hold.
#
#   server 10.1.0.2 --- eth1 [firewall] eth2 --- 198.51.100.2, .3 and .4 client
{ common }:
{ lib, ... }:
let
  host = vlan: addresses: {
    virtualisation.vlans = [ vlan ];
    networking.interfaces = lib.mkForce {
      eth1.ipv4.addresses = map (address: { inherit address; prefixLength = 24; }) addresses;
    };
    networking.useDHCP = false;
    networking.firewall.enable = false;
  };
in
{
  name = "guard";

  nodes = {
    firewall = {
      imports = [ (common.firewall [ 1 2 ]) ];
      virtualisation.memorySize = 2048;
    };
    server = { pkgs, ... }: {
      imports = [ (host 1 [ "10.1.0.2" "10.1.0.3" ]) ];
      networking.defaultGateway = "10.1.0.1";
      systemd.services.big = {
        wantedBy = [ "multi-user.target" ];
        script = "mkdir -p /srv; head -c 200000000 /dev/zero > /srv/big; exec ${pkgs.python3}/bin/python3 -m http.server 9000 -d /srv";
      };
      services.caddy = {
        enable = true;
        virtualHosts."http://:8080".extraConfig = ''
          @known path / /upload
          handle @known {
            respond "hello"
          }
          respond "no" 404
        '';
      };
    };
    client = { pkgs, ... }: {
      imports = [ (host 2 [ "198.51.100.2" "198.51.100.3" "198.51.100.4" ]) ];
      networking.hosts."198.51.100.1" = [ "www.example.com" "safe.example.com" ];
      environment.systemPackages = [ pkgs.python3 ];
    };
  };

  testScript = common.script + ''
    import time

    ANY = ["any"]


    def get(url, source=2, *more):
        """The status of the answer, or 0."""
        return int(client.execute(f"curl -s -o /dev/null --max-time 5 -w '%{{http_code}}' --interface 198.51.100.{source} {' '.join(more)} {url}")[1])


    def reaches(source):
        return client.execute(f"ping -c1 -W1 -I 198.51.100.{source} 198.51.100.1")[0] == 0


    def wait(test, what, seconds=40):
        for _ in range(seconds):
            if test():
                return
            time.sleep(1)
        print(firewall.succeed("journalctl -u phoenix-crowdsec -u phoenixd --no-pager | tail -60; nft list table ip phoenix | head -60"))
        raise Exception(f"not in time: {what}")


    def scan(source, name="www"):
        client.succeed(f"for i in $(seq 40); do curl -s -o /dev/null --max-time 1 --interface 198.51.100.{source} http://{name}.example.com/x$i || true; done")


    def blocked():
        return {d["address"]: d for d in api("GET", "blocked")[0]}


    def dropped():
        return [a for a, d in blocked().items() if d["blocked"]]


    start_all()
    password = first_login()
    for m in [client, server]:
        m.wait_for_unit("multi-user.target")

    def network(c):
        c["zones"] = [{"id": z, "name": z.upper()} for z in ["lan", "wan"]]
        c["interfaces"] += [
            {"name": "eth1", "zone": "lan", "mode": "static", "address": "10.1.0.1/24", "allow": ["https", "ping"]},
            {"name": "eth2", "zone": "wan", "mode": "static", "address": "198.51.100.1/24", "allow": ["ping"]},
        ]
        c["addresses"] = [{"id": "office", "name": "Office", "type": "network", "value": "198.51.100.4"}]
        c["proxy"] = {"interfaces": ["eth2"]}
        c["sites"] = [{"id": n, "name": n, "hosts": [f"{n}.example.com"], "servers": ["http://10.1.0.2:8080"], "certificate": "http"} for n in ["www", "safe"]]
    commit(network)
    wait(lambda: get("http://www.example.com/") == 200, "the site")

    with subtest("off, nobody is blocked"):
        firewall.fail("systemctl is-active phoenix-crowdsec")
        assert api("GET", "blocked")[0] == []

    with subtest("a scanner is blocked everywhere"):
        def on(c):
            c["protection"] = {"block_attackers": True, "block_hours": 2, "never_block": ["office"]}
        commit(on)
        firewall.wait_for_open_port(8095, addr="127.0.0.1")
        time.sleep(8)
        scan(3)
        wait(lambda: not reaches(3), "the scanner is out")
        assert reaches(2) and get("http://www.example.com/") == 200, "others are not"
        d = blocked()["198.51.100.3"]
        now = int(firewall.succeed("date +%s"))
        assert d["blocked"] and d["source"] == "sites" and "http-" in d["reason"] and 7000 < d["until"] - now <= 7200, d

    with subtest("spared addresses are not dropped"):
        scan(4)
        wait(lambda: "198.51.100.4" in blocked(), "it is found")
        time.sleep(6)
        assert reaches(4) and not blocked()["198.51.100.4"]["blocked"]

    with subtest("a commit and a restart keep it, an administrator ends it"):
        def rename(c):
            c["hostname"] = "other"
        commit(rename)
        assert not reaches(3)
        firewall.succeed("systemctl restart phoenixd")
        firewall.wait_for_open_port(443)
        assert not reaches(3)
        api("POST", "login", {"user": "admin", "password": password})
        api("DELETE", "blocked/198.51.100.3")
        wait(lambda: reaches(3), "it is let in again", 10)
        api("POST", "blocked", {"address": "198.51.100.3/32", "hours": 1, "reason": "I know why"})
        wait(lambda: not reaches(3), "blocked by hand", 10)
        assert blocked()["198.51.100.3"]["source"] == "administrator" and blocked()["198.51.100.3"]["reason"] == "I know why"
        api("DELETE", "blocked/198.51.100.3")
        wait(lambda: reaches(3), "let in again", 10)
        # CrowdSec forgot it too.
        time.sleep(7)
        assert reaches(3) and "198.51.100.3" not in blocked()
        firewall.succeed("nft list counter ip phoenix blocked | grep -E 'packets [1-9]'")

    with subtest("the web application firewall"):
        assert get("http://www.example.com/.env") == 404
        def waf(c):
            c["protection"]["block_attackers"] = False
            c["sites"][0]["waf"] = True
        commit(waf)
        wait(lambda: get("http://www.example.com/.env", 4) == 403, "it refuses")
        wait(lambda: get("http://www.example.com/") == 200, "it answers")
        assert get("http://www.example.com/.git/config", 4) == 403
        assert get("http://safe.example.com/.env", 4) == 404, "only where it is on"
        assert get("http://www.example.com/upload", 4, "-d 'a=1&b=hello'") == 200
        # Refusing requests does not block who sent them.
        for path in [".env", ".git/config", ".env", ".env"]:
            get(f"http://www.example.com/{path}", 2)
        time.sleep(7)
        assert reaches(2) and "198.51.100.2" not in blocked(), blocked()
        client.succeed("head -c 5000000 /dev/zero > /tmp/some; head -c 12000000 /dev/zero > /tmp/much")
        assert get("http://www.example.com/upload", 4, "--data-binary @/tmp/some") == 200
        assert get("http://www.example.com/upload", 4, "--data-binary @/tmp/much") >= 400
        def time_100(name):
            client.succeed(f"for i in $(seq 100); do echo http://{name}.example.com/; done > /tmp/urls")
            begin = time.time()
            client.succeed("xargs -n 1 curl -sf -o /dev/null --interface 198.51.100.4 < /tmp/urls")
            return time.time() - begin
        print(f"took over 100 requests: {time_100('www'):.1f} s with the web application firewall, {time_100('safe'):.1f} s without")
        firewall.succeed("systemctl stop phoenix-crowdsec")
        assert get("http://www.example.com/", 4) == 503, "nobody looked, so it is refused"
        assert get("http://safe.example.com/", 4) == 200

    with subtest("a block ends a running session"):
        def allow(c):
            c["services"] = [{"id": "big", "name": "Big", "protocol": "tcp", "ports": "9000"}]
            c["policy"] = [
                {"id": "big", "name": "Big", "from": ["wan"], "to": ["lan"], "source": ANY, "destination": ANY, "services": ["big"], "action": "allow", "log": True},
                {"id": "no", "name": "No", "from": ["wan"], "to": ["lan"], "source": ANY, "destination": ANY, "services": ANY, "action": "deny"},
            ]
        commit(allow)
        client.succeed("ip route add 10.1.0.0/24 via 198.51.100.1")
        # What curl writes says little: it may still read what came before.
        arrived = lambda: int(client.succeed("cat /sys/class/net/eth1/statistics/rx_bytes"))
        for _ in range(5):
            client.execute("curl -s --limit-rate 2M --interface 198.51.100.3 -o /tmp/big http://10.1.0.2:9000/big >&2 &")
            start = arrived()
            wait(lambda: arrived() - start > 5000000, "it is downloading")
            api("POST", "blocked", {"address": "198.51.100.2/31", "hours": 1, "reason": "both"})
            time.sleep(4)
            before = arrived()
            time.sleep(4)
            more = arrived() - before
            print(f"{more} bytes arrived after the block")
            assert more < 50000, more
            assert not reaches(3) and not reaches(2)
            client.succeed("pkill curl")
            api("DELETE", "blocked/198.51.100.2%2F31")
            wait(lambda: reaches(3), "let in again", 10)

    with subtest("port scans"):
        client.succeed("""cat > /tmp/ports.py <<'EOF'
    import socket, sys
    for port in range(100, 100 + int(sys.argv[3])):
        s = socket.socket()
        s.settimeout(0.05)
        s.bind((sys.argv[1], 0))
        s.connect_ex((sys.argv[2], port))
        s.close()
    EOF""")
        ports = lambda source, to, count: client.succeed(f"python3 /tmp/ports.py 198.51.100.{source} {to} {count}")
        ports(3, "198.51.100.1", 60)
        time.sleep(7)
        assert reaches(3) and dropped() == [], "off"
        def scans(c):
            c["protection"]["block_scans"] = True
        commit(scans)
        ports(3, "198.51.100.1", 15)
        for _ in range(60):
            get("http://10.1.0.2:81/", 3, "--max-time 0.05")
        time.sleep(7)
        assert reaches(3), "a few ports are no scan, however often"
        ports(3, "198.51.100.1", 60)
        wait(lambda: not reaches(3), "found at the firewall itself", 10)
        assert blocked()["198.51.100.3"]["source"] == "scan"
        ports(2, "10.1.0.2", 60)
        wait(lambda: not reaches(2), "found behind it", 10)
        ports(4, "198.51.100.1", 60)
        time.sleep(7)
        assert reaches(4), "spared"
        for n in [2, 3]:
            api("DELETE", f"blocked/198.51.100.{n}")
            wait(lambda: reaches(n), "let in again", 10)
        time.sleep(7)
        assert dropped() == []
        assert any(e["action"] == "address blocked" for e in api("GET", "audit")[0])

    with subtest("failed logins"):
        def logins(c):
            c["protection"]["block_scans"] = False
            c["protection"]["block_logins"] = True
        commit(logins)
        def guess(count):
            server.succeed(f"for i in $(seq {count}); do curl -sk -o /dev/null --max-time 5 --interface 10.1.0.3 -H 'Content-Type: application/json' -d '{{\"user\": \"admin\", \"password\": \"wrong\"}}' https://10.1.0.1/api/v1/login || true; done")
        guess(15)
        time.sleep(3)
        assert dropped() == []
        guess(5)
        assert blocked()["10.1.0.3"]["source"] == "login"
        wait(lambda: server.execute("ping -c1 -W1 -I 10.1.0.3 10.1.0.1")[0] != 0, "it is out", 10)
        server.succeed("ping -c1 -W1 -I 10.1.0.2 10.1.0.1")
        for _ in range(25):
            firewall.execute("curl -sk -H 'Content-Type: application/json' -d '{\"user\": \"nobody\", \"password\": \"wrong\"}' https://127.0.0.1/api/v1/login")
        assert not blocked()["127.0.0.1"]["blocked"]
        api("DELETE", "blocked/10.1.0.3")

    with subtest("limits for each source"):
        def limits(c):
            c["sites"][0]["waf"] = False
            c["protection"] = {"never_block": ["office"], "open_sessions": 10, "new_sessions_per_second": 1000}
        commit(limits)
        firewall.fail("systemctl is-active phoenix-crowdsec")
        hold = """
    import socket, sys
    held = []
    for n in range(30):
        s = socket.socket()
        s.settimeout(0.3)
        s.bind((sys.argv[1], 0))
        try:
            s.connect(("198.51.100.1", 80))
            held.append(s)
        except OSError:
            pass
    print(len(held))
    """
        client.succeed("cat > /tmp/hold.py <<'EOF'\n" + hold + "\nEOF")
        def held(source):
            return int(client.succeed(f"python3 /tmp/hold.py 198.51.100.{source}"))
        n = held(3)
        assert 5 <= n <= 10, n
        assert held(4) == 30, "spared"
        def rate(c):
            c["protection"]["new_sessions_per_second"] = 5
            del c["protection"]["open_sessions"]
        commit(rate)
        n = held(2)
        assert 8 <= n < 30, n
        time.sleep(3)
        assert get("http://www.example.com/") == 200, "only for a moment"
        firewall.succeed("curl -skf -b /tmp/jar https://127.0.0.1/api/v1/metrics | grep -E 'limited_packets_total [1-9]'")
  '';
}
