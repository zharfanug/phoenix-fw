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
    server = {
      imports = [ (host 1 [ "10.1.0.2" ]) ];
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
        return {d["address"]: d for d in api("GET", "blocked")[0]["list"]}


    start_all()
    password = first_login()
    for m in [client, server]:
        m.wait_for_unit("multi-user.target")

    def network(c):
        c["zones"] = [{"id": z, "name": z.upper()} for z in ["lan", "wan"]]
        c["interfaces"] += [
            {"name": "eth1", "zone": "lan", "mode": "static", "address": "10.1.0.1/24"},
            {"name": "eth2", "zone": "wan", "mode": "static", "address": "198.51.100.1/24", "allow": ["ping"]},
        ]
        c["addresses"] = [{"id": "office", "name": "Office", "type": "network", "value": "198.51.100.4"}]
        c["proxy"] = {"interfaces": ["eth2"]}
        c["sites"] = [{"id": n, "name": n, "hosts": [f"{n}.example.com"], "servers": ["http://10.1.0.2:8080"], "certificate": "http"} for n in ["www", "safe"]]
    commit(network)
    wait(lambda: get("http://www.example.com/") == 200, "the site")

    with subtest("off, nobody is blocked"):
        firewall.fail("systemctl is-active phoenix-crowdsec")
        assert api("GET", "blocked")[0] == {"on": False, "list": []}

    with subtest("a scanner is blocked everywhere"):
        def on(c):
            c["protection"] = {"block_attackers": True, "block_hours": 2, "never_block": ["office"]}
        commit(on)
        wait(lambda: firewall.execute("curl -skf -b /tmp/jar https://127.0.0.1/api/v1/blocked")[0] == 0, "CrowdSec runs")
        time.sleep(5)
        scan(3)
        wait(lambda: not reaches(3), "the scanner is out")
        assert reaches(2) and get("http://www.example.com/") == 200, "others are not"
        d = blocked()["198.51.100.3"]
        assert d["blocked"] and not d["manual"] and "http-" in d["reason"] and d["remaining"].startswith("1h5"), d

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
        assert blocked()["198.51.100.3"]["manual"] and blocked()["198.51.100.3"]["reason"] == "I know why"
        api("DELETE", "blocked/198.51.100.3")
        wait(lambda: reaches(3), "let in again", 10)
        firewall.succeed("nft list counter ip phoenix blocked | grep -E 'packets [1-9]'")

    with subtest("the web application firewall"):
        assert get("http://www.example.com/.env") == 404
        def waf(c):
            c["protection"]["block_attackers"] = False
            c["sites"][0]["waf"] = True
        commit(waf)
        wait(lambda: get("http://www.example.com/") == 200, "it answers")
        assert get("http://www.example.com/.env", 4) == 403
        assert get("http://www.example.com/.git/config", 4) == 403
        assert get("http://safe.example.com/.env", 4) == 404, "only where it is on"
        assert get("http://www.example.com/upload", 4, "-d 'a=1&b=hello'") == 200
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
