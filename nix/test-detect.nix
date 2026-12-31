# Attacks in the traffic are found, also in sessions on the fast path, and
# whoever sends them can be blocked.
#
#   client 10.1.0.2 --- eth1 [firewall] eth2 --- 198.51.100.2 and .3 server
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
  name = "detect";

  nodes = {
    firewall = {
      imports = [ (common.firewall [ 1 2 ]) ];
      virtualisation.memorySize = 2048;
    };
    client = {
      imports = [ (host 1 [ "10.1.0.2" ]) ];
      networking.defaultGateway = "10.1.0.1";
    };
    server = { pkgs, ... }: {
      imports = [ (host 2 [ "198.51.100.2" "198.51.100.3" ]) ];
      services.caddy = { enable = true; virtualHosts."http://".extraConfig = "root * /srv\nfile_server"; };
      systemd.tmpfiles.rules = [ "d /srv 0755 root root -" ];
      environment.systemPackages = [ pkgs.gnutar pkgs.gzip ];
    };
  };

  testScript = common.script + ''
    import time

    ANY = ["any"]


    def rule(number, content, severity, confidence="High", where="http.response_body"):
        return (
            f'alert http any any -> any any (msg:"TEST {content}"; flow:established; {where}; content:"{content}"; classtype:trojan-activity; '
            f"sid:{number}; rev:1; metadata:confidence {confidence}, signature_severity {severity};)"
        )


    def publish(*rules):
        text = "\n".join(rules)
        server.succeed(f"mkdir -p /tmp/r/rules; cat > /tmp/r/rules/test.rules <<'EOF'\n{text}\nEOF\ntar -czf /srv/rules.tar.gz -C /tmp/r rules")


    def fetch(path, address="198.51.100.2"):
        return client.execute(f"curl -sf --max-time 10 -o /tmp/got http://{address}/{path} && wc -c < /tmp/got")


    def threats(query=""):
        return api("GET", f"threats{query}")[0]


    def wait(test, what, seconds=30):
        for _ in range(seconds):
            if test():
                return
            time.sleep(1)
        print(firewall.succeed("journalctl -u phoenix-suricata -u phoenixd --no-pager | tail -40; tail -c 3000 /var/log/phoenix-suricata/eve.json; head -c 1000 /var/lib/phoenix-suricata/detection.rules"))
        raise Exception(f"not in time: {what}")


    def ready(rules):
        """Suricata has started with so many rules."""
        wait(lambda: api("GET", "detection")[0]["rules"] == rules, f"{rules} rules")
        time.sleep(2)
        firewall.wait_until_succeeds("systemctl is-active phoenix-suricata", timeout=20)
        time.sleep(6)


    start_all()
    first_login()
    for m in [client, server]:
        m.wait_for_unit("multi-user.target")
    server.succeed("head -c 300000 /dev/urandom | base64 > /srv/late; echo evil-late >> /srv/late; head -c 3000000 /dev/urandom | base64 >> /srv/late")
    server.succeed("echo evil-early > /srv/early; echo evil-info > /srv/info; echo good > /srv/good")
    publish(rule(3000001, "evil-late", "Major"), rule(3000002, "evil-info", "Informational"), rule(3000003, "evil-early", "Critical"), "alert broken (")

    def network(c):
        c["zones"] = [{"id": z, "name": z.upper()} for z in ["lan", "wan"]]
        c["interfaces"] += [
            {"name": "eth1", "zone": "lan", "mode": "static", "address": "10.1.0.1/24", "allow": ["ping"]},
            {"name": "eth2", "zone": "wan", "mode": "static", "address": "198.51.100.1/24"},
        ]
        # What leads to a gateway is outside. Nothing answers there.
        c["routes"] = [{"destination": "0.0.0.0/0", "gateway": "198.51.100.254"}]
        c["policy"] = [{"id": "all", "name": "All", "from": ["lan"], "to": ["wan"], "source": ANY, "destination": ANY, "services": ANY, "action": "allow"}]
        c["nat"] = [{"id": "out", "name": "Out", "from": ["lan"], "to": ["wan"], "source": ANY, "destination": ANY, "services": ANY, "snat": "interface"}]
    commit(network)
    client.wait_until_succeeds("curl -sf http://198.51.100.2/good", timeout=30)

    with subtest("off"):
        firewall.fail("systemctl is-active phoenix-suricata")
        assert api("GET", "detection")[0]["on"] is False and threats() == []

    with subtest("serious ones are found"):
        def on(c):
            c["detection"] = {"zones": ["lan"], "source": "http://198.51.100.2/rules.tar.gz"}
        commit(on)
        ready(2)
        assert fetch("early")[0] == 0 and fetch("info")[0] == 0 and fetch("good")[0] == 0
        wait(lambda: len(threats()) == 1, "one alert")
        t = threats()[0]
        print(t)
        assert t["name"] == "TEST evil-early" and t["serious"] and t["zone"] == "LAN" and t["about"] == "198.51.100.2/early", t
        assert {t["source"], t["destination"]} == {"10.1.0.2", "198.51.100.2"}, t
        status, size = fetch("late")
        assert status == 0 and int(size) > 4000000
        wait(lambda: len(threats("?rule=3000001")) == 1, "found in the middle of a large answer")
        time.sleep(3)
        assert api("GET", "blocked")[0] == [], "it only tells"

    with subtest("all rules, but not the ignored ones"):
        def every(c):
            c["detection"] |= {"all_rules": True, "ignore": ["3000003"]}
        commit(every)
        ready(4)
        before = len(threats())
        fetch("early")
        fetch("info")
        wait(lambda: len(threats("?rule=evil-info")) == 1, "the informing one")
        time.sleep(3)
        assert len(threats()) == before + 1 and len(threats("?serious=false")) == 1, threats()

    with subtest("a failure keeps the rules"):
        server.succeed("echo nothing > /srv/rules.tar.gz")
        api("POST", "detection/fetch", {})
        d = api("GET", "detection")[0]
        assert d["rules"] == 4 and "tar.gz" in d["error"], d
        publish(rule(3000001, "evil-late", "Major"), rule(3000003, "evil-early", "Critical"))
        api("POST", "detection/fetch", {})
        ready(2)

    with subtest("the outside is blocked"):
        def block(c):
            c["detection"] |= {"block": True, "ignore": []}
        commit(block)
        ready(2)
        assert fetch("early", "198.51.100.3")[0] == 0
        wait(lambda: [b["address"] for b in api("GET", "blocked")[0]] == ["198.51.100.3"], "on the list")
        assert api("GET", "blocked")[0][0]["source"] == "threat"
        wait(lambda: client.execute("curl -sf --max-time 2 http://198.51.100.3/good")[0] != 0, "no more sessions with it")
        client.succeed("curl -sf --max-time 5 http://198.51.100.2/good", "ping -c1 10.1.0.1")

    with subtest("off again"):
        def off(c):
            c["detection"] = {}
        commit(off)
        firewall.wait_until_fails("systemctl is-active phoenix-suricata", timeout=20)
        assert firewall.succeed("systemctl --failed --no-legend").strip() == ""
  '';
}
