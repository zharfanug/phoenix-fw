# A client reaches a server through the firewall: DHCP, DNS, policy and NAT,
# then the same after a reboot and after an undone commit.
#
#   client (DHCP) --- eth1 [firewall] eth2 --- 198.51.100.2 server
{ common }:
{ lib, ... }:
{
  name = "gateway";

  nodes = {
    firewall = common.firewall [ 1 2 ];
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
      environment.systemPackages = [ pkgs.dnsutils pkgs.python3 ];
    };
    server = { pkgs, ... }: {
      virtualisation.vlans = [ 2 ];
      networking.interfaces = lib.mkForce {
        eth1.ipv4.addresses = [{ address = "198.51.100.2"; prefixLength = 24; }];
      };
      networking.firewall.enable = false;
      environment.systemPackages = [ pkgs.dnsmasq pkgs.dnsutils ];
      # Answers with the address the request came from.
      services.nginx = {
        enable = true;
        virtualHosts.default = {
          listen = [ { addr = "0.0.0.0"; port = 80; } { addr = "0.0.0.0"; port = 81; } ];
          locations."/".return = "200 $remote_addr";
          locations."/lists/".root = "/srv";
        };
      };
      services.chrony = {
        enable = true;
        extraConfig = "local stratum 3\nallow 198.51.100.0/24";
      };
      services.postfix = {
        enable = true;
        settings.main = {
          myhostname = "mail.example.com";
          mydestination = [ "example.com" ];
          mynetworks = [ "198.51.100.0/24" ];
          home_mailbox = "Maildir/";
        };
      };
      users.users.ops.isNormalUser = true;
      services.rsyslogd = {
        enable = true;
        defaultConfig = ''
          module(load="imtcp")
          input(type="imtcp" port="514")
          *.* /var/log/received
        '';
      };
    };
  };

  testScript = common.script + ''
    ANY = ["any"]


    def fetch(port):
        return f"curl -sf --max-time 3 http://198.51.100.2:{port}"


    start_all()
    server.wait_for_unit("nginx.service")

    with subtest("first boot"):
        password = first_login()
        page = firewall.succeed("curl -sSkf https://127.0.0.1/")
        script = page.split('src="')[1].split('"')[0]
        firewall.succeed(f"curl -sSkf https://127.0.0.1{script} | grep -q Phoenix")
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

    with subtest("time"):
        def use_time(c):
            c["ntp"] = ["www.example.com"]
        def ahead():
            return float(firewall.succeed("date +%s.%N")) - float(server.succeed("date +%s.%N"))
        firewall.succeed("date -s '-5 minutes'")
        assert ahead() < -250
        commit(use_time)
        firewall.wait_until_succeeds("timedatectl show -p NTPSynchronized | grep yes", timeout=60)
        assert abs(ahead()) < 5, ahead()
        firewall.succeed("systemctl is-active phoenix-chrony")

    with subtest("traffic log"):
        def logged(query):
            return api("GET", f"traffic?{query}")[0]

        allowed = logged("action=allow&port=80")
        assert allowed and allowed[0]["rule"] == "Web" and allowed[0]["from"] == "LAN" and allowed[0]["to"] == "WAN", allowed
        assert logged("port=81&source=10.1.0.0/24")[0]["action"] == "deny"
        assert api("GET", "hits")[0]["web"] >= 1
        assert logged("port=80-81&source=10.1.0.0-10.1.0.255,192.0.2.1&action=allow")
        firewall.succeed("conntrack -D -p tcp --dport 80")
        firewall.sleep(2)
        ended = logged("action=allow&port=80")[0]
        assert ended["nat_source"] == "198.51.100.1" and ended["received"] > 0 and not ended["open"], ended

    with subtest("open sessions"):
        # Asks three times, which brings the session to the fast path, and once
        # more when it is told to.
        client.succeed("cat > /tmp/talk.py <<'EOF'\n" + """
    import http.client, os, time
    c = http.client.HTTPConnection("198.51.100.2", 80, timeout=3)
    def ask():
        c.request("GET", "/")
        return c.getresponse().read().decode()
    first = [ask() for _ in range(3)]
    c.auto_open = 0
    open("/tmp/ready", "w").write(str(first))
    while not os.path.exists("/tmp/go"): time.sleep(0.1)
    try: result = ask()
    except Exception as e: result = type(e).__name__
    open("/tmp/result", "w").write(result)
    """ + "\nEOF")

        def talk(end):
            client.succeed("rm -f /tmp/ready /tmp/go /tmp/result; python3 /tmp/talk.py > /tmp/talk.log 2>&1 &")
            client.wait_for_file("/tmp/ready", timeout=20)
            firewall.sleep(1)
            found = api("GET", "sessions?source=10.1.0.0/24&port=80&rule=Web")[0]
            s = next(s for s in found["sessions"] if s["state"] == "open")
            assert s["from"] == "LAN" and s["nat_source"] == "198.51.100.1" and s["received"] > 300 and s["fast"], s
            assert abs(s["start"] - float(firewall.succeed("date +%s"))) < 20, s
            if end:
                assert api("POST", "sessions/end", {"ids": [s["id"], 1]})[0] == {"ended": 1}
                left = api("GET", "sessions")[0]["sessions"]
                assert s["id"] not in [x["id"] for x in left], left
            client.succeed("touch /tmp/go")
            client.wait_for_file("/tmp/result", timeout=20)
            return client.succeed("cat /tmp/result").strip()

        assert talk(False) == "198.51.100.1"
        result = talk(True)
        assert result == "TimeoutError", result
        assert client.succeed(fetch(80)) == "198.51.100.1", "a new session is allowed"
        assert api("GET", "sessions?destination=192.0.2.0/24")[0]["matching"] == 0
        assert any(a["action"] == "end session" and "to 198.51.100.2:80" in a["detail"] for a in api("GET", "audit")[0])

    with subtest("use of rules"):
        def usage():
            return api("GET", "usage")[0]["web"]
        firewall.wait_until_succeeds("curl -skf -b /tmp/jar https://127.0.0.1/api/v1/usage | grep -E '.web.:.*.first.:[0-9]'", timeout=30)
        used = usage()
        assert used["hits"] >= 1 and used["created"] <= used["first"] <= used["last"], used
        sums = api("GET", "activity")[0]
        assert sums["total"]["sessions"] >= 2 and sums["total"]["blocked"] >= 1, sums
        assert "Web" in [v["value"] for v in sums["top"]["rule"]["values"]], sums

    with subtest("syslog, alerts and metrics"):
        def send_logs(c):
            c["email"] = {"server": "198.51.100.2", "security": "none", "from": "fw@example.com", "to": ["ops@example.com"]}
            c["syslog"] = {"servers": ["198.51.100.2"], "transport": "tcp", "traffic": True}

        def health():
            return api("GET", "health")[0]

        def received(*words, timeout=20):
            tests = " | ".join(f"grep -aF '{w}'" for w in words)
            server.wait_until_succeeds(f"cat /var/log/received | {tests}", timeout=timeout)

        token = api("PUT", "tokens/prometheus", {"role": "readonly"})[0]["token"]
        commit(send_logs)
        firewall.wait_until_succeeds("ss -tn dst 198.51.100.2:514 | grep ESTAB", timeout=20)
        api("GET", "admins")
        api("PUT", "admins/carol", {"role": "readonly", "password": "a long enough password"})
        client.succeed(fetch(80))
        client.fail(fetch(81))
        received("fw1 phoenixd", '"set administrator"', '"carol readonly"')
        received('"action":"deny"', '"destination_port":81')
        firewall.succeed("conntrack -D -p tcp --dport 80")
        received('"rule":"Web"', '"nat_source":"198.51.100.1"')
        assert health()["syslog"][0]["connected"] and health()["alerts"] == [], health()

        server.succeed("systemctl stop syslog.socket syslog.service")
        firewall.succeed("systemctl stop phoenix-kea")
        firewall.wait_until_succeeds("curl -sSkf -b /tmp/jar https://127.0.0.1/api/v1/status | grep '\"alerts\":2'", timeout=60)
        texts = [a["text"] for a in health()["alerts"]]
        assert texts == ["service phoenix-kea is not running", "syslog server 198.51.100.2 cannot be reached"], texts
        metrics = firewall.succeed(f"curl -sSkf -H 'Authorization: Bearer {token}' https://127.0.0.1/api/v1/metrics")
        print(metrics)
        assert "phoenix_alerts 2" in metrics and 'phoenix_rule_sessions_total{rule="Web"}' in metrics, metrics
        assert 'phoenix_interface_sent_bytes_total{interface="eth2"} 0\n' not in metrics
        # What happened meanwhile arrives later.
        server.succeed("systemctl start syslog.service")
        received('"alert"', "phoenix-kea is not running")
        firewall.succeed("systemctl start phoenix-kea")
        received('"alert over"', "phoenix-kea is not running", timeout=60)

    with subtest("address lists from the web"):
        server.succeed("mkdir -p /srv/lists; echo '198.51.100.0/24 ; everyone here' > /srv/lists/bad")
        def use_list(c):
            c["addresses"].append({"id": "feed", "name": "Feed", "type": "list", "value": "http://198.51.100.2/lists/bad"})
            c["policy"].insert(0, {"id": "feed", "name": "Feed", "from": ANY, "to": ANY, "source": ANY, "destination": ["feed"], "services": ANY, "action": "deny", "log": True})
        commit(use_list)
        client.wait_until_fails(fetch(80), timeout=30)
        l = api("GET", "lists")[0][0]
        assert (l["name"], l["entries"], l["error"]) == ("Feed", 1, None) and l["updated"] > 0, l
        asked = {"source": "10.1.0.50", "destination": "198.51.100.2", "protocol": "tcp", "port": 80}
        answer = api("GET", "policy-test?" + "&".join(f"{k}={v}" for k, v in asked.items()))[0]
        assert answer["action"] == "deny", answer
        server.succeed("echo 'no such list' > /srv/lists/bad")
        api("POST", "lists/feed/fetch", {})
        l = api("GET", "lists")[0][0]
        assert l["entries"] == 1 and "no IPv4 addresses" in l["error"], l
        client.fail(fetch(80))
        firewall.succeed("systemctl restart phoenixd")
        firewall.wait_for_open_port(443)
        client.fail(fetch(80))
        api("POST", "login", {"user": "admin", "password": password})
        server.succeed("echo 203.0.113.7 > /srv/lists/bad")
        api("POST", "lists/feed/fetch", {})
        client.wait_until_succeeds(fetch(80), timeout=10)
        def without(c):
            c["policy"].pop(0)
            c["addresses"] = [a for a in c["addresses"] if a["id"] != "feed"]
        commit(without)
        firewall.wait_until_fails("ls /var/lib/phoenix/lists/feed", timeout=10)

    with subtest("alerts by email"):
        api("POST", "email/test", {})
        server.wait_until_succeeds("ls /home/ops/Maildir/new | grep .", timeout=20)
        read = "for f in /home/ops/Maildir/new/*; do sed '1,/^$/d' $f | base64 -d; done"
        server.wait_until_succeeds(f"({read}) | grep 'This is a test'", timeout=10)
        server.succeed(f"({read}) | grep 'Z  service phoenix-kea is not running'")
        server.wait_until_succeeds(f"({read}) | grep 'over: service phoenix-kea is not running'", timeout=20)
        server.succeed("systemctl stop postfix")
        firewall.succeed("systemctl stop phoenix-kea")
        firewall.wait_until_succeeds("curl -sSkf -b /tmp/jar https://127.0.0.1/api/v1/health | grep 'cannot be sent by email'", timeout=90)
        server.succeed("rm /home/ops/Maildir/new/*; systemctl start postfix")
        firewall.succeed("systemctl start phoenix-kea")
        server.wait_until_succeeds(f"({read}) | grep 'Z  service phoenix-kea is not running'", timeout=120)
        firewall.wait_until_fails("curl -sSkf -b /tmp/jar https://127.0.0.1/api/v1/health | grep 'cannot be sent by email'", timeout=60)

    with subtest("policy test and packet capture"):
        address = client.succeed("ip -4 -o addr show eth1").split("inet ")[1].split("/")[0]
        question = f"policy-test?source={address}&destination=198.51.100.2&protocol=tcp&port="
        answer = api("GET", question + "80")[0]
        assert answer["action"] == "allow" and answer["reason"] == {"rule": "Web"}, answer
        assert answer["source_nat"]["address"] == "198.51.100.1" and answer["to"]["zone"] == "WAN", answer
        assert api("GET", question + "81")[0]["reason"] == "default"

        capture = "curl -sSkN --fail-with-body -b /tmp/jar https://127.0.0.1/api/v1/capture"
        firewall.succeed(f"({capture}'?interface=eth2&port=80&seconds=4' > /tmp/a.pcap) >/dev/null 2>&1 &")
        firewall.wait_until_succeeds("test -s /tmp/a.pcap", timeout=10)
        client.succeed(fetch(80))
        client.fail(fetch(81))
        firewall.wait_until_fails("pgrep tcpdump", timeout=10)
        packets = firewall.succeed("tcpdump -nr /tmp/a.pcap 2>/dev/null")
        assert "198.51.100.1" in packets and "198.51.100.2.80" in packets and ".81" not in packets, packets
        # It ends when the administrator goes away.
        firewall.succeed(f"timeout 2 {capture}'?interface=eth2&seconds=600' >/dev/null || true")
        firewall.wait_until_fails("pgrep tcpdump", timeout=5)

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

    with subtest("a DNS server without signatures"):
        server.succeed("systemd-run --unit plain-dns dnsmasq -k -p 53 --no-resolv --no-hosts --address=/plain.example.org/198.51.100.7")
        ask = "dig +short +time=3 +tries=1 plain.example.org @10.1.0.1"
        def use(unsigned):
            def change(c):
                c["dns"] |= {"forwarders": ["198.51.100.2"], "unsigned": unsigned}
            commit(change)
        use(False)
        server.wait_until_succeeds("dig +short plain.example.org @198.51.100.2 | grep 198.51.100.7", timeout=10)
        assert "198.51.100.7" not in client.execute(ask)[1], "it is not signed"
        use(True)
        client.wait_until_succeeds(f"{ask} | grep 198.51.100.7", timeout=15)
        def before(c):
            c["dns"] |= {"forwarders": [], "unsigned": False}
        commit(before)

    with subtest("unconfirmed commit is undone"):
        def lock_out(c):
            c["policy"][0]["action"] = "deny"

        before = api("GET", "status")[0]["running"]
        assert commit(lock_out, undo=10) == before + 1
        client.fail(fetch(80))
        client.wait_until_succeeds(fetch(80), timeout=40)
        assert api("GET", "status")[0]["running"] == before
        assert any(e["action"] == "commit undone" for e in api("GET", "audit")[0])

    with subtest("reboot"):
        firewall.shutdown()
        firewall.start()
        client.wait_until_succeeds(fetch(80), timeout=90)
        client.fail(fetch(81))
        client.wait_until_succeeds("dig +short +time=2 www.example.com @10.1.0.1 | grep 198.51.100.2", timeout=30)
        assert firewall.succeed("systemctl --failed --no-legend").strip() == ""
  '';
}
