# Applications: real browsers' protocols against a real web server.
#
#   client 10.1.0.2 --- eth1 [firewall] eth2 --- 198.51.100.2 server
{ common }:
{ lib, ... }:
let
  names = [ "www.youtube.com" "www.example.com" "store.steampowered.com" ];
  host = vlan: address: gateway: {
    virtualisation.vlans = [ vlan ];
    networking.interfaces = lib.mkForce {
      eth1.ipv4.addresses = [{ inherit address; prefixLength = 24; }];
    };
    networking.useDHCP = false;
    networking.defaultGateway = lib.mkForce (if gateway == null then null else { address = gateway; interface = "eth1"; });
    networking.firewall.enable = false;
  };
in
{
  name = "apps";

  nodes = {
    firewall = common.firewall [ 1 2 ];
    client = { pkgs, ... }: {
      imports = [ (host 1 "10.1.0.2" "10.1.0.1") ];
      networking.hosts."198.51.100.2" = names;
      environment.systemPackages = [ (pkgs.curl.override { http3Support = true; }) pkgs.iperf3 pkgs.openssh pkgs.dnsutils ];
    };
    server = { pkgs, ... }: {
      imports = [ (host 2 "198.51.100.2" null) ];
      environment.systemPackages = [ pkgs.iperf3 ];
      services.openssh.enable = true;
      services.dnsmasq = { enable = true; settings.address = "/example.org/192.0.2.7"; };
      services.caddy = {
        enable = true;
        globalConfig = "local_certs\nskip_install_trust";
        virtualHosts = lib.genAttrs names (n: { extraConfig = "respond \"hello from ${n}\""; });
      };
    };
  };

  testScript = common.script + ''
    import time

    ANY = ["any"]


    def rule(name, apps=ANY, categories=ANY, action="allow", services=ANY):
        return {"id": name, "name": name, "from": ["lan"], "to": ["wan"], "source": ANY, "destination": ANY, "services": services,
                "apps": apps, "categories": categories, "action": action, "log": True}


    def web(name, how="--http2"):
        code, out = client.execute(f"curl -sk --max-time 4 {how} https://{name}/ -w ' %{{http_version}}'")
        return out.strip() if code == 0 else None


    def rules(*list):
        def change(c):
            c["policy"] = [*list]
        commit(change)


    start_all()
    first_login()
    for m in [client, server]:
        m.wait_for_unit("multi-user.target")
    server.wait_for_open_port(443)

    def network(c):
        c["zones"] = [{"id": z, "name": z.upper()} for z in ["lan", "wan"]]
        c["interfaces"] += [
            {"name": "eth1", "zone": "lan", "mode": "static", "address": "10.1.0.1/24", "allow": ["ping"]},
            {"name": "eth2", "zone": "wan", "mode": "static", "address": "198.51.100.1/24"},
        ]
        c["nat"] = [{"id": "out", "name": "Out", "from": ["lan"], "to": ["wan"], "source": ANY, "destination": ANY, "services": ANY, "snat": "interface"}]
        c["policy"] = [rule("all")]
    commit(network)
    client.wait_until_succeeds("ping -c1 -W1 198.51.100.2", timeout=20)

    with subtest("without such rules"):
        assert web("www.youtube.com") == "hello from www.youtube.com 2"
        assert web("www.youtube.com", "--http3-only") == "hello from www.youtube.com 3"

    with subtest("a service and a category are blocked"):
        rules(rule("tube", apps=["youtube"], action="deny"), rule("games", categories=["games"], action="reject"), rule("all"))
        for how, version in [("--http1.1", "1.1"), ("--http2", "2"), ("--http3-only", "3")]:
            assert web("www.example.com", how) == f"hello from www.example.com {version}", how
            for name in ["www.youtube.com", "store.steampowered.com"]:
                assert web(name, how) is None, f"{name} {how}"
        begin = time.time()
        assert web("www.youtube.com") is None
        assert time.time() - begin < 3, "refused, not silent"

    with subtest("only what is named is allowed"):
        rules(rule("some", apps=["dns", "ssh"]), rule("web", apps=["ssl"], categories=["uncategorized"]))
        assert web("www.example.com") is not None
        assert web("www.example.com", "--http3-only") is None, "QUIC is not named"
        assert web("www.youtube.com") is None
        assert "192.0.2.7" in client.succeed("dig +time=2 +tries=1 +short @198.51.100.2 a.example.org")
        out = client.execute("ssh -o StrictHostKeyChecking=no -o BatchMode=yes -o ConnectTimeout=5 root@198.51.100.2 true 2>&1")[1]
        assert "Permission denied" in out, out
        client.fail("ping -c1 -W1 198.51.100.2")

    with subtest("the log and the policy test know"):
        def logged():
            return api("GET", "traffic?limit=200")[0]
        for _ in range(20):
            seen = {(s["app"], s["host"], s["action"]) for s in logged()}
            if ("ssh", None, "allow") in seen:
                break
            time.sleep(1)
        for want in [("youtube", "www.youtube.com", "deny"), ("steam", "store.steampowered.com", "reject"),
                     ("quic", "www.example.com", "allow"), ("ssl", "www.example.com", "allow"), ("dns", None, "allow"), ("ssh", None, "allow")]:
            assert want in seen, f"{want} not in {seen}"
        question = "policy-test?source=10.1.0.2&destination=198.51.100.2&protocol=tcp&port=443"
        assert api("GET", f"{question}&host=www.example.com")[0]["action"] == "allow"
        assert api("GET", f"{question}&app=youtube")[0]["action"] == "deny"
        firewall.fail(f"curl -skf -b /tmp/jar 'https://127.0.0.1/api/v1/{question}'")

    with subtest("own applications"):
        def own(c):
            c["applications"] = [{"id": "intranet", "name": "Intranet", "domains": ["www.example.com"]}]
            c["policy"] = [rule("intra", apps=["intranet"], action="deny"), rule("all")]
        commit(own)
        assert web("www.example.com") is None
        assert web("www.youtube.com") is not None
        for _ in range(20):
            if ("intranet", "www.example.com", "deny") in {(s["app"], s["host"], s["action"]) for s in logged()}:
                break
            time.sleep(1)
        else:
            raise Exception("not in the log by its own name")
        assert api("GET", f"{question}&app=intranet")[0]["action"] == "deny"

    with subtest("known sessions are fast"):
        rules(rule("tube", apps=["youtube"], action="deny"), rule("all"))
        server.succeed("systemd-run --unit sink $(readlink -f $(which iperf3)) -s")
        server.wait_for_open_port(5201)
        client.succeed("iperf3 -J -t 6 -c 198.51.100.2 > /tmp/rate 2>/dev/null &")
        time.sleep(3)
        table = firewall.succeed("conntrack -L -p tcp --orig-port-dst 5201 2>/dev/null")
        assert "[OFFLOAD]" in table, table
        client.wait_until_succeeds("grep -q sum_received /tmp/rate", timeout=20)
        rate = json.loads(client.succeed("cat /tmp/rate"))["end"]["sum_received"]["bits_per_second"] / 1e6
        print(f"through the firewall: {rate:.0f} Mbit/s")
        assert rate > 200

    with subtest("many sessions"):
        def many():
            begin = time.time()
            client.succeed("seq 400 | xargs -P 8 -n 1 sh -c 'curl -sfk --max-time 10 https://www.example.com/ >/dev/null'")
            return time.time() - begin
        known = many()
        rules(rule("all"))
        plain = many()
        print(f"took over 400 sessions: {known:.1f} s with App-ID, {plain:.1f} s without")
        assert known < plain * 1.5 + 1
        rules(rule("tube", apps=["youtube"], action="deny"), rule("all"))

    with subtest("while phoenixd is away, sessions wait"):
        client.succeed("iperf3 -t 8 -c 198.51.100.2 > /tmp/iperf 2>&1 &")
        time.sleep(2)
        firewall.succeed("systemctl stop phoenixd")
        assert web("www.youtube.com") is None
        assert web("www.example.com") is None, "nobody looked"
        firewall.succeed("systemctl start phoenixd")
        firewall.wait_for_open_port(443)
        client.wait_until_succeeds("curl -sfk --max-time 5 https://www.example.com/", timeout=30)
        assert web("www.youtube.com") is None
        client.wait_until_succeeds("grep -q receiver /tmp/iperf", timeout=20)
  '';
}
