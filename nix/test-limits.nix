# Interfaces keep to their limits in both directions, also on the fast path,
# and computers behind NAT get equal shares.
#
#   one 10.1.0.2, two 10.1.0.3 --- eth1 [firewall] eth2 --- 198.51.100.2 server
{ common }:
{ lib, ... }:
let
  host = vlan: address: { pkgs, ... }: {
    virtualisation.vlans = [ vlan ];
    networking.interfaces = lib.mkForce { eth1.ipv4.addresses = [ { inherit address; prefixLength = 24; } ]; };
    networking.useDHCP = false;
    networking.firewall.enable = false;
    networking.defaultGateway = lib.mkIf (vlan == 1) "10.1.0.1";
    environment.systemPackages = [ pkgs.iperf3 ];
  };
in
{
  name = "limits";

  nodes = {
    firewall = { imports = [ (common.firewall [ 1 2 ]) ]; };
    one = host 1 "10.1.0.2";
    two = host 1 "10.1.0.3";
    server = { pkgs, ... }: {
      imports = [ (host 2 "198.51.100.2") ];
      systemd.services = lib.genAttrs [ "iperf-5201" "iperf-5202" ] (name: {
        wantedBy = [ "multi-user.target" ];
        serviceConfig = { ExecStart = "${pkgs.iperf3}/bin/iperf3 -s -p ${lib.removePrefix "iperf-" name}"; Restart = "always"; };
      });
    };
  };

  testScript = common.script + ''
    ANY = ["any"]


    def start(machine, port, more=""):
        machine.succeed(f"rm -f /tmp/r; systemd-run --unit iperf -q sh -c '/run/current-system/sw/bin/iperf3 -J -c 198.51.100.2 -p {port} -t 8 -O 2 {more} > /tmp/r'")


    def result(machine):
        machine.wait_until_fails("systemctl is-active iperf", timeout=40)
        r = json.loads(machine.succeed("cat /tmp/r"))
        assert "error" not in r, r
        return r["end"]["sum_received"]["bits_per_second"] / 1e6


    def speed(more="", machine=None):
        start(machine or one, 5201, more)
        return result(machine or one)


    def limit(into, out):
        def change(c):
            i = next(i for i in c["interfaces"] if i["name"] == "eth2")
            for key, value in [("limit_in", into), ("limit_out", out)]:
                i.pop(key, None)
                if value:
                    i[key] = value
        commit(change)


    start_all()
    password = first_login()
    for m in [one, two, server]:
        m.wait_for_unit("multi-user.target")

    def network(c):
        c["zones"] = [{"id": z, "name": z.upper()} for z in ["lan", "wan"]]
        c["interfaces"] += [
            {"name": "eth1", "zone": "lan", "mode": "static", "address": "10.1.0.1/24", "allow": ["ping"]},
            {"name": "eth2", "zone": "wan", "mode": "static", "address": "198.51.100.1/24"},
        ]
        c["policy"] = [{"id": "all", "name": "All", "from": ["lan"], "to": ["wan"], "source": ANY, "destination": ANY, "services": ANY, "action": "allow"}]
        c["nat"] = [{"id": "out", "name": "Out", "from": ["lan"], "to": ["wan"], "source": ANY, "destination": ANY, "services": ANY, "snat": "interface"}]
    commit(network)
    one.wait_until_succeeds("ping -c1 198.51.100.2", timeout=30)

    with subtest("no limit"):
        up, down = speed(), speed("-R")
        print(f"without a limit: up {up:.0f}, down {down:.0f} Mbit/s")
        assert up > 150 and down > 150

    with subtest("both directions"):
        limit(50, 20)
        up, down = speed(), speed("-R")
        print(f"limits 20 and 50: up {up:.1f}, down {down:.1f} Mbit/s")
        assert 14 < up < 21 and 35 < down < 52

    with subtest("not an adapter to configure"):
        assert sorted(i["name"] for i in api("GET", "interfaces")[0]) == ["eth0", "eth1", "eth2"]

    with subtest("equal shares, however many connections"):
        start(one, 5201, "-R -P 8")
        start(two, 5202, "-R")
        many, single = result(one), result(two)
        print(f"8 connections {many:.1f}, 1 connection {single:.1f} Mbit/s")
        assert 35 < many + single < 53 and single > 15

    with subtest("a commit and a restart keep them"):
        commit(lambda c: c.update(hostname="other"))
        limit(40, 20)
        assert firewall.succeed("tc filter show dev eth2 parent ffff:").count("mirred") == 1
        firewall.succeed("systemctl restart phoenixd")
        firewall.wait_until_succeeds("curl -sk https://127.0.0.1/", timeout=30)
        assert 28 < speed("-R") < 42

    with subtest("off again"):
        api("POST", "login", {"user": "admin", "password": password})
        limit(None, None)
        assert speed() > 150 and speed("-R") > 150
        firewall.fail("ip -o link | grep -q limit", "tc qdisc | grep -q -e cake -e ingress")
        assert firewall.succeed("systemctl --failed --no-legend").strip() == ""
  '';
}
