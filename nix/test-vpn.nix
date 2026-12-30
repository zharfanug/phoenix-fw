# Two sites and a laptop, connected by WireGuard.
#
#   office --- eth1 [west] eth2 --- internet --- eth1 [east] eth2 --- branch
#   10.1.0.10       198.51.100.1    laptop .9    198.51.100.2         10.2.0.10
{ common }:
{ lib, ... }:
let
  host = vlan: address: gateway: { pkgs, ... }: {
    virtualisation.vlans = [ vlan ];
    virtualisation.memorySize = 512;
    networking.interfaces = lib.mkForce {
      eth1.ipv4.addresses = [{ inherit address; prefixLength = 24; }];
    };
    networking.defaultGateway = lib.mkForce (if gateway == null then null else { address = gateway; interface = "eth1"; });
    networking.firewall.enable = false;
    environment.systemPackages = [ pkgs.wireguard-tools pkgs.iperf3 ];
    services.httpd = { enable = true; adminAddr = "nobody@example.com"; };
  };
in
{
  name = "vpn";

  nodes = {
    west = common.firewall [ 1 2 ];
    east = common.firewall [ 2 3 ];
    office = host 1 "10.1.0.10" "10.1.0.1";
    branch = host 3 "10.2.0.10" "10.2.0.1";
    laptop = host 2 "198.51.100.9" null;
  };

  testScript = common.script + ''
    import time

    ANY = ["any"]


    def keys(machine):
        return api("GET", "vpn", machine=machine)[0]


    def connected(machine, name):
        for _ in range(40):
            peers = {p["name"]: p for p in keys(machine)["peers"]}
            if peers[name]["connected"]:
                return peers[name]
            time.sleep(1)
        print(machine.succeed("wg show; ip route; ip -br addr; journalctl -b -u phoenixd -n 30 --no-pager"))
        raise Exception(f"not connected: {peers}")


    def site(name, lan, wan, lan_net, wan_ip, tunnel_ip, rules):
        def change(c):
            c["hostname"] = name
            c["zones"] = [{"id": z, "name": z.upper()} for z in ["lan", "wan", "vpn"]]
            c["interfaces"] = [
                {"name": "eth0", "mode": "dhcp", "allow": ["https", "ping"]},
                {"name": lan, "zone": "lan", "mode": "static", "address": f"{lan_net}.1/24", "allow": ["ping"]},
                {"name": wan, "zone": "wan", "mode": "static", "address": f"{wan_ip}/24"},
            ]
            c["tunnels"] = [{"name": "wg0", "zone": "vpn", "address": f"{tunnel_ip}/24", "port": 51820, "allow": ["ping"]}]
            c["addresses"] = [{"id": "east_lan", "name": "East LAN", "type": "network", "value": "10.2.0.0/24"}]
            c["policy"] = [
                {"id": f"r{n}", "name": f"Rule {n}", "from": [a], "to": [b], "source": ANY, "destination": ANY, "services": ANY, "action": "allow", "log": True}
                for n, (a, b) in enumerate(rules)
            ]
        return change


    start_all()
    for m in [west, east]:
        first_login(m)
    laptop.wait_for_unit("multi-user.target")
    office.wait_for_unit("httpd.service")
    branch.wait_for_unit("httpd.service")

    west_key, east_key = keys(west)["public_key"], keys(east)["public_key"]
    assert west_key != east_key

    with subtest("two sites"):
        commit(site("west", "eth1", "eth2", "10.1.0", "198.51.100.1", "10.8.0.1", [("lan", "vpn")]), machine=west)
        commit(site("east", "eth2", "eth1", "10.2.0", "198.51.100.2", "10.8.0.2", [("vpn", "lan")]), machine=east)

        # West finds east by name, east waits for the call.
        def to_east(c):
            c["dns"] = {"records": [{"name": "east.example.com", "ip": "198.51.100.2"}]}
            c["peers"] = [{"id": "east", "name": "East", "tunnel": "wg0", "public_key": east_key, "endpoint": "east.example.com",
                           "networks": ["10.8.0.2/32", "10.2.0.0/24"], "keepalive": 5}]
        def to_west(c):
            c["peers"] = [{"id": "west", "name": "West", "tunnel": "wg0", "public_key": west_key, "networks": ["10.8.0.1/32", "10.1.0.0/24"]}]
        commit(to_west, machine=east)
        commit(to_east, machine=west)
        assert connected(west, "East")["endpoint"] == "198.51.100.2:51820"
        connected(east, "West")
        office.wait_until_succeeds("ping -c1 -W2 10.2.0.10", timeout=30)
        office.succeed("curl -sf --max-time 5 http://10.2.0.10/ >/dev/null")

    with subtest("the policy counts in tunnels"):
        branch.fail("curl -sf --max-time 3 http://10.1.0.10/")
        branch.fail("ping -c1 -W2 10.1.0.10")

    with subtest("much data, in packets that fit"):
        branch.succeed("systemd-run --unit sink $(readlink -f $(which iperf3)) -s")
        branch.wait_for_open_port(5201)
        out = json.loads(office.succeed("iperf3 -J -t 3 -c 10.2.0.10"))
        rate = out["end"]["sum_received"]["bits_per_second"] / 1e6
        print(f"through the tunnel: {rate:.0f} Mbit/s, segments of {out['start']['tcp_mss_default']} bytes")
        assert rate > 20
        assert out["start"]["tcp_mss_default"] <= 1380
        back = json.loads(office.succeed("iperf3 -J -R -t 2 -c 10.2.0.10"))
        assert back["end"]["sum_received"]["bits_per_second"] > 20e6

    with subtest("a commit does not disturb it"):
        office.succeed("ping -i 0.2 -c 40 -q 10.2.0.10 > /tmp/ping 2>&1 &")
        def rename(c):
            c["peers"][0]["name"] = "East site"
        commit(rename, machine=west)
        office.wait_until_succeeds("grep -q received /tmp/ping", timeout=30)
        print(office.succeed("cat /tmp/ping"))
        assert int(office.succeed("cat /tmp/ping").split(" received")[0].split()[-1]) >= 38

    with subtest("a laptop"):
        laptop.succeed("umask 077; wg genkey > /tmp/key; wg pubkey < /tmp/key > /tmp/pub")
        pub = laptop.succeed("cat /tmp/pub").strip()
        def add_laptop(c):
            c["peers"].append({"id": "laptop", "name": "Laptop", "tunnel": "wg0", "public_key": pub, "networks": ["10.8.0.9/32"]})
            c["policy"].append({"id": "road", "name": "Road", "from": ["vpn"], "to": ["lan"], "source": ANY, "destination": ANY, "services": ANY, "action": "allow", "log": True})
        commit(add_laptop, machine=west)
        laptop.succeed(
            "ip link add wg0 type wireguard && wg set wg0 private-key /tmp/key "
            f"peer {west_key} endpoint 198.51.100.1:51820 allowed-ips 10.8.0.0/24,10.1.0.0/24 && "
            "ip addr add 10.8.0.9/24 dev wg0 && ip link set wg0 up && ip route add 10.1.0.0/24 dev wg0"
        )
        laptop.wait_until_succeeds("curl -sf --max-time 5 http://10.1.0.10/ >/dev/null", timeout=30)
        laptop.succeed("ping -c1 -W2 10.8.0.1")
        connected(west, "Laptop")

    with subtest("the portal"):
        api("PUT", "admins/ann", {"role": "vpn", "password": "correct horse battery"}, machine=west)
        laptop.fail("curl -sSk --max-time 3 https://198.51.100.1:4443/")
        def portal(c):
            c["portal"] = {"tunnel": "wg0", "endpoint": "198.51.100.1", "networks": ["10.8.0.0/24", "10.1.0.0/24"]}
            c["interfaces"][2]["allow"] = ["portal"]
        commit(portal, machine=west)
        assert "/assets/portal" in laptop.succeed("curl -sSk --max-time 5 https://198.51.100.1:4443/")
        laptop.fail("curl -sSk --max-time 3 https://198.51.100.1/")

        def ask(method, path, body=None):
            laptop.succeed("cat > /tmp/body <<'EOF'\n" + json.dumps(body) + "\nEOF")
            return json.loads(laptop.succeed(
                f"curl -sSk --max-time 20 --fail-with-body -b /tmp/jar -c /tmp/jar -X {method} -H 'Content-Type: application/json' "
                f"-d @/tmp/body https://198.51.100.1:4443/api/v1/{path}"))
        ask("POST", "login", {"user": "ann", "password": "correct horse battery"})
        laptop.succeed("umask 077; wg genkey > /tmp/key2; wg pubkey < /tmp/key2 > /tmp/pub2")
        device = ask("POST", "devices", {"name": "Phone", "public_key": laptop.succeed("cat /tmp/pub2").strip()})
        server = ask("GET", "devices")
        assert server["public_key"] == west_key and server["endpoint"] == "198.51.100.1:51820", server
        # Another device at the same place: the laptop with a second key.
        laptop.succeed(f"wg set wg0 private-key /tmp/key2 && ip addr flush dev wg0 && ip addr add {device['address']}/24 dev wg0 && ip route replace 10.1.0.0/24 dev wg0")
        laptop.wait_until_succeeds("curl -sf --max-time 5 http://10.1.0.10/ >/dev/null", timeout=30)
        connected(west, "ann - Phone")
        # The tunnel to the other site stays.
        office.succeed("ping -c1 -W2 10.2.0.10")
        ask("DELETE", f"devices/{device['id']}")
        laptop.wait_until_fails("curl -sf --max-time 3 http://10.1.0.10/", timeout=20)
        laptop.succeed("wg set wg0 private-key /tmp/key && ip addr flush dev wg0 && ip addr add 10.8.0.9/24 dev wg0 && ip route replace 10.1.0.0/24 dev wg0")
        laptop.wait_until_succeeds("curl -sf --max-time 5 http://10.1.0.10/ >/dev/null", timeout=30)

    with subtest("the log knows the zone"):
        for _ in range(15):
            log = api("GET", "traffic?limit=50", machine=west)[0]
            if any("VPN" in json.dumps(x) and "10.8.0.9" in json.dumps(x) for x in (log if isinstance(log, list) else [log])):
                break
            time.sleep(1)
        else:
            raise Exception(f"no session of the laptop: {log}")

    with subtest("after a restart"):
        west.shutdown()
        west.start()
        west.wait_for_open_port(443)
        office.wait_until_succeeds("ping -c1 -W2 10.2.0.10", timeout=60)
        laptop.wait_until_succeeds("curl -sf --max-time 5 http://10.1.0.10/ >/dev/null", timeout=60)

    with subtest("without the peer, nothing passes"):
        password = west.succeed("phoenixd reset-admin").split(" / ")[1].strip()
        api("POST", "login", {"user": "admin", "password": password}, machine=west)
        def disable(c):
            for p in c["peers"]:
                p["disabled"] = True
        commit(disable, machine=west)
        laptop.wait_until_fails("curl -sf --max-time 3 http://10.1.0.10/", timeout=20)
        def remove(c):
            c["peers"], c["tunnels"], c["portal"] = [], [], {}
        commit(remove, machine=west)
        west.fail("ip link show wg0")
        west.fail("ls /run/phoenix/*.key")
  '';
}
