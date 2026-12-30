# Routes from a router reach another site through a tunnel, and the other way.
#
#   router --- eth1 [west] eth2 --- internet --- eth1 [east] eth2 10.2.0.1
#   10.1.0.2, 10.50.0.1    === OSPF in WireGuard ===
{ common }:
{ lib, ... }:
{
  name = "ospf";

  nodes = {
    west = common.firewall [ 1 2 ];
    east = common.firewall [ 2 3 ];
    router = { ... }: {
      virtualisation.vlans = [ 1 ];
      virtualisation.memorySize = 512;
      networking.interfaces = lib.mkForce {
        eth1.ipv4.addresses = [{ address = "10.1.0.2"; prefixLength = 24; }];
        lo.ipv4.addresses = [{ address = "10.50.0.1"; prefixLength = 32; }];
      };
      networking.useDHCP = false;
      networking.firewall.enable = false;
      boot.kernel.sysctl."net.ipv4.ip_forward" = true;
      services.frr.ospfd.enable = true;
      services.frr.config = ''
        interface eth1
         ip ospf area 0
         ip ospf dead-interval 8
         ip ospf hello-interval 2
         ip ospf authentication message-digest
         ip ospf message-digest-key 1 md5 rightpassword
        interface lo
         ip ospf area 0
        router ospf
         ospf router-id 10.50.0.1
      '';
    };
  };

  testScript = common.script + ''
    import time

    ANY = ["any"]


    def ospf(machine):
        return api("GET", "ospf", machine=machine)[0]


    def wait_route(machine, destination, there=True, timeout=60):
        for _ in range(timeout):
            s = ospf(machine)
            if (destination in [r["destination"] for r in s["routes"]]) == there:
                return
            time.sleep(1)
        print(machine.succeed("vtysh --vty_socket /run/phoenix-frr -c 'show ip ospf interface' -c 'show ip ospf database' -c 'show ip route'; journalctl -b -u phoenix-ospfd -u phoenix-zebra -n 40 --no-pager; ip route"))
        raise Exception(f"{destination}, expected {there}: {s}")


    def site(name, lan, wan, lan_address, wan_address, tunnel_address, peer_key, peer_endpoint, peer_address):
        def change(c):
            c["hostname"] = name
            c["zones"] = [{"id": z, "name": z.upper()} for z in ["lan", "wan", "vpn"]]
            c["interfaces"] = [
                {"name": "eth0", "mode": "dhcp", "allow": ["https"]},
                {"name": lan, "zone": "lan", "mode": "static", "address": lan_address, "allow": ["ping"]},
                {"name": wan, "zone": "wan", "mode": "static", "address": wan_address},
            ]
            c["tunnels"] = [{"name": "wg0", "zone": "vpn", "address": tunnel_address, "port": 51820, "allow": ["ping"]}]
            c["peers"] = [{"id": "peer", "name": "Peer", "tunnel": "wg0", "public_key": peer_key, "endpoint": peer_endpoint, "networks": [peer_address]}]
            c["ospf_interfaces"] = [{"interface": "wg0", "area": "0.0.0.0", "dead_seconds": 8}, {"interface": lan, "area": "0.0.0.0", "dead_seconds": 8}]
            c["policy"] = [{"id": "all", "name": "All", "from": ANY, "to": ANY, "source": ANY, "destination": ANY, "services": ANY, "action": "allow"}]
        return change


    start_all()
    for m in [west, east]:
        first_login(m)
    router.wait_for_unit("frr.service")
    west_key, east_key = [api("GET", "vpn", machine=m)[0]["public_key"] for m in [west, east]]
    commit(site("west", "eth1", "eth2", "10.1.0.1/24", "198.51.100.1/24", "10.8.0.1/30", east_key, "198.51.100.2", "10.8.0.2/32"), machine=west)
    commit(site("east", "eth2", "eth1", "10.2.0.1/24", "198.51.100.2/24", "10.8.0.2/30", west_key, "198.51.100.1", "10.8.0.1/32"), machine=east)

    with subtest("through the tunnel"):
        wait_route(east, "10.1.0.0/24")
        wait_route(west, "10.2.0.0/24")
        states = [(n["interface"], n["state"].split("/")[0]) for n in ospf(east)["neighbours"]]
        assert states == [("wg0", "Full")], states

    with subtest("a neighbour with another password is ignored"):
        assert "10.50.0.1" not in [r["destination"] for r in ospf(west)["routes"]]
        config, tag = api("GET", "candidate", machine=west)
        config["ospf"] = {"authenticate": True}
        api("PUT", "candidate", config, tag, machine=west)
        out = west.succeed("curl -sSk -b /tmp/jar -X POST -H 'Content-Type: application/json' -d '{}' https://127.0.0.1/api/v1/commit")
        assert "set the password first" in out, out
        for m in [west, east]:
            api("PUT", "ospf/password", {"password": "wrongpassword"}, machine=m)
            def auth(c):
                c["ospf"] = {"authenticate": True}
            commit(auth, machine=m)
        wait_route(east, "10.1.0.0/24")
        time.sleep(5)
        wait_route(west, "10.50.0.1", there=False, timeout=1)

    with subtest("with the right one, everyone learns"):
        for m in [west, east]:
            api("PUT", "ospf/password", {"password": "rightpassword"}, machine=m)
        wait_route(west, "10.50.0.1")
        wait_route(east, "10.50.0.1")
        router.wait_until_succeeds("ip route | grep '10.2.0.0/24 .*proto ospf'", timeout=30)
        router.wait_until_succeeds("ping -c1 -W2 -I 10.50.0.1 10.2.0.1", timeout=30)
        west.succeed("test $(stat -c %a:%U /run/phoenix/ospfd.conf) = 600:frr")

    with subtest("static and default routes are announced"):
        def announce(c):
            c["routes"] = [{"destination": "203.0.113.0/24", "gateway": "198.51.100.254"}, {"destination": "0.0.0.0/0", "gateway": "198.51.100.254"}]
            c["ospf"] |= {"announce_static": True, "announce_default": True}
        # The management interface has its own default route in this network.
        commit(announce, machine=west)
        wait_route(east, "203.0.113.0/24")
        for _ in range(30):
            table = router.succeed("ip route")
            learned = [r.split()[0] for r in table.splitlines() if "proto ospf" in r]
            if {"203.0.113.0/24", "default"} <= set(learned):
                break
            time.sleep(1)
        else:
            print(router.succeed("vtysh -c 'show ip route' -c 'show ip ospf database'"))
            raise Exception(f"not learned: {table}")
        assert "10.0.2." not in table, f"management routes leak: {table}"

    with subtest("a lost neighbour takes its routes along"):
        router.succeed("systemctl stop frr; ip link set eth1 down")
        wait_route(west, "10.50.0.1", there=False)
        wait_route(east, "10.50.0.1", there=False)

    with subtest("off again"):
        def off(c):
            c["ospf_interfaces"] = []
        commit(off, machine=east)
        assert ospf(east)["running"] is False
        east.fail("systemctl is-active phoenix-ospfd")
        east.fail("ip route | grep ospf")
        for m in [west, east]:
            assert m.succeed("systemctl --failed --no-legend").strip() == ""
  '';
}
