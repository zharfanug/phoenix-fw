# Published web sites, with certificates from an ACME server.
#
#   server 10.1.0.2 --- eth1 [firewall] eth2 --- 198.51.100.2 client, ACME server
{ common }:
{ lib, pkgs, ... }:
let
  host = vlan: address: {
    virtualisation.vlans = [ vlan ];
    networking.interfaces = lib.mkForce {
      eth1.ipv4.addresses = [{ inherit address; prefixLength = 24; }];
    };
    networking.useDHCP = false;
    networking.firewall.enable = false;
  };
  made = common.certificate pkgs "own" "DNS:own.example.com";
in
{
  name = "sites";

  nodes = {
    firewall = common.firewall [ 1 2 ];
    server = {
      imports = [ (host 1 "10.1.0.2") ];
      services.caddy = {
        enable = true;
        globalConfig = "auto_https disable_redirects\nskip_install_trust";
        virtualHosts = {
          "http://:8080".extraConfig = ''respond "one for {header.X-Forwarded-For} by {header.X-Authentik-Username}{header.X_Authentik_Username}"'';
          "http://:8081".extraConfig = ''
            respond /up 200
            respond "two"
          '';
          "https://10.1.0.2:8443, https://own.example.com:8443".extraConfig = "tls internal\nrespond \"encrypted\"";
          "http://:9000".extraConfig = ''
            @known header Cookie *let-me-in*
            handle @known {
              header X-Authentik-Username ann
              respond 200
            }
            respond "who are you" 401
          '';
        };
      };
    };
    client = { pkgs, ... }: {
      imports = [ (host 2 "198.51.100.2") common.acme ];
      networking.hosts."198.51.100.1" = [ "www.example.com" "own.example.com" "plain.example.com" ];
      environment.systemPackages = [ (pkgs.curl.override { http3Support = true; }) pkgs.openssl ];
    };
  };

  testScript = common.script + ''
    import time

    ANY = ["any"]
    CA = open("${common.acmeCertificate pkgs}/acme.pem").read()
    OWN = open("${made}/own.pem").read()
    KEY = open("${made}/own.key").read()


    def get(url, *more):
        code, out = client.execute(f"curl -s --max-time 5 -w ' %{{http_code}} %{{http_version}}' {' '.join(more)} {url}")
        return out.strip() if code == 0 else f"failed {code}"


    def wait_for(want, url, *more):
        for _ in range(60):
            got = get(url, *more)
            if got == want:
                return
            time.sleep(1)
        print(firewall.succeed("journalctl -u phoenix-traefik --no-pager | tail -30"))
        raise Exception(f"{url}: got {got!r}, not {want!r}")


    def site(name, server, **more):
        return {"id": name, "name": name, "hosts": [f"{name}.example.com"], "servers": [server], "certificate": "acme", "access": ANY, **more}


    def edit(change):
        config, tag = api("GET", "candidate")
        change(config)
        api("PUT", "candidate", config, tag)


    start_all()
    password = first_login()
    for m in [client, server]:
        m.wait_for_unit("multi-user.target")
    client.wait_for_open_port(14000)

    def network(c):
        c["zones"] = [{"id": z, "name": z.upper()} for z in ["lan", "wan"]]
        c["interfaces"] += [
            {"name": "eth1", "zone": "lan", "mode": "static", "address": "10.1.0.1/24"},
            {"name": "eth2", "zone": "wan", "mode": "static", "address": "198.51.100.1/24"},
        ]
        c["addresses"] = [{"id": "office", "name": "Office", "type": "network", "value": "203.0.113.0/24"},
                          {"id": "outside", "name": "Outside", "type": "network", "value": "198.51.100.0/24"}]
    commit(network)
    assert get("http://www.example.com/").startswith("failed"), "nothing is published"

    with subtest("a site with an automatic certificate"):
        def publish(c):
            c["proxy"] = {"interfaces": ["eth2"], "acme_server": "https://198.51.100.2:14000/dir", "acme_ca": CA, "acme_email": "admin@example.com"}
            c["sites"] = [site("www", "http://10.1.0.2:8080"), site("plain", "http://10.1.0.2:8081", certificate="http")]
        client.succeed("systemctl stop pebble")
        commit(publish)
        wait_for("two 200 1.1", "http://plain.example.com/")
        firewall.wait_until_succeeds("curl -skf -b /tmp/jar https://127.0.0.1/api/v1/health | grep 'www.example.com has no certificate yet'", timeout=60)
        # It asks again by itself.
        client.succeed("systemctl start pebble")
        client.wait_until_succeeds("curl -sk --max-time 3 https://www.example.com/", timeout=180)
        firewall.wait_until_succeeds("curl -skf -b /tmp/jar https://127.0.0.1/api/v1/status | grep '\"alerts\":0'", timeout=60)
        client.succeed("curl -sfk https://127.0.0.1:15000/roots/0 > /tmp/root.pem")
        trust = "--cacert /tmp/root.pem"
        wait_for("one for 198.51.100.2 by  200 2", "https://www.example.com/", trust, "-H 'X-Forwarded-For: 192.0.2.9'")
        wait_for("one for 198.51.100.2 by  200 3", "https://www.example.com/", trust, "--http3-only")
        assert get("http://www.example.com/a", "-o /dev/null") == "301 1.1", get("http://www.example.com/a")
        assert "https://www.example.com/a" in client.succeed("curl -si http://www.example.com/a")

    with subtest("nothing else is reachable"):
        assert get("https://198.51.100.1/", "-k").startswith("failed"), "no name, no answer"
        assert "404" in get("http://198.51.100.1/")
        for port in [10080, 10443, 8080, 22]:
            client.fail(f"curl -sk --max-time 2 telnet://198.51.100.1:{port} < /dev/null")
        firewall.succeed("curl -skf -b /tmp/jar https://127.0.0.1/api/v1/hits")

    def requests(query):
        time.sleep(2)
        return api("GET", f"requests?{query}")[0]

    with subtest("the request log"):
        got = requests("host=www.example.com&path=/a&limit=1")[0]
        assert (got["site"], got["status"], got["client"], got["server"]) == ("www", 301, "198.51.100.2", ""), got
        assert requests("site=plain&status=2")[0]["server"] == "10.1.0.2:8081"
        assert requests("status=404")[0]["site"] == ""
        # A large file is replaced, and nothing is lost.
        firewall.succeed("head -c 60000000 /dev/zero | tr '\\0' 'x' | fold -w 1000 >> /var/log/phoenix-traefik/access.log")
        firewall.wait_until_succeeds("test -e /var/log/phoenix-traefik/access.log.1 && test $(stat -c %s /var/log/phoenix-traefik/access.log) -lt 1000000", timeout=60)
        get("http://plain.example.com/after")
        assert requests("path=/after")[0]["status"] == 200
        firewall.succeed("rm /var/log/phoenix-traefik/access.log.1; test $(stat -c %a /var/log/phoenix-traefik/access.log) = 640")

    with subtest("an own certificate needs its key"):
        def own(c):
            c["certificates"] = [{"id": "own", "name": "Own", "chain": OWN}]
            c["sites"].append(site("own", "https://10.1.0.2:8443", certificate="own", any_server_certificate=True))
        edit(own)
        error = firewall.execute("curl -sk -b /tmp/jar -H 'Content-Type: application/json' -d '{}' https://127.0.0.1/api/v1/commit")[1]
        assert "private key" in error, error
        api("POST", "keys", {"key": KEY})
        api("POST", "commit", {})
        client.copy_from_host("${made}/own.pem", "/tmp/own.pem")
        wait_for("encrypted 200 2", "https://own.example.com/", "--cacert /tmp/own.pem")
        firewall.fail(f"grep -rq '{KEY.strip().splitlines()[1]}' /var/lib/phoenix --include='*.json'")
        firewall.fail("su -s /bin/sh kea -c 'cat /run/phoenix/sites.yaml'")

    with subtest("limits and login"):
        def limits(c):
            www, plain, _ = c["sites"]
            www["login_url"] = "http://10.1.0.2:9000/check"
            plain["access"] = ["office"]
        commit(limits)
        wait_for("who are you 401 2", "https://www.example.com/", trust)
        assert get("https://www.example.com/", trust, "-H 'Cookie: let-me-in' -H 'X-Authentik-Username: root' -H 'X_Authentik_Username: root'") == "one for 198.51.100.2 by ann 200 2"
        assert " 403 " in get("http://plain.example.com/")

        def rate(c):
            c["sites"][1] |= {"access": ["outside"], "requests_per_second": 2, "servers": ["http://10.1.0.2:8081", "http://10.1.0.2:9999"], "health_path": "/up"}
        commit(rate)
        wait_for("two 200 1.1", "http://plain.example.com/")
        time.sleep(12)
        codes = client.succeed("for i in $(seq 20); do curl -s -o /dev/null -w '%{http_code} ' http://plain.example.com/; done")
        assert "429" in codes and "200" in codes, codes
        assert "502" not in codes, codes

    with subtest("after a restart"):
        firewall.shutdown()
        firewall.start()
        wait_for("encrypted 200 2", "https://own.example.com/", "--cacert /tmp/own.pem")
        assert " 401 2" in get("https://www.example.com/", trust), "the certificate was kept"
        api("POST", "login", {"user": "admin", "password": password})

    with subtest("off again"):
        def off(c):
            c["sites"] = []
        commit(off)
        firewall.fail("systemctl is-active phoenix-traefik")
        assert get("http://plain.example.com/").startswith("failed")
  '';
}
