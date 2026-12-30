# What the VM tests share: the firewall as a test machine, and its API.
{ phoenix }:
{
  firewall = vlans: { lib, ... }: {
    imports = [ phoenix ];
    virtualisation.vlans = vlans;
    # phoenixd configures the network, not the test framework.
    networking.interfaces = lib.mkForce { };
    networking.primaryIPAddress = lib.mkForce "";
    networking.primaryIPv6Address = lib.mkForce "";
    networking.extraHosts = lib.mkForce "";
  };

  script = ''
    import json


    def api(method, path, body=None, tag=None, machine=None, portal=False):
        """Calls the API on a firewall and returns the reply and its ETag."""
        firewall = machine or globals()["firewall"]
        firewall.succeed("cat > /tmp/body <<'EOF'\n" + json.dumps(body) + "\nEOF")
        head = f"-H 'If-Match: {tag}'" if tag else ""
        out = firewall.succeed(
            f"curl -sSk --max-time 60 --fail-with-body -b /tmp/jar -c /tmp/jar -D /tmp/head -X {method} {head} "
            f"-H 'Content-Type: application/json' -d @/tmp/body 'https://127.0.0.1:{4443 if portal else 443}/api/v1/{path}'"
        )
        tag = firewall.succeed("sed -n 's/^etag: //Ip' /tmp/head | tr -d '\\r'").strip()
        return json.loads(out), tag


    def commit(change, undo=None, machine=None):
        config, tag = api("GET", "candidate", machine=machine)
        change(config)
        api("PUT", "candidate", config, tag, machine=machine)
        return api("POST", "commit", {"undo_after_seconds": undo}, machine=machine)[0]["version"]


    def first_login(machine=None):
        firewall = machine or globals()["firewall"]
        firewall.wait_for_unit("phoenixd.service")
        firewall.wait_for_open_port(443)
        issue = firewall.succeed("cat /var/lib/phoenix/issue")
        password = issue.split("First login: admin / ")[1].split()[0]
        api("POST", "login", {"user": "admin", "password": password}, machine=firewall)
        return password


  '';
}
