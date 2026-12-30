# Administrators from a directory, login codes, and the way back in when both
# are lost.
#
#   [firewall] eth1 --- 198.51.100.2 directory
{ common }:
{ pkgs, lib, ... }:
let
  certificate = pkgs.runCommand "ldap-certificate" { nativeBuildInputs = [ pkgs.openssl ]; } ''
    mkdir $out
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 -subj /CN=ldap \
      -addext subjectAltName=DNS:ldap.example.com -addext basicConstraints=critical,CA:FALSE \
      -keyout $out/key.pem -out $out/cert.pem
  '';
in
{
  name = "admins";

  nodes = {
    firewall = common.firewall [ 1 ];
    directory = {
      virtualisation.vlans = [ 1 ];
      networking.interfaces = lib.mkForce {
        eth1.ipv4.addresses = [{ address = "198.51.100.2"; prefixLength = 24; }];
      };
      networking.firewall.enable = false;
      services.openldap = {
        enable = true;
        urlList = [ "ldaps:///" ];
        settings = {
          attrs = {
            olcTLSCertificateFile = "${certificate}/cert.pem";
            olcTLSCertificateKeyFile = "${certificate}/key.pem";
          };
          children = {
            "cn=schema".includes = map (n: "${pkgs.openldap}/etc/schema/${n}.ldif") [ "core" "cosine" "inetorgperson" ];
            "cn=module{0}".attrs = { objectClass = "olcModuleList"; cn = "module{0}"; olcModuleLoad = [ "memberof" ]; };
            "olcDatabase={1}mdb".attrs = {
              objectClass = [ "olcDatabaseConfig" "olcMdbConfig" ];
              olcDatabase = "{1}mdb";
              olcDbDirectory = "/var/lib/openldap/data";
              olcSuffix = "dc=example,dc=com";
              olcRootDN = "cn=fw,dc=example,dc=com";
              olcRootPW = "service secret";
            };
          };
        };
        declarativeContents."dc=example,dc=com" = ''
          dn: dc=example,dc=com
          objectClass: domain
          dc: example

          dn: uid=bob,dc=example,dc=com
          objectClass: inetOrgPerson
          uid: bob
          cn: Bob
          sn: Bob
          userPassword: bob secret
          memberOf: cn=ops,dc=example,dc=com
        '';
      };
    };
  };

  testScript = common.script + ''
    import base64
    import hmac
    import struct
    import time

    start_all()
    first_login()

    with subtest("directory logins and codes"):
        def settings(c):
            c["interfaces"].append({"name": "eth1", "mode": "static", "address": "198.51.100.1/24"})
            c["dns"]["records"] = [{"name": "ldap.example.com", "ip": "198.51.100.2"}]
            c["ldap"].update({
                "servers": ["ldap.example.com"],
                "ca": directory.succeed("cat ${certificate}/cert.pem"),
                "bind_dn": "cn=fw,dc=example,dc=com",
                "base_dn": "dc=example,dc=com",
            })
            c["ldap_groups"] = [{"group": "CN=ops, DC=example, DC=com", "role": "superuser"}]

        def code(secret):
            # The next one, because the current one may be used up.
            digest = hmac.digest(base64.b32decode(secret), struct.pack(">Q", int(time.time()) // 30 + 1), "sha1")
            at = digest[19] & 15
            return f"{(struct.unpack('>I', digest[at:at + 4])[0] & 0x7FFFFFFF) % 1000000:06}"

        def refused(login):
            firewall.succeed("cat > /tmp/login <<'EOF'\n" + json.dumps(login) + "\nEOF")
            return firewall.succeed("curl -sSk -w '%{http_code}' -H 'Content-Type: application/json' -d @/tmp/login https://127.0.0.1/api/v1/login")

        directory.wait_for_unit("openldap.service")
        api("PUT", "ldap/password", {"password": "service secret"})
        commit(settings)
        found = api("POST", "ldap/test", {"user": "bob"})[0]
        assert found["role"] == "superuser" and found["dn"] == "uid=bob,dc=example,dc=com", found
        bob = {"user": "bob", "password": "bob secret"}
        assert refused({**bob, "password": "wrong"}).endswith("401")
        api("POST", "login", bob)
        assert api("GET", "me")[0]["name"] == "ldap:bob"
        # The firewall's clock decides.
        firewall.succeed(f"date -s @{int(time.time())}")
        secret = api("POST", "me/mfa", {})[0]["secret"]
        api("PUT", "me/mfa", {"code": code(secret)})
        assert "code_needed" in refused(bob)
        assert refused({**bob, "code": "000000"}).endswith("401")
        api("DELETE", "mfa/ldap:bob")
        api("POST", "login", bob)

    with subtest("devices of someone who left"):
        def portal(c):
            c["zones"] = [{"id": "vpn", "name": "VPN"}]
            c["tunnels"] = [{"name": "wg0", "zone": "vpn", "address": "10.8.0.1/24", "port": 51820}]
            c["portal"] = {"tunnel": "wg0", "endpoint": "vpn.example.com"}
        commit(portal)
        api("POST", "login", bob, portal=True)
        api("POST", "devices", {"name": "Phone", "public_key": "TrMvSoP4jYQlY6RIzBgbssQqY3vxI2Pi+y71lOWWXX0="}, portal=True)
        firewall.wait_until_succeeds("wg show wg0 peers | grep -q TrMvSoP4", timeout=10)
        directory.succeed(
            "LDAPTLS_REQCERT=never ${pkgs.openldap}/bin/ldapdelete -x -H ldaps://127.0.0.1 "
            "-D cn=fw,dc=example,dc=com -w 'service secret' uid=bob,dc=example,dc=com"
        )
        # It asks soon after a start, then every five minutes.
        firewall.succeed("systemctl restart phoenixd")
        firewall.wait_for_open_port(443)
        firewall.wait_until_fails("wg show wg0 peers | grep -q TrMvSoP4", timeout=60)
        assert refused(bob).endswith("401")

    with subtest("without the directory, local administrators and the console remain"):
        directory.succeed("systemctl stop openldap")
        assert refused(bob).endswith("503")
        password = firewall.succeed("phoenixd reset-admin").split(" / ")[1].strip()
        api("POST", "login", {"user": "admin", "password": password})
  '';
}
