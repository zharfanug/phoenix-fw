//! Checks directory logins against a real OpenLDAP server.
//!
//! Needs slapd, so it only runs through tests/run.sh.

use phoenixd::{
    devices,
    directory::{self, Error, Found},
    model::{Config, Ldap},
};
use serde_json::{Value, json};
use std::{
    fs,
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    thread::sleep,
    time::Duration,
};

const SECRET: &str = "service secret";

const ENTRIES: &str = "
dn: dc=example,dc=com
objectClass: domain

dn: ou=people,dc=example,dc=com
objectClass: organizationalUnit

dn: ou=guests,dc=example,dc=com
objectClass: organizationalUnit

dn: cn=Bob,ou=people,dc=example,dc=com
objectClass: inetOrgPerson
uid: bob
sn: Bob
userPassword: bob secret

dn: cn=Eve,ou=people,dc=example,dc=com
objectClass: inetOrgPerson
uid: eve
sn: Eve
userPassword: eve secret

dn: cn=Twin,ou=people,dc=example,dc=com
objectClass: inetOrgPerson
uid: twin
sn: Twin

dn: cn=Twin,ou=guests,dc=example,dc=com
objectClass: inetOrgPerson
uid: twin
sn: Twin

dn: cn=Net Admins,dc=example,dc=com
objectClass: groupOfNames
member: cn=Bob,ou=people,dc=example,dc=com
";

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Starts a server for `localhost` and returns its certificate.
fn start(dir: &std::path::Path) -> (Server, String) {
    let c = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let d = dir.display();
    fs::write(dir.join("cert"), c.cert.pem()).unwrap();
    fs::write(dir.join("key"), c.signing_key.serialize_pem()).unwrap();
    fs::write(dir.join("entries"), ENTRIES).unwrap();
    fs::create_dir(dir.join("db")).unwrap();
    let conf = format!(
        "include /etc/ldap/schema/core.schema\ninclude /etc/ldap/schema/cosine.schema\ninclude /etc/ldap/schema/inetorgperson.schema\n\
         modulepath /usr/lib/ldap\nmoduleload back_mdb\nmoduleload memberof\n\
         TLSCertificateFile {d}/cert\nTLSCertificateKeyFile {d}/key\n\
         database mdb\nsuffix dc=example,dc=com\nrootdn cn=fw,dc=example,dc=com\nrootpw \"{SECRET}\"\ndirectory {d}/db\noverlay memberof\n"
    );
    fs::write(dir.join("conf"), conf).unwrap();
    let urls = "ldap://localhost:3890 ldaps://localhost:6360";
    let server = Server(Command::new("slapd").args(["-d", "0", "-f"]).arg(dir.join("conf")).args(["-h", urls]).spawn().unwrap());
    for _ in 0..100 {
        if TcpStream::connect("localhost:6360").is_ok() {
            break;
        }
        sleep(Duration::from_millis(50));
    }
    let add = Command::new("ldapadd")
        .args(["-x", "-H", "ldap://localhost:3890", "-D", "cn=fw,dc=example,dc=com", "-w", SECRET, "-f"])
        .arg(dir.join("entries"))
        .output()
        .unwrap();
    assert!(add.status.success(), "{}", String::from_utf8_lossy(&add.stderr));
    (server, c.cert.pem())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs slapd"]
async fn real_directory() {
    let dir = tempfile::tempdir().unwrap();
    let (_server, ca) = start(dir.path());
    let base = json!({
        "servers": ["localhost:6360"], "ca": ca,
        "bind_dn": "cn=fw,dc=example,dc=com", "base_dn": "dc=example,dc=com",
    });
    let with = |key: &str, v: Value| -> Ldap {
        let mut c = base.clone();
        c[key] = v;
        serde_json::from_value(c).unwrap()
    };
    let c = with("tls", json!("ldaps"));
    let bob = Found { dn: "cn=Bob,ou=people,dc=example,dc=com".into(), groups: vec!["cn=Net Admins,dc=example,dc=com".into()] };

    assert_eq!(directory::find(&c, SECRET, "bob", Some("bob secret")).await.unwrap(), bob);
    assert_eq!(directory::find(&c, SECRET, "BOB", None).await.unwrap(), bob);
    assert_eq!(directory::find(&c, SECRET, "eve", Some("eve secret")).await.unwrap().groups, Vec::<String>::new());
    for (user, password) in [
        ("bob", "eve secret"),
        ("bob", ""),
        ("nobody", "bob secret"),
        ("", "bob secret"),
        // Not a pattern, and not a piece of a filter.
        ("*", "bob secret"),
        ("b*", "bob secret"),
        ("eve)(uid=bob", "bob secret"),
    ] {
        assert_eq!(directory::find(&c, SECRET, user, Some(password)).await, Err(Error::WrongLogin), "{user:?} {password:?}");
    }

    // Who still has a role may keep VPN devices.
    let mut config = Config::empty("fw".parse().unwrap());
    config.ldap = c.clone();
    config.ldap_groups = serde_json::from_value(json!([{"group": "CN=Net Admins,DC=example,DC=com", "role": "vpn"}])).unwrap();
    for (owner, want) in [("ldap:bob", Some(true)), ("ldap:eve", Some(false)), ("ldap:gone", Some(false))] {
        assert_eq!(devices::may_connect(&config, SECRET, owner).await, want, "{owner}");
    }
    assert_eq!(devices::may_connect(&config, "wrong", "ldap:bob").await, None);

    let mut starttls = with("tls", json!("starttls"));
    starttls.servers = vec!["localhost:3890".parse().unwrap()];
    assert_eq!(directory::find(&starttls, SECRET, "bob", Some("bob secret")).await.unwrap(), bob);

    // Nothing is sent to a server that cannot prove its name.
    let other = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap().cert.pem();
    let mut other_starttls = starttls.clone();
    other_starttls.ca = other.clone();
    for (c, secret, user, want) in [
        (with("ca", json!(other)), SECRET, "bob", "certificate"),
        (other_starttls, SECRET, "bob", "certificate"),
        (with("servers", json!(["127.0.0.1:6360"])), SECRET, "bob", "certificate"),
        (with("servers", json!(["localhost:3890"])), SECRET, "bob", "localhost:3890"),
        (c.clone(), "wrong", "bob", "bind account was refused"),
        (c.clone(), "", "bob", "not set"),
        (c.clone(), SECRET, "twin", "several users"),
    ] {
        match directory::find(&c, secret, user, Some("bob secret")).await {
            Err(Error::Failed(e)) => assert!(e.contains(want), "wanted {want:?}, got {e:?}"),
            r => panic!("wanted {want:?}, got {r:?}"),
        }
    }

    // One server is off, the next one hangs, the third answers.
    let _hangs = TcpListener::bind("127.0.0.1:6361").unwrap();
    let c = with("servers", json!(["localhost:1", "127.0.0.1:6361", "localhost:6360"]));
    assert_eq!(directory::find(&c, SECRET, "bob", Some("bob secret")).await.unwrap(), bob);
    assert_eq!(directory::find(&c, SECRET, "bob", Some("wrong")).await, Err(Error::WrongLogin));
}
