# Phoenix FW

A next-generation firewall appliance for virtual machines, on NixOS.

Status: early development, not ready for production.

## What works
- Zones, address and service objects, security rules, NAT, static routes, tags with colours
- DHCP and DNS servers, time synchronisation
- Rules that follow a DHCP client by its MAC, DNS names for DHCP clients
- Address lists from the web, such as lists of attackers or the networks of a country
- Edit a candidate, compare, commit. A commit can undo itself unless confirmed
- Every version is kept and can be loaded, downloaded and restored
- Traffic log with search, sums by application, source, destination and rule, policy
  test, packet capture
- First and last use of each rule, search across the whole configuration
- Administrators from LDAP (FreeIPA, Active Directory) by group, login codes (TOTP)
- Alerts, also by email, syslog forwarding (UDP, TCP, TLS), metrics for Prometheus
- Two firewalls as a pair: when one fails, the other goes on with the same sessions
- Rules by application and web category (App-ID), without decryption
- Web sites published through a reverse proxy, with automatic certificates (ACME)
- Protection for sites: attackers are blocked, a web application firewall (CrowdSec),
  limits for each source address
- Bandwidth limits for interfaces, with equal shares for the computers behind them
- Detection of known attacks in the traffic of chosen zones (Suricata)
- VPN between sites and for devices (WireGuard), with a portal where people add their
  own devices. OSPF, also through tunnels
- Signed upgrades. A release that does not start is replaced by the old one
- Web interface and REST API, administrators with roles, API tokens, audit log

## Build
Needs Docker and KVM.

    nix/run.sh ova      # result/phoenix-fw.ova for vSphere
    nix/run.sh image    # result/phoenix-fw.qcow2 for Proxmox

## Install
**vSphere:** deploy the OVA. Host name, password, address and SSH key are asked
during deployment.

**Proxmox:** copy the qcow2 to the host, then

    qm create 100 --name phoenix-fw --ostype l26 --machine q35 --bios ovmf \
      --cpu host --cores 2 --memory 2048 --agent 1 --scsihw virtio-scsi-single \
      --efidisk0 local-lvm:0,efitype=4m,pre-enrolled-keys=0 \
      --scsi0 local-lvm:0,import-from=/path/phoenix-fw.qcow2,discard=on \
      --boot order=scsi0 --net0 virtio,bridge=vmbr0

The first adapter is for management. Without more settings it uses DHCP, and the
console shows the address and the first password. To choose them yourself, add a
cloud-init drive before the first start:

    qm set 100 --ide2 local-lvm:cloudinit --cipassword 'a long password' \
      --ipconfig0 ip=192.0.2.10/24,gw=192.0.2.1 --sshkeys ~/.ssh/id_ed25519.pub

The VM name becomes the host name, and the user is always `admin`.

## VPN
WireGuard connects sites and single devices. A tunnel has a zone like any interface,
so the policy decides what may pass.

1. Under Network > Tunnels add `wg0` with a zone and an address in a network of its
   own, such as `10.8.0.1/24`.
2. Under Network > VPN peers add the other end: its public key, and its networks. For
   a device that is its address in the tunnel, `10.8.0.2/32`. For a site, add the
   networks behind it; the firewall then sends them there.
3. Add rules between the zones, and commit.
4. On the other end enter the public key under Monitor > VPN, and the address and UDP
   port of this firewall. One side of each pair needs an endpoint.

The private key stays on the firewall. It is in the backup of neither the
configuration nor the versions, so a new firewall has a new key. A pair shares one.

### Portal
People can add their own phones and computers at `https://<firewall>:4443`.

1. Under Network > VPN portal choose the tunnel, and the address where devices reach
   this firewall.
2. Allow `portal` on the interfaces where the page may be opened. It gives no way to
   the administration, which is `https`.
3. Give people an account: with the role `vpn` under Device > LDAP groups, or as a
   local account under Device > Administrators. Other roles can use the portal too.
4. Add rules from the zone of the tunnel, and commit.

The browser makes the key of a device and shows it once, as a QR code and a file. The
firewall only gets the public half. Devices work at once, without a commit, and are
listed under Monitor > VPN devices. When the directory no longer gives someone a role,
their devices are blocked within about five minutes. While no directory server answers,
nothing changes.

## Applications
A security rule can ask for applications and categories, besides addresses and ports:
block YouTube, allow only SSH and DNS, or allow web sites of your own list. The host
name comes from TLS, QUIC and HTTP; protocols such as SSH, RDP or BitTorrent are
recognised by their first bytes. Nothing is decrypted.

- The list of services is built in (`src/apps/catalog.txt`). Add your own under
  Objects > Applications: a name and its domains. Rules, the traffic log and Activity then
  use it like the others. The longest domain decides.
- Import takes a CSV file (`name,category,domains`, spaces between domains) or the JSON
  file that Export makes, and shows what would change first.
- Objects > URL categories groups domains without naming an application.
- The first packets of a session pass until it is known, usually with the third packet.
  Then the first rule that matches decides, as always. What is refused at that point gets
  an answer, so programs do not wait.
- A protocol includes the services that use it: a rule for "TLS" also matches YouTube.
  Put the rule that blocks first.
- Sessions that nothing recognises are "Unknown TCP" or "Unknown UDP". They only pass if
  a rule names them or asks for no application.
- Rules without applications do not look into packets. Policies > App-ID turns that on
  for all allowed traffic, so the log shows it.
- A client can lie about the host name, and Encrypted Client Hello hides it. Block the
  category "VPN and proxy" and DNS over HTTPS where that matters. Only the first host
  name of a session counts.

## Web sites
Under Sites, the firewall passes web sites on to servers behind it, by host name and path
(HTTP/1.1, HTTP/2, HTTP/3). Choose the interfaces under Settings. Ports 80 and 443 there
then lead to the sites, so such an interface cannot offer the web interface of the
firewall.

- Certificates come from Let's Encrypt or another ACME server, which must reach port 80.
  If that fails, the firewall raises an alert and asks again every 20 minutes. You can
  also add your own. Private keys are kept outside the configuration.
- For each site: allowed client addresses, requests per second, a login check (forward
  auth, such as authentik), HSTS, several servers with a health check.
- A new server gets requests until its first health check, up to 5 seconds later.
- The firewall itself connects to the servers, so security rules do not apply to sites.
  Servers see the firewall as client, and the real one in `X-Forwarded-For`.
- Header names with underscores are removed when they look like another header.
- Monitor > Site requests shows every request, without the part of the address after `?`.
- A pair shares certificates. Open connections to sites end when the other one takes over.

## Protection
Policies > Protection:

- Block attackers: CrowdSec reads the requests to your web sites. Scans, guessed
  passwords and known attacks get an address blocked in all zones, for some hours.
  Monitor > Blocked shows who and why, and can block or unblock by hand.
- Block port scans: who tries 20 closed ports within a minute, in the zones you choose.
  Senders can be forged, so list what must always work under Never block.
- Block failed logins: after 20 wrong logins to the firewall or the VPN portal within an
  hour.
- Limits: new sessions per second and open sessions, for each source address. A commit
  starts counting again.
- Never block: addresses that neither counts for. The firewall, its gateways and
  the networks of interfaces without a zone are always spared.

A block also ends the sessions that are open. The list survives a restart, and a pair
shares it.

"Look for attacks" in a site turns on the web application firewall. It refuses requests
that use known weaknesses, and requests over 10 MB. While it does not run, the site
answers 503.

The rules are part of each release, and the firewall sends nothing to CrowdSec.

## Detection
Policies > Detection compares the traffic of chosen zones with rules for known attacks.
Monitor > Threats shows what was found, and syslog gets it too. It is off until a zone
is chosen.

- It sees a copy of the packets, so a fault in it does not stop traffic. It shares the
  processor with the firewall, at low priority, and under high load it misses packets.
- "Block" puts the outside address of a serious TCP alert on the list of blocked
  addresses. The first packets have passed by then. Outside is what is neither a private
  network nor an interface network without a gateway. If the internet interface gets its
  address by DHCP, choose inside zones: attacks on that address are shown, not blocked.
- The rules are Emerging Threats Open, fetched every day from their web site. Another
  source can be set. By default only serious rules with high confidence are used, which
  needs about 300 MB of memory; all rules need about 600 MB.
- It reads the first 1 MB of each direction of a session. Encrypted content is not seen,
  only names and addresses. Tunnels are not looked at.
- In a pair only the active firewall looks, and each keeps its own log.

## Bandwidth limits
Network > Interfaces, "Limit in" and "Limit out", in Mbit/s. On the internet interface
these are download and upload. Set them a little below the speed of the line. Then the
queue is here and not at the provider: each computer gets an equal share, however many
connections it opens, and calls stay clear during large downloads.

- Out, packets marked for priority (DSCP) go first, such as those of phones.
- Limits are for interfaces, not for rules or tunnels.

## DNS
The firewall checks the signatures of names (DNSSEC). A forwarder that does not deliver
them breaks all names. Then use another one, or turn on Network > DNS, "Accept unsigned
answers".

## Address lists
An address of the type "List from the web" holds what a web address publishes: one
address, network or range per line; comments and further columns are ignored. Use it in
rules like any other address. The firewall fetches it every hour, and keeps the last
content while that fails. Monitor > Address lists shows the state and can fetch at once.

- At most 100,000 entries. IPv6 and anything larger than a /8 is left out.
- Until the first fetch the list is empty: a rule that denies it denies nothing.
- A change counts for new sessions. Open ones go on.
- Lists do not work for the access to sites and for Never block.

## OSPF
Add interfaces and tunnels under Network > OSPF interfaces. They need a zone. Networks
with users should be passive: announced, but without neighbours. What neighbours and
routes there are is under Monitor > OSPF.

- Set a password if anyone else can reach these networks. Whoever can speak OSPF there
  can redirect traffic.
- A tunnel with OSPF may have only one peer, and accepts any address from it. The
  policy still decides what passes.
- Changing these settings makes neighbours start over, which takes some seconds.
- Of a pair, only the active firewall takes part.

## Two firewalls
One is active, the other takes over within about 4 seconds, with the same addresses,
sessions, DHCP leases, configuration and administrators. You need two VMs with the
same adapters in the same order, on different hosts, and one more network between them.

1. On the first, add an interface without a zone for the link, with an address for
   each firewall, such as `169.254.7.1/30` and `169.254.7.2/30`. Give the other
   interfaces without a zone a second address too, or use DHCP there. They are the way
   around a broken link: without one, both firewalls become active when it breaks. Interfaces in zones need fixed
   addresses; the active firewall has them.
2. Under Device > High availability choose the link and the second host name. Commit.
   Traffic stops for a few seconds.
3. Press "Let a firewall join" and enter the code on the second one, on the same page.

Changes are made on the active firewall and copied when they are committed, or
confirmed if they had a time limit. The logs and the use of rules stay on each firewall.

To upgrade without an interruption, upgrade the standby one, suspend the active one,
and then upgrade that. To go back to one firewall, delete the other VM first and then
turn high availability off.

## Upgrade
Under Device > Releases, install an `.upgrade` file and restart. Only files signed
with a key in `nix/upgrade-keys` are accepted. To sign your own builds, make a key,
put its public half in that file, and build your images with it:

    openssl genpkey -algorithm ed25519 -out key.pem
    openssl pkey -in key.pem -pubout -outform DER | tail -c 32 | od -An -v -tx1 | tr -d ' \n'
    nix/run.sh upgrade key.pem    # result/phoenix-fw.upgrade

## Monitoring
Monitor > Sessions shows every open session with its traffic and rate, and can end them.
A TCP connection that was ended stays dead; the program has to connect again, which the
rules decide as always. The age, rule, zones and application are only known for sessions that
a rule logs.

`https://<firewall>/api/v1/metrics` serves Prometheus. Create an API token with the
role `readonly` and use it as bearer token. Syslog servers are set under Device >
Syslog; messages follow RFC 5424 with JSON as text.

Device > Email sends a message when an alert begins and when it is over. While the mail
server does not answer, alerts wait and then arrive together. In a pair, each firewall
sends its own.

## Locked out?
Log in on the console as `admin` and run `sudo phoenixd reset-admin`. It prints a
new password for the web interface and turns the login codes of `admin` off.

## Test
    tests/run.sh        # unit tests, packets through real rules, a real LDAP server
    nix/run.sh check    # virtual networks: a gateway, directory logins, a pair, VPN, App-ID, sites
    nix/run.sh boot     # the disk image: boot, login, resize, upgrades

## License
[GNU AGPL-3.0](LICENSE)

The icons of the web interface are from [Lucide](https://lucide.dev), under the
[ISC license](web/public/icons-license.txt).
