import { session, type Area, type Item } from "./state.svelte";

export type Option = [value: string, label: string];
interface Base {
  key: string;
  label: string;
  hint?: string;
  required?: boolean;
  /** Not shown in the table. */
  detail?: boolean;
  /** Part of the form. Without any, the form is in one piece. */
  tab?: string;
  /** Heading over several columns of the table, and the name of this one below it. */
  group?: string;
  short?: string;
  /** What the values are, for colours, icons and explanations. */
  kind?: Kind;
  /** Lists whose items the values name, where `kind` does not say it. */
  names?: string[];
}
export const colors = ["gray", "red", "orange", "yellow", "lime", "green", "teal", "cyan", "blue", "purple", "pink", "brown"];
export type Kind = "tag" | "zone" | "address" | "service" | "app" | "category";
export type Field = Base &
  (
    | { type: "text" | "number" | "password" | "flag" | "lines" | "block" | "color" }
    | { type: "pick"; options: () => Option[] }
    | { type: "many"; options: () => Option[]; any?: boolean }
    /** Small objects, one per line, columns separated by spaces. */
    | { type: "rows"; columns: string[]; list?: string }
  );

export interface Section {
  title: string;
  area: Area;
  fields: Field[];
  /** Starting values. Missing for sections that are a single form. */
  fresh?: Item;
  /** Items have a permanent id. */
  id?: boolean;
  ordered?: boolean;
  /** Only superusers may edit it. */
  superuser?: boolean;
}

/** `social_media` as text. */
export const label = (id: string) => (id === "ai" ? "AI" : (id[0]!.toUpperCase() + id.slice(1)).replaceAll("_", " ").replace(/ dns$/i, " DNS").replace(/^Vpn/, "VPN"));

const items = (key: string): Item[] => session.config[key] ?? [];
const named = (...keys: string[]) => () => keys.flatMap(items).map((x): Option => [x.id, x.name]);
const same = (...values: string[]) => () => values.map((v): Option => [v, v]);
const zones = named("zones");
const addresses = named("addresses", "address_groups");
const services = named("services", "service_groups");

/** Addresses can have tags that are only text, from before tags had colours. */
const anyTags = () => {
  const known = named("tags")();
  const text = new Set(items("addresses").flatMap((a): string[] => a.tags ?? []).filter((t) => !known.some(([id]) => id === t)));
  return [...known, ...[...text].map((t): Option => [t, t])];
};

const name: Field = { key: "name", label: "Name", type: "text", required: true };
/** Built in, like superuser and readonly. */
export const vpnRole: Option = ["vpn", "vpn (only the VPN portal)"];
const disabled: Field = { key: "disabled", label: "Disabled", type: "flag", detail: true };
const tags: Field = { key: "tags", label: "Tags", type: "many", options: named("tags"), kind: "tag", hint: "The first one gives the row its colour. Make tags under Objects > Tags." };
const comment: Field = { key: "comment", label: "Comment", type: "text", detail: true };
const match: Field[] = [
  { key: "from", label: "From zone", type: "many", options: zones, any: true, tab: "Source", group: "Source", short: "Zone", kind: "zone" },
  { key: "source", label: "Source address", type: "many", options: addresses, any: true, tab: "Source", group: "Source", short: "Address", kind: "address" },
  { key: "to", label: "To zone", type: "many", options: zones, any: true, tab: "Destination", group: "Destination", short: "Zone", kind: "zone" },
  { key: "destination", label: "Destination address", type: "many", options: addresses, any: true, tab: "Destination", group: "Destination", short: "Address", kind: "address" },
];
const service: Field = { key: "services", label: "Service", type: "many", options: services, any: true, tab: "Application and service", kind: "service" };
const appFields: Field[] = [
  {
    key: "apps",
    label: "Application",
    type: "many",
    options: () => session.catalog.apps.map((a): Option => [a.id, a.domains.length ? (a.category ? `${a.name} (${categoryName(a.category)})` : a.name) : `${a.name}, protocol`]),
    any: true,
    tab: "Application and service",
    kind: "app",
    hint: "Known after the first packets, which pass. Services are recognised by the host name in TLS, QUIC and HTTP. A protocol such as TLS includes every service that uses it.",
  },
  {
    key: "categories",
    label: "Category",
    type: "many",
    options: () => [...named("url_categories")(), ...session.catalog.categories.map((c): Option => [c, label(c)])],
    any: true,
    tab: "Application and service",
    kind: "category",
    hint: "Your own URL categories and the built-in ones. A rule with applications and categories needs both to match.",
  },
];
export const categoryName = (id: string) => items("url_categories").find((c) => c.id === id)?.name ?? label(id);
const matchAll = { from: ["any"], to: ["any"], source: ["any"], destination: ["any"], services: ["any"] };

export const sections: Record<string, Section> = {
  policy: {
    title: "Security",
    area: "policy",
    id: true,
    ordered: true,
    fresh: { ...matchAll, apps: ["any"], categories: ["any"], action: "allow", log: true },
    fields: [
      { ...name, tab: "General" },
      { ...tags, tab: "General" },
      { ...comment, tab: "General" },
      { ...disabled, tab: "General" },
      ...match,
      ...appFields,
      service,
      { key: "action", label: "Action", type: "pick", options: same("allow", "deny", "reject"), tab: "Action", hint: "“deny” drops without an answer, “reject” tells the sender." },
      { key: "log", label: "Log", type: "flag", tab: "Action", hint: "Show the sessions of this rule under Monitor > Traffic." },
    ],
  },
  nat: {
    title: "NAT",
    area: "nat",
    id: true,
    ordered: true,
    fresh: matchAll,
    fields: [
      { ...name, tab: "General" },
      { ...tags, tab: "General" },
      { ...disabled, tab: "General" },
      ...match.map((f) => ({ ...f, tab: "Original packet" })),
      { ...service, tab: "Original packet" },
      { key: "snat", label: "New source", type: "text", tab: "Translation", group: "Translation", short: "Source", hint: "“interface” or an address. Empty: unchanged." },
      { key: "dnat", label: "New destination", type: "text", tab: "Translation", group: "Translation", short: "Destination", hint: "An address. Empty: unchanged." },
      { key: "dnat_port", label: "New port", type: "number", tab: "Translation", group: "Translation", short: "Port", hint: "Needs exactly one TCP or UDP service." },
    ],
  },
  addresses: {
    title: "Addresses",
    area: "objects",
    id: true,
    fresh: { type: "network" },
    fields: [
      name,
      { key: "type", label: "Type", type: "pick", options: () => [["network", "Host or network"], ["range", "Range"], ["mac", "DHCP client (MAC)"], ["list", "List from the web"]] },
      { key: "value", label: "Value", type: "text", required: true, hint: "10.0.0.5, 10.0.0.0/24, 10.0.0.5-10.0.0.9, 00:50:56:01:02:03 or https://example.com/list.txt with one address or network per line" },
      { ...tags, options: anyTags, hint: "Make tags under Objects > Tags." },
    ],
  },
  address_groups: { title: "Address groups", area: "objects", id: true, fresh: { members: [] }, fields: [name, { key: "members", label: "Members", type: "many", options: addresses, kind: "address" }] },
  services: {
    title: "Services",
    area: "objects",
    id: true,
    fresh: { protocol: "tcp" },
    fields: [name, { key: "protocol", label: "Protocol", type: "pick", options: same("tcp", "udp", "icmp") }, { key: "ports", label: "Ports", type: "text", hint: "80,443,8000-8080. Empty: all." }],
  },
  service_groups: { title: "Service groups", area: "objects", id: true, fresh: { members: [] }, fields: [name, { key: "members", label: "Members", type: "many", options: services, kind: "service" }] },
  url_categories: {
    title: "URL categories",
    area: "objects",
    id: true,
    fresh: {},
    fields: [name, { key: "domains", label: "Domains", type: "lines", required: true, hint: "One per line. example.com also means www.example.com and everything else below it." }],
  },
  applications: {
    title: "Applications",
    area: "objects",
    id: true,
    fresh: { domains: [] },
    fields: [
      name,
      { key: "category", label: "Category", type: "pick", kind: "category", options: () => [["", "None"], ...session.catalog.categories.filter((c) => c !== "uncategorized").map((c): Option => [c, label(c)]), ...named("url_categories")()], hint: "Rules for a category then include it. URL categories with the same domains count as well." },
      { key: "domains", label: "Domains", type: "lines", required: true, hint: "One per line. example.com also means everything below it. The longest name decides, so mail.example.com can be another application, also one within a built-in one." },
    ],
  },
  protection: {
    title: "Protection",
    area: "policy",
    fields: [
      { key: "block_attackers", label: "Block attackers of sites", type: "flag", hint: "Looks for scans, guessed passwords and known attacks in the requests to your web sites, and then drops everything from that address in all zones. Monitor > Blocked shows who." },
      { key: "block_scans", label: "Block port scans", type: "flag", hint: "Who tries 20 closed ports within a minute, in the zones chosen below. Senders can be forged, so list addresses that must always work under Never block." },
      { key: "block_logins", label: "Block failed logins", type: "flag", hint: "After 20 wrong logins to this firewall or the VPN portal within an hour. Networks of interfaces without a zone are never blocked." },
      { key: "block_hours", label: "Hours to block", type: "number", required: true },
      { key: "never_block", label: "Never block", type: "many", options: addresses, kind: "address", hint: "These are not limited either. Include offices and monitoring that use your sites a lot." },
      { key: "limited", label: "Zones", type: "many", names: ["zones"], options: zones, any: true, hint: "Where port scans and the limits below count, for each source address. Programs in inside zones can look like a scan, so the outside is often enough." },
      { key: "new_sessions_per_second", label: "New sessions per second", type: "number", hint: "Twice as many for a moment. Empty: no limit. Many people can share one address." },
      { key: "open_sessions", label: "Open sessions", type: "number", hint: "At the same time. Empty: no limit." },
    ],
  },
  detection: {
    title: "Detection",
    area: "policy",
    fields: [
      { key: "zones", label: "Look at", type: "many", names: ["zones"], options: zones, hint: "Compares the traffic of these zones with rules for known attacks. It sees a copy, so it cannot break traffic, but it needs 300 MB of memory and shares the processor. Inside zones show which computer is meant. Nothing chosen: off." },
      { key: "all_rules", label: "All rules", type: "flag", hint: "Also those that only inform or are often wrong. Needs 600 MB. Otherwise only serious ones with high confidence." },
      { key: "block", label: "Block", type: "flag", hint: "Drop everything from and to the outside address of a serious TCP alert, for the hours set under Protection. The first packets have passed by then." },
      { key: "ignore", label: "Ignored rules", type: "lines", hint: "One number per line, as shown in Monitor > Threats." },
      { key: "source", label: "Source", type: "text", hint: "Web address of a tar.gz file with Suricata rules. Empty: Emerging Threats Open. Fetched every day." },
    ],
  },
  app_id: {
    title: "App-ID",
    area: "policy",
    fields: [
      { key: "all", label: "Look at all traffic", type: "flag", hint: "Then the traffic log shows the application of every allowed session. Without it, only rules with an application or category look, and other sessions take the fast path from their first packet." },
    ],
  },
  interfaces: {
    title: "Interfaces",
    area: "network",
    fresh: { mode: "static", allow: ["ping"] },
    fields: [
      { key: "name", label: "Adapter", type: "pick", tab: "General", options: () => session.adapters.map((a) => [a.name, `${a.name} (${a.mac})`]) },
      { key: "zone", label: "Zone", type: "pick", tab: "General", kind: "zone", options: () => [["", "None (management)"], ...zones()] },
      { key: "mode", label: "Address from", type: "pick", tab: "Address", options: () => [["static", "Fixed"], ["dhcp", "DHCP"]] },
      { key: "address", label: "Address", type: "text", tab: "Address", hint: "10.0.0.1/24. Only when fixed." },
      { key: "second_address", label: "Address of the second firewall", type: "text", tab: "Address", detail: true, hint: "Only with high availability, on interfaces without a zone. In zones, the active firewall has the address." },
      { key: "mtu", label: "MTU", type: "number", tab: "Address", detail: true },
      { key: "limit_in", label: "Limit in (Mbit/s)", type: "number", tab: "Bandwidth", detail: true, hint: "The most that comes in here. On the internet interface this is the download. Set it a little below the speed of the line: computers then get equal shares and calls stay clear. Empty: no limit." },
      { key: "limit_out", label: "Limit out (Mbit/s)", type: "number", tab: "Bandwidth", detail: true, hint: "The most that leaves here, such as the upload." },
      { key: "allow", label: "Reachable here", type: "many", tab: "Access", options: same("ping", "https", "ssh", "dns", "dhcp", "portal"), hint: "Services of the firewall itself. “portal” is the VPN portal, on port 4443." },
      { ...comment, tab: "General" },
    ],
  },
  tunnels: {
    title: "Tunnels",
    area: "network",
    fresh: { name: "wg0", port: 51820, allow: ["ping"] },
    fields: [
      { key: "name", label: "Name", type: "text", required: true, hint: "wg0, wg1 and so on." },
      { key: "zone", label: "Zone", type: "pick", kind: "zone", options: zones },
      { key: "address", label: "Address", type: "text", required: true, hint: "10.8.0.1/24. A network of its own, with room for all peers." },
      { key: "port", label: "UDP port", type: "number", required: true },
      { key: "mtu", label: "MTU", type: "number", detail: true, hint: "Empty: 1420." },
      { key: "allow", label: "Reachable here", type: "many", options: same("ping", "https", "ssh", "dns", "portal"), hint: "Services of the firewall itself." },
      comment,
    ],
  },
  peers: {
    title: "VPN peers",
    area: "network",
    id: true,
    fresh: {},
    fields: [
      name,
      { key: "tunnel", label: "Tunnel", type: "pick", names: ["tunnels"], options: () => items("tunnels").map((t) => [t.name, t.name]) },
      { key: "public_key", label: "Public key", type: "text", required: true, detail: true, hint: "Of the other end. The key of this firewall is under Monitor, VPN." },
      { key: "endpoint", label: "Endpoint", type: "text", hint: "vpn.example.com or 192.0.2.1:51820. Empty: the peer calls this firewall." },
      { key: "networks", label: "Networks", type: "lines", required: true, hint: "One per line. A device: its address in the tunnel, 10.8.0.2/32. A site: also the networks behind it." },
      { key: "keepalive", label: "Keepalive (seconds)", type: "number", detail: true, hint: "25 keeps the way open when this firewall is behind a NAT." },
      disabled,
    ],
  },
  portal: {
    title: "VPN portal",
    area: "network",
    fields: [
      { key: "tunnel", label: "Tunnel", type: "pick", names: ["tunnels"], options: () => [["", "None (the portal is off)"], ...items("tunnels").map((t): Option => [t.name, t.name])], hint: "People add their own devices to it at https://this-firewall:4443, where an interface allows “portal”. They need an account with any role; “vpn” gives nothing else." },
      { key: "endpoint", label: "Address for devices", type: "text", hint: "vpn.example.com or 192.0.2.1:51820. How devices reach this firewall from outside." },
      { key: "networks", label: "Networks", type: "lines", hint: "One per line. What devices send through the VPN. Empty: everything." },
      { key: "dns", label: "DNS servers", type: "lines", hint: "One per line. For the devices, such as the address of the tunnel, which then has to allow “dns”." },
      { key: "max_devices", label: "Devices per person", type: "number", required: true },
    ],
  },
  sites: {
    title: "Web sites",
    area: "network",
    id: true,
    fresh: { certificate: "acme", access: ["any"], hsts: false },
    fields: [
      { ...name, tab: "General" },
      { ...disabled, tab: "General" },
      { key: "hosts", label: "Host names", type: "lines", tab: "General", required: true, hint: "One per line, such as www.example.com. Their DNS entries must lead to this firewall." },
      { key: "path", label: "Path", type: "text", tab: "General", detail: true, hint: "Only what starts with it, such as /app. Empty: everything. The longest match wins." },
      { key: "servers", label: "Servers", type: "lines", tab: "Servers", required: true, hint: "One per line, such as http://10.0.0.5:8080. Requests are spread over all of them." },
      { key: "any_server_certificate", label: "Do not check servers", type: "flag", tab: "Servers", detail: true, hint: "For servers with https and a certificate of their own." },
      { key: "health_path", label: "Health check", type: "text", tab: "Servers", detail: true, hint: "Path that is asked every 5 seconds, such as /health. Servers that do not answer well get no requests." },
      { key: "certificate", label: "Certificate", type: "pick", names: ["certificates"], tab: "General", options: () => [["acme", "Automatic (ACME)"], ...named("certificates")(), ["http", "None, without encryption"]] },
      { key: "access", label: "Allowed clients", type: "many", tab: "Access", options: addresses, any: true, kind: "address" },
      { key: "requests_per_second", label: "Requests per second", type: "number", tab: "Access", detail: true, hint: "For each client address, twice as many for a moment. Empty: no limit." },
      { key: "login_url", label: "Login check", type: "text", tab: "Access", detail: true, hint: "Is asked about each request (forward auth). For authentik: http://10.0.0.9:9000/outpost.goauthentik.io/auth/traefik. Add another site with the path /outpost.goauthentik.io for its login pages." },
      { key: "waf", label: "Look for attacks (WAF)", type: "flag", tab: "Security", detail: true, hint: "Refuses requests that use known weaknesses. Reads requests up to 10 MB and refuses larger ones, so leave it off where people send large files." },
      { key: "hsts", label: "Only encrypted (HSTS)", type: "flag", tab: "Security", detail: true, hint: "Browsers then refuse this site without encryption for a year." },
    ],
  },
  certificates: {
    title: "Certificates",
    area: "network",
    id: true,
    fresh: {},
    fields: [name, { key: "chain", label: "Certificate", type: "block", required: true, detail: true, hint: "In PEM form, followed by the certificates of the authorities in between. Add the private key below the list." }],
  },
  proxy: {
    title: "Settings",
    area: "network",
    fields: [
      { key: "interfaces", label: "Interfaces", type: "many", names: ["interfaces", "tunnels"], options: () => [...items("interfaces"), ...items("tunnels")].filter((i) => i.zone).map((i): Option => [i.name, i.name]), hint: "Ports 80 and 443 of their addresses lead to the web sites. An interface that allows “https” for this web interface cannot be used." },
      { key: "acme_email", label: "Mail address for ACME", type: "text", hint: "The authority may write here about your certificates." },
      { key: "acme_server", label: "ACME server", type: "text", hint: "Empty: Let's Encrypt. By using automatic certificates you accept the terms of the authority. It must reach this firewall on port 80." },
      { key: "acme_ca", label: "CA of the ACME server", type: "block", hint: "In PEM form, for an authority of your own." },
    ],
  },
  zones: { title: "Zones", area: "network", id: true, fresh: {}, fields: [name, { key: "tag", label: "Tag", type: "pick", kind: "tag", options: () => [["", "None (a colour by itself)"], ...named("tags")()], hint: "Gives the zone its colour everywhere. Make tags under Objects > Tags." }] },
  tags: { title: "Tags", area: "objects", id: true, fresh: { color: "blue" }, fields: [name, { key: "color", label: "Colour", type: "color" }] },
  routes: {
    title: "Static routes",
    area: "network",
    fresh: {},
    fields: [
      { key: "destination", label: "Destination", type: "text", required: true, hint: "0.0.0.0/0 is the default route." },
      { key: "gateway", label: "Gateway", type: "text", required: true },
      { key: "metric", label: "Metric", type: "number" },
    ],
  },
  ospf: {
    title: "OSPF",
    area: "network",
    fields: [
      { key: "router_id", label: "Router ID", type: "text", hint: "Written like an address, different on every router. Empty: the address of the first OSPF interface." },
      { key: "authenticate", label: "Password", type: "flag", hint: "Neighbours need the same password (MD5). Set it below." },
      { key: "announce_static", label: "Announce static routes", type: "flag", hint: "Also the networks of VPN peers. Never those of management interfaces." },
      { key: "announce_default", label: "Announce the default route", type: "flag", hint: "Others send internet traffic here, while there is a default route." },
    ],
  },
  ospf_interfaces: {
    title: "OSPF interfaces",
    area: "network",
    fresh: { area: "0.0.0.0" },
    fields: [
      { key: "interface", label: "Interface", type: "pick", names: ["interfaces", "tunnels"], options: () => [...items("interfaces").filter((i) => i.zone), ...items("tunnels")].map((i): Option => [i.name, i.name]) },
      { key: "area", label: "Area", type: "text", required: true, hint: "0.0.0.0 is the backbone." },
      { key: "cost", label: "Cost", type: "number", hint: "Lower is better. Empty: by speed." },
      { key: "passive", label: "Passive", type: "flag", hint: "Announce this network, but accept no neighbours. For networks with users." },
      { key: "dead_seconds", label: "Neighbour is gone after (seconds)", type: "number", detail: true, hint: "Empty: 40. A multiple of 4, the same for all routers on this network." },
    ],
  },
  dhcp: {
    title: "DHCP",
    area: "network",
    fresh: { lease_seconds: 3600, register_names: true },
    fields: [
      { key: "interface", label: "Interface", type: "pick", names: ["interfaces", "tunnels"], options: () => items("interfaces").filter((i) => i.address).map((i) => [i.name, i.name]) },
      { key: "ranges", label: "Ranges", type: "lines", hint: "One per line: 10.0.0.100-10.0.0.200" },
      { key: "gateway", label: "Gateway", type: "text", hint: "Empty: this firewall.", detail: true },
      { key: "dns", label: "DNS servers", type: "lines", hint: "One per line. Empty: this firewall.", detail: true },
      { key: "domain", label: "Domain", type: "text" },
      { key: "register_names", label: "Names in DNS", type: "flag", hint: "Clients become reachable as name.domain. Needs a domain." },
      { key: "lease_seconds", label: "Lease (seconds)", type: "number" },
      { key: "reservations", label: "Reservations", type: "rows", columns: ["mac", "ip", "hostname"], hint: "One per line: MAC address hostname" },
    ],
  },
  dns: {
    title: "DNS",
    area: "network",
    fields: [
      { key: "forwarders", label: "Forwarders", type: "lines", hint: "One per line. Empty: ask the root servers directly." },
      { key: "unsigned", label: "Accept unsigned answers", type: "flag", hint: "Names are checked by their signatures (DNSSEC). If no name works although the forwarders answer, they do not deliver signatures. Use others, or turn the check off here: forged answers are then not noticed." },
      { key: "zones", label: "Domain forwarding", type: "rows", columns: ["domain", "servers"], list: "servers", hint: "One per line: domain server,server" },
      { key: "records", label: "Local records", type: "rows", columns: ["name", "ip"], hint: "One per line: name address" },
    ],
  },
  device: {
    title: "General",
    area: "device",
    fields: [
      { key: "hostname", label: "Host name", type: "text", required: true },
      { key: "ntp", label: "Time servers", type: "lines", hint: "One per line." },
      { key: "require_codes", label: "Require login codes", type: "flag", hint: "Whoever has none must set them up at the next login. API tokens need none. Only a superuser can change this." },
    ],
  },
  ha: {
    title: "High availability",
    area: "device",
    fields: [
      {
        key: "link",
        label: "Link",
        type: "pick",
        names: ["interfaces"],
        options: () => [["", "None (a single firewall)"], ...items("interfaces").filter((i) => !i.zone).map((i): Option => [i.name, i.name])],
        hint: "An interface without a zone, with an address for each firewall. Best a network of its own: whoever is on it can disturb the pair.",
      },
      { key: "second_hostname", label: "Host name of the second firewall", type: "text" },
    ],
  },
  roles: {
    title: "Roles",
    area: "device",
    id: true,
    fresh: { edit: [] },
    fields: [name, { key: "edit", label: "May edit", type: "many", options: same("policy", "nat", "objects", "network", "device"), hint: "“device” includes these roles. Everyone can read everything." }],
  },
  ldap: {
    title: "LDAP",
    area: "device",
    superuser: true,
    fields: [
      { key: "servers", label: "Servers", type: "lines", hint: "One per line, tried in order: ipa.example.com or ipa.example.com:636. Empty: only local administrators." },
      { key: "tls", label: "Encryption", type: "pick", options: () => [["ldaps", "LDAPS"], ["starttls", "StartTLS"]] },
      { key: "ca", label: "CA certificate", type: "block", hint: "PEM text. Empty: public certificate authorities." },
      { key: "bind_dn", label: "Bind account", type: "text", hint: "uid=firewall,cn=sysaccounts,cn=etc,dc=example,dc=com" },
      { key: "base_dn", label: "Search base", type: "text", hint: "cn=users,cn=accounts,dc=example,dc=com" },
      { key: "user_attribute", label: "Login attribute", type: "text", required: true, hint: "uid, or sAMAccountName for Active Directory." },
    ],
  },
  ldap_groups: {
    title: "LDAP groups",
    area: "device",
    superuser: true,
    ordered: true,
    fresh: { role: "readonly" },
    fields: [
      { key: "group", label: "Group", type: "text", required: true, hint: "cn=admins,cn=groups,cn=accounts,dc=example,dc=com. The first line with a group of the user counts." },
      { key: "role", label: "Role", type: "pick", names: ["roles"], options: () => [["superuser", "superuser"], ["readonly", "readonly"], vpnRole, ...named("roles")()] },
    ],
  },
  email: {
    title: "Email",
    area: "device",
    superuser: true,
    fields: [
      { key: "server", label: "Mail server", type: "text", hint: "smtp.example.com or smtp.example.com:2525. It gets a message when an alert begins and when it is over. Empty: off." },
      { key: "security", label: "Encryption", type: "pick", options: () => [["starttls", "StartTLS"], ["tls", "TLS"], ["none", "none"]], hint: "The usual port is 587 with StartTLS, 465 with TLS, or 25 without." },
      { key: "ca", label: "CA certificate", type: "block", hint: "PEM text. Empty: public certificate authorities." },
      { key: "user", label: "User name", type: "text", hint: "Empty: no login." },
      { key: "from", label: "Sender", type: "text", hint: "firewall@example.com" },
      { key: "to", label: "Recipients", type: "lines", hint: "One address per line." },
    ],
  },
  syslog: {
    title: "Syslog",
    area: "device",
    superuser: true,
    fields: [
      { key: "servers", label: "Servers", type: "lines", hint: "One per line: log.example.com or 10.0.0.5:1514. Each gets everything. The usual port is 514, or 6514 with TLS." },
      { key: "transport", label: "Transport", type: "pick", options: () => [["tcp", "TCP"], ["tls", "TLS"], ["udp", "UDP"]] },
      { key: "ca", label: "CA certificate", type: "block", hint: "PEM text, only for TLS. Empty: public certificate authorities." },
      { key: "traffic", label: "Traffic log", type: "flag", hint: "Also send every logged session when it ends. The audit log and alerts are always sent." },
    ],
  },
};

/** Pages that are not part of the candidate. */
export const otherPages: Record<string, { title: string; superuser?: boolean }> = {
  dashboard: { title: "Dashboard" },
  activity: { title: "Activity" },
  traffic: { title: "Traffic" },
  requests: { title: "Site requests" },
  blocked: { title: "Blocked" },
  threats: { title: "Threats" },
  lists: { title: "Address lists" },
  leases: { title: "DHCP leases" },
  vpn: { title: "VPN" },
  devices: { title: "VPN devices" },
  routing: { title: "OSPF" },
  health: { title: "System" },
  sessions: { title: "Sessions" },
  capture: { title: "Packet capture", superuser: true },
  test: { title: "Policy test" },
  versions: { title: "Versions" },
  releases: { title: "Releases" },
  admins: { title: "Administrators", superuser: true },
  audit: { title: "Audit log", superuser: true },
};

export const itemName = (x: Item): string => x.name ?? x.interface ?? x.group ?? x.destination ?? "";
/** What others call an item by. */
export const keyOf = (x: Item): string => x.id ?? itemName(x);
/** An id for a new item. Logs show the one of an application, so it is readable. */
export function freshId(page: string, name: string): string {
  const base = name.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 28).replace(/_+$/, "");
  if (page !== "applications" || !base) return newId();
  const taken = new Set(["any", ...session.catalog.apps.map((a) => a.id)]);
  if (!taken.has(base)) return base;
  let n = 2;
  while (taken.has(`${base}_${n}`)) n++;
  return `${base}_${n}`;
}
export const newId = () => "o" + Array.from(crypto.getRandomValues(new Uint8Array(6)), (b) => b.toString(16).padStart(2, "0")).join("");

/** Text of one table cell. */
export function cell(f: Field, x: Item): string {
  const v = x[f.key];
  if (v === undefined || v === null) return f.type === "many" && f.any ? "any" : "";
  switch (f.type) {
    case "flag":
      return v ? "yes" : "";
    case "rows":
      return v.length ? String(v.length) : "";
    case "many": {
      const names = new Map(f.options());
      return v.map((id: string) => names.get(id) ?? id).join(", ");
    }
    case "pick":
      return f.key === "name" ? v : (new Map(f.options()).get(v) ?? v);
    default:
      return Array.isArray(v) ? v.join(", ") : String(v);
  }
}

/** More about an object that a rule names, such as its address. */
export function describe(kind: Kind, id: string): string {
  const find = (key: string) => items(key).find((x) => x.id === id);
  if (kind === "address") {
    const a = find("addresses");
    return a ? String(a.value) : (find("address_groups")?.members ?? []).map(nameOf).join(", ");
  }
  if (kind === "service") {
    const s = find("services");
    return s ? `${s.protocol}${s.ports ? " " + s.ports : ""}` : (find("service_groups")?.members ?? []).map(nameOf).join(", ");
  }
  if (kind === "app") return session.catalog.apps.find((a) => a.id === id)?.domains.join(", ") ?? "";
  if (kind === "zone") return "";
  if (kind === "category") return (find("url_categories")?.domains ?? []).join(", ");
  return "";
}
/** The name of anything with an id in the candidate. */
export function nameOf(id: string): string {
  for (const list of Object.values(session.config)) {
    const found = Array.isArray(list) && list.find((x) => x?.id === id);
    if (found) return found.name ?? id;
  }
  return id;
}

/** Form values are text where the input is text. */
export function toForm(fields: Field[], x: Item): Item {
  const out: Item = {};
  for (const f of fields) {
    const v = x[f.key];
    if (f.type === "flag") out[f.key] = !!v;
    else if (f.type === "many") out[f.key] = [...(v ?? (f.any ? ["any"] : []))];
    else if (f.type === "lines") out[f.key] = (v ?? []).join("\n");
    else if (f.type === "rows") out[f.key] = (v ?? []).map((r: Item) => f.columns.map((c) => (c === f.list ? r[c].join(",") : (r[c] ?? ""))).join(" ").trim()).join("\n");
    else if (f.type === "pick") out[f.key] = v ?? f.options()[0]?.[0] ?? "";
    else out[f.key] = v ?? "";
  }
  return out;
}

/** Reads the form back. Empty values are left out, as the API expects. */
export function fromForm(fields: Field[], form: Item): Item {
  const out: Item = {};
  const lines = (s: string) => s.split("\n").map((l) => l.trim()).filter(Boolean);
  for (const f of fields) {
    const v = form[f.key];
    if (f.type === "flag" || f.type === "many" || f.type === "color") out[f.key] = v;
    else if (f.type === "lines") out[f.key] = lines(v);
    else if (f.type === "rows")
      out[f.key] = lines(v).map((l) => {
        const parts = l.split(/\s+/);
        if (parts.length > f.columns.length) throw new Error(`${f.label}: too many columns in “${l}”`);
        return Object.fromEntries(f.columns.slice(0, parts.length).map((c, i) => [c, c === f.list ? parts[i]!.split(",").filter(Boolean) : parts[i]]));
      });
    else if (f.type === "number") out[f.key] = v === "" || v === null ? undefined : Number(v);
    else out[f.key] = v.trim() || undefined;
  }
  return out;
}
