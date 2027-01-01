import { call } from "./api";
import { home } from "./find";
import type { Kind } from "./sections";
import type { Item } from "./state.svelte";

export type Query = Record<string, string>;
/** More than this does not fit in an address. */
const MAX_PARTS = 200;

/** The single objects behind an object or a group of them. */
function members(kind: Kind, id: string, seen = new Set<string>()): Item[] {
  const found = home(kind, id);
  if (!found || seen.has(id)) return [];
  seen.add(id);
  return found.item.members ? found.item.members.flatMap((m: string) => members(kind, m, seen)) : [found.item];
}

/** The filter of the traffic log that shows the sessions of an object, or why
 *  there is none. `where` is the side an address is on. */
export async function trafficOf(kind: string, id: string, where: string): Promise<Query | string> {
  if (kind === "zone") return { [where]: home("zone", id)?.item.name ?? id };
  if (kind === "app") return { app: id };
  if (kind === "action") return { action: id };
  if (kind === "address") {
    const all = members("address", id);
    if (all.some((a) => a.type === "list")) return "Lists from the web are too long for the log";
    const macs = all.filter((a) => a.type === "mac").map((a) => String(a.value).toLowerCase().replaceAll("-", ":"));
    const leases = macs.length ? (await call<{ mac: string; ip: string }[]>("GET", "leases")).data.filter((l) => macs.includes(l.mac.toLowerCase())).map((l) => l.ip) : [];
    const parts = [...all.filter((a) => a.type !== "mac").map((a) => String(a.value)), ...leases];
    if (!parts.length) return macs.length ? "This device has no address now" : "It has no members";
    return parts.length > MAX_PARTS ? "The group is too large for the log" : { [where]: parts.join(",") };
  }
  if (kind === "service") {
    const all = members("service", id);
    const protocols = new Set(all.map((s) => s.protocol));
    if (protocols.size !== 1) return all.length ? "The log shows one protocol at a time" : "It has no members";
    const ports = all.every((s) => s.ports) ? all.map((s) => s.ports).join(",") : "";
    return { protocol: [...protocols][0], ...(ports && { port: ports }) };
  }
  return "";
}
