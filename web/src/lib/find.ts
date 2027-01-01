import { covers, range } from "./address";
import { cell, itemName, keyOf, otherPages, sections, type Field, type Kind } from "./sections";
import { session, type Item } from "./state.svelte";

/** Where the things are that fields name. */
export const homes: Partial<Record<Kind, string[]>> = {
  zone: ["zones"],
  tag: ["tags"],
  address: ["addresses", "address_groups"],
  service: ["services", "service_groups"],
  category: ["url_categories"],
  app: ["applications"],
};
/** The list and the item behind a value. Built-in ones have none. */
export function home(kind: Kind, id: string): { page: string; item: Item } | null {
  for (const page of homes[kind] ?? []) {
    const item = (session.config[page] as Item[] | undefined)?.find((x) => x.id === id);
    if (item) return { page, item };
  }
  return null;
}

export interface Found {
  page: string;
  /** Missing on pages that are a single form. */
  item?: Item;
  index: number;
  /** Where in the item, and what is there. */
  label: string;
  text: string;
}

/** Everything in the candidate with fields: items of lists, and forms. */
function* all(): Generator<Omit<Found, "label" | "text"> & { fields: Field[]; value: Item }> {
  for (const [page, s] of Object.entries(sections)) {
    if (s.fresh) for (const [index, item] of ((session.config[page] ?? []) as Item[]).entries()) yield { page, item, index, fields: s.fields, value: item };
    else yield { page, index: -1, fields: s.fields, value: page === "device" ? session.config : (session.config[page] ?? {}) };
  }
}

/** What names this item. */
export function uses(page: string, item: Item): Found[] {
  const key = keyOf(item);
  const out: Found[] = [];
  for (const { fields, value, ...at } of all())
    for (const f of fields) {
      if (!(f.names ?? (f.kind && homes[f.kind]))?.includes(page)) continue;
      const v = value[f.key];
      if (v === key || (Array.isArray(v) && v.includes(key))) out.push({ ...at, label: f.label, text: cell(f, value) });
    }
  return out;
}

/** Looks for a text everywhere. An address also finds the networks around it. */
export function find(text: string): { pages: [string, string][]; items: Found[] } {
  const want = text.trim().toLowerCase();
  if (!want) return { pages: [], items: [] };
  const allowed = ([key]: [string, unknown]) => !otherPages[key]?.superuser || session.me?.rights.superuser;
  const pages = Object.entries({ ...otherPages, ...sections })
    .filter(allowed)
    .map(([key, p]): [string, string] => [key, p.title])
    .filter(([, title]) => title.toLowerCase().includes(want));
  const ip = range(want);
  const ranked: [number, Found][] = [];
  for (const { fields, value, ...at } of all()) {
    let best: [number, Found] | null = null;
    for (const f of fields) {
      if (f.type === "block" || f.type === "password" || f.type === "flag") continue;
      const shown = f.type === "rows" ? (value[f.key] ?? []).map((r: Item) => Object.values(r).flat().join(" ")).join(", ") : cell(f, value);
      const lower = shown.toLowerCase();
      let rank = !lower.includes(want) ? 9 : at.item && lower === want && shown === itemName(at.item) ? 0 : lower === want ? 1 : lower.startsWith(want) ? 2 : 3;
      let label = f.label;
      if (ip && rank > 1 && /\d\.\d/.test(shown) && shown.split(", ").some((t: string) => covers(range(t) ?? [1, 0], ip))) {
        [rank, label] = [Math.min(rank, 4), `${f.label} contains it`];
      }
      if (rank < (best?.[0] ?? 9)) best = [rank, { ...at, label, text: shown }];
    }
    if (best) ranked.push(best);
  }
  // Things themselves before what names them.
  return { pages, items: ranked.sort((a, b) => a[0] - b[0]).map(([, f]) => f) };
}
