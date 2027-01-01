import { save } from "./api";
import { categoryName, freshId } from "./sections";
import { session, type App, type Item } from "./state.svelte";

/** For another firewall, or to edit and import again. */
export function exportApps(list: Item[]) {
  const applications = list.map(({ id, name, category, domains }) => ({ id, name, ...(category && { category }), domains }));
  save("applications.json", "application/json", JSON.stringify({ applications }, null, 2) + "\n");
}

/** Lines of a table. Spreadsheets use commas or semicolons, by country. */
export function parseTable(text: string): string[][] {
  const head = text.slice(0, text.search(/[\r\n]|$/));
  const comma = head.includes("\t") ? "\t" : head.split(";").length > head.split(",").length ? ";" : ",";
  const rows: string[][] = [];
  let row: string[] = [], value = "", quoted = false;
  const end = () => {
    row.push(value);
    value = "";
  };
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (quoted) {
      if (c !== '"') value += c;
      else if (text[i + 1] === '"') value += text[++i];
      else quoted = false;
    } else if (c === '"' && !value.trim()) [quoted, value] = [true, ""];
    else if (c === comma) end();
    else if (c === "\n") {
      end();
      rows.push(row);
      row = [];
    } else if (c !== "\r") value += c;
  }
  if (quoted) throw new Error("A quotation mark is not closed.");
  end();
  rows.push(row);
  return rows.filter((r) => r.some((v) => v.trim()));
}

interface Raw {
  where: string;
  id?: string;
  name: string;
  /** Missing if the table has no such column. */
  category?: string;
  domains: string[];
}
const words = (s: string) => s.split(/[\s,;]+/).filter(Boolean);

function read(text: string): Raw[] {
  text = text.replace(/^\uFEFF/, "").trim();
  if (!text) throw new Error("The file is empty.");
  if (/^[[{]/.test(text)) {
    let data: unknown;
    try {
      data = JSON.parse(text);
    } catch {
      throw new Error("This is not valid JSON.");
    }
    const list = Array.isArray(data) ? data : (data as Item).applications;
    if (!Array.isArray(list)) throw new Error("The file has no list of applications.");
    return list.map((x: Item | null, n) => ({
      where: `Entry ${n + 1}`,
      ...(typeof x?.id === "string" && { id: x.id }),
      name: String(x?.name ?? "").trim(),
      category: String(x?.category ?? "").trim(),
      domains: Array.isArray(x?.domains) ? x.domains.map(String) : words(String(x?.domains ?? "")),
    }));
  }
  const [head = [], ...rows] = parseTable(text);
  const at = (...names: string[]) => head.findIndex((h) => names.includes(h.trim().toLowerCase()));
  const [id, name, category, domains] = [at("id"), at("name"), at("category"), at("domains", "domain")];
  if (name < 0 || domains < 0) throw new Error("The first line must name the columns: name, category, domains.");
  return rows.map((r, n) => {
    const get = (i: number) => (r[i] ?? "").trim();
    return { where: `Row ${n + 2}`, ...(get(id) && { id: get(id) }), name: get(name), ...(category >= 0 && { category: get(category) }), domains: words(get(domains)) };
  });
}

export interface Plan {
  /** The whole list afterwards. */
  result: App[];
  added: App[];
  changed: App[];
  same: number;
  problems: string[];
}

const part = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
const isDomain = (d: string) => d.length <= 253 && d.includes(".") && d.split(".").every((p) => part.test(p));
const sameName = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

/** What an import would do. Nothing is left out quietly. */
export function planImport(text: string): Plan {
  const own = (session.config.applications ?? []) as App[];
  const categories = new Map<string, string>();
  for (const c of [...session.catalog.categories, ...((session.config.url_categories ?? []) as Item[]).map((u) => u.id as string)]) for (const k of [categoryName(c).toLowerCase(), c]) categories.set(k, c);
  const plan: Plan = { result: [...own], added: [], changed: [], same: 0, problems: [] };
  const seen = new Set<string>();
  for (const r of read(text)) {
    const wrong = (what: string) => plan.problems.push(`${r.where}${r.name ? `, “${r.name}”` : ""}: ${what}`);
    const before = plan.problems.length;
    if (!r.name) wrong("has no name");
    else if (!/^[a-z0-9][a-z0-9 ._-]{0,62}$/i.test(r.name) || sameName(r.name, "any")) wrong("the name can have letters, digits, spaces and . _ -, and up to 63 of them");
    const domains = [...new Set(r.domains.map((d) => d.toLowerCase().replace(/^\*\./, "")))];
    if (!domains.length) wrong("has no domains");
    for (const d of domains.filter((d) => !isDomain(d))) wrong(`“${d}” is not a domain such as example.com`);
    const none = !r.category || sameName(r.category, "none");
    let category = none ? undefined : categories.get(r.category!.toLowerCase());
    if (!none && !category) wrong(`there is no category “${r.category}”`);
    if (r.id && (!/^[a-z0-9][a-z0-9_]{0,31}$/.test(r.id) || r.id === "any")) wrong(`“${r.id}” is not an id`);
    if (session.builtin.apps.some((a) => a.id === r.id || sameName(a.name, r.name))) wrong("is built in");
    if (plan.problems.length > before) continue;

    const old = own.find((a) => a.id === r.id) ?? own.find((a) => sameName(a.name, r.name));
    if (r.category === undefined) category = old?.category ?? undefined;
    let id = old?.id ?? r.id ?? freshId("applications", r.name);
    // Two names can give the same id.
    if (!old && !r.id) for (let n = 2, base = id; plan.result.some((a) => a.id === id); n++) id = `${base}_${n}`;
    if (seen.has(id)) {
      wrong("is in the file twice");
      continue;
    }
    seen.add(id);
    const next: App = { id, name: r.name, ...(category && { category }), domains };
    if (!old) {
      plan.added.push(next);
      plan.result.push(next);
    } else if (old.name === next.name && (old.category ?? "") === (category ?? "") && old.domains.map((d) => d.toLowerCase()).toSorted().join() === domains.toSorted().join()) plan.same++;
    else {
      plan.changed.push(next);
      plan.result[own.indexOf(old)] = next;
    }
  }
  const [names, owners] = [new Set<string>(), new Map<string, string>()];
  for (const a of plan.result) {
    if (names.has(a.name.toLowerCase())) plan.problems.push(`“${a.name}”: two applications would have this name`);
    names.add(a.name.toLowerCase());
    for (const d of a.domains.map((d) => d.toLowerCase())) {
      const other = owners.get(d);
      if (other) plan.problems.push(`“${a.name}”: ${d} is already in “${other}”`);
      owners.set(d, a.name);
    }
  }
  return plan;
}
