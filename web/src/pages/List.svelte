<script lang="ts">
  import ChevronDown from "@lucide/svelte/icons/chevron-down";
  import ChevronRight from "@lucide/svelte/icons/chevron-right";
  import ChevronUp from "@lucide/svelte/icons/chevron-up";
  import ChevronsDown from "@lucide/svelte/icons/chevrons-down";
  import ChevronsUp from "@lucide/svelte/icons/chevrons-up";
  import CircleCheck from "@lucide/svelte/icons/circle-check";
  import CircleSlash from "@lucide/svelte/icons/circle-slash";
  import Copy from "@lucide/svelte/icons/copy";
  import Download from "@lucide/svelte/icons/download";
  import EthernetPort from "@lucide/svelte/icons/ethernet-port";
  import GripVertical from "@lucide/svelte/icons/grip-vertical";
  import Library from "@lucide/svelte/icons/library";
  import ListTree from "@lucide/svelte/icons/list-tree";
  import Plus from "@lucide/svelte/icons/plus";
  import Search from "@lucide/svelte/icons/search";
  import Share from "@lucide/svelte/icons/share";
  import Trash from "@lucide/svelte/icons/trash-2";
  import Upload from "@lucide/svelte/icons/upload";
  import X from "@lucide/svelte/icons/x";
  import { tick, untrack } from "svelte";
  import { counted, errorText, save, when } from "../lib/api";
  import Cell from "../lib/Cell.svelte";
  import { Columns } from "../lib/columns.svelte";
  import ColumnMenu from "../lib/ColumnMenu.svelte";
  import Heading from "../lib/Heading.svelte";
  import { isPartial, readUsage, type Usage } from "../lib/activity";
  import { desk, type Dragged } from "../lib/desk.svelte";
  import Dialog from "../lib/Dialog.svelte";
  import Editor from "../lib/Editor.svelte";
  import { uses } from "../lib/find";
  import ImportApps from "../lib/ImportApps.svelte";
  import { exportApps } from "../lib/apps";
  import Palette from "../lib/Palette.svelte";
  import { href, route } from "../lib/route.svelte";
  import { categoryName, cell, describe, freshId, itemName, keyOf, sections, type Field, type Kind } from "../lib/sections";
  import TagMark from "../lib/TagMark.svelte";
  import { session, type Item } from "../lib/state.svelte";

  let { page }: { page: string } = $props();
  const section = $derived(sections[page]!);
  const items: Item[] = $derived(session.config[page] ?? []);
  const main = $derived(section.fields[0]!.key);
  const usageColumns = [
    { key: "hits", label: "Hits" },
    { key: "last", label: "Last used" },
    { key: "first", label: "First used", off: true },
    { key: "created", label: "Created", off: true },
    { key: "changed", label: "Changed", off: true },
    { key: "author", label: "Changed by", off: true },
  ] as const;
  const choice = new Columns(
    () => page,
    () => [
      // Whether something is disabled shows in the whole row.
      ...section.fields
        .filter((f) => f.key !== main && f.key !== "disabled" && f.type !== "block" && f.type !== "password")
        .map((f) => ({ key: f.key, label: f.label, off: f.detail || (f.key === "tags" && !items.some((i) => i.tags?.length)) })),
      ...(page === "interfaces" ? [{ key: "link", label: "Link" }] : []),
      ...(page === "policy" ? usageColumns : []),
    ],
  );
  const columns = $derived(section.fields.filter((f) => f.key === main || (choice.all.some((c) => c.key === f.key) && choice.shows(f.key))));
  const link = $derived(page === "interfaces" && choice.shows("link"));
  const facts = $derived(page === "policy" ? usageColumns.filter((c) => choice.shows(c.key)) : []);
  /** Neighbours with the same heading. */
  const groups = $derived(columns.reduce<{ title?: string; span: number }[]>((all, f) => {
    const last = all.at(-1);
    if (last && f.group && last.title === f.group) last.span++;
    else all.push({ title: f.group, span: 1 });
    return all;
  }, []));
  const editable = $derived(session.canEdit(section));
  const canDisable = $derived(section.fields.some((f) => f.key === "disabled"));

  /** The item being edited, or none for a new one. */
  let editing = $state.raw<{ item?: Item; start?: Item } | null>(null);
  let deleting = $state(false);
  let error = $state("");
  let text = $state("");
  /** Only rows with this value in this field. */
  let pins = $state.raw<{ field: Field; id: string; name: string }[]>([]);
  /** Only rules without use for so many days, 0 for never used. */
  let unused = $state("");
  /** Positions of the chosen rows. */
  let chosen = $state.raw<number[]>([]);
  let used = $state.raw<Record<string, Usage> | null>(null);
  $effect(() => {
    // Asks again after each commit.
    void session.status.running;
    if (page === "policy") readUsage().then((all) => (used = all), (e) => (error = errorText(e)));
  });
  /** A rule that is younger than that cannot be called unused. */
  function isUnused(x: Item) {
    const u = used?.[x.id];
    if (!u || x.disabled) return false;
    return unused === "0" ? !u.last : Date.now() / 1000 + session.skew - (u.last ?? Math.max(u.since, u.created)) > Number(unused) * 86400;
  }
  const fact = (key: (typeof usageColumns)[number]["key"], u?: Usage) =>
    !u ? "" : key === "hits" ? u.hits.toLocaleString() : key === "author" ? u.author : u[key] ? when(u[key]) : key === "last" ? (isPartial(u) ? `not since ${new Date(u.since * 1000).toLocaleDateString()}` : "never") : "";

  /** What the search looks at: the row as shown, and the addresses behind the names. */
  const words = $derived(items.map((x) => section.fields.map((f) => `${cell(f, x)} ${f.kind && Array.isArray(x[f.key]) ? x[f.key].map((id: string) => describe(f.kind!, id)).join(" ") : ""}`).join(" ").toLowerCase()));
  const shown = $derived(items.map((item, i) => ({ item, i })).filter(({ i }) => text.toLowerCase().split(/\s+/).every((w) => words[i]!.includes(w))).filter(({ item }) => pins.every((p) => [item[p.field.key]].flat().includes(p.id)) && (!unused || isUnused(item))));
  const filtered = $derived(!!text || !!pins.length || !!unused);
  const spare = $derived(page === "interfaces" ? session.adapters.filter((a) => !items.some((i) => i.name === a.name)) : []);
  /** Applications of the release. They can be looked at, not changed. */
  const builtin = $derived(page === "applications" && !pins.length ? session.builtin.apps.filter((a) => text.toLowerCase().split(/\s+/).every((w) => `${a.name} ${a.category ? categoryName(a.category) : "protocol"} ${a.domains.join(" ")}`.toLowerCase().includes(w))) : []);
  let importing = $state(false);
  const one = $derived(chosen.length === 1 ? chosen[0]! : null);

  /** Rules under the heading of their first tag. Their order stays. */
  let grouped = $state(untrack(() => localStorage.getItem(`grouped.${page}`) === "yes"));
  let folded = $state.raw<string[]>([]);
  const byTag = $derived(grouped && section.ordered);
  type Row = { item: Item; i: number };
  const blocks = $derived.by(() => {
    if (!byTag) return [{ tag: null as string | null, rows: shown }];
    const all = new Map<string, Row[]>();
    for (const row of shown) {
      const tag = row.item.tags?.[0] ?? "";
      all.set(tag, [...(all.get(tag) ?? []), row]);
    }
    return [...all].map(([tag, rows]) => ({ tag: tag as string | null, rows }));
  });
  function group() {
    grouped = !grouped;
    localStorage.setItem(`grouped.${page}`, grouped ? "yes" : "no");
  }
  const fold = (tag: string) => (folded = folded.includes(tag) ? folded.filter((t) => t !== tag) : [...folded, tag]);

  let objects = $state(localStorage.getItem("objects") === "yes");
  function toggleObjects() {
    objects = !objects;
    localStorage.setItem("objects", objects ? "yes" : "no");
  }

  // A link to one item, from the search.
  const wanted = route.query.get("item");
  if (wanted !== null) {
    const at = untrack(() => items.findIndex((x) => keyOf(x) === wanted));
    if (at >= 0) {
      chosen = [at];
      tick().then(() => document.querySelector("main tr[aria-selected=true]")?.scrollIntoView({ block: "center" }));
    }
  }

  function choose(i: number, e: MouseEvent) {
    if ((e.target as Element).closest("button, input, a")) return;
    if (e.shiftKey && one !== null) chosen = shown.map((s) => s.i).filter((n) => n >= Math.min(one, i) && n <= Math.max(one, i));
    else if (e.ctrlKey || e.metaKey) toggle(i);
    else chosen = one === i ? [] : [i];
  }
  /** The first tag of a rule colours its row. */
  const color = (item: Item) => (section.ordered && session.config.tags?.find((t: Item) => t.id === item.tags?.[0])?.color) || "";
  const toggle = (i: number) => (chosen = chosen.includes(i) ? chosen.filter((n) => n !== i) : [...chosen, i]);

  /** New rules go below the chosen one. */
  const place = () => (section.ordered && one !== null ? one + 1 : items.length);
  async function change(f: (list: Item[]) => void, after: number[] = chosen) {
    error = "";
    try {
      await session.save((c) => f(c[page]));
      chosen = after;
    } catch (e) {
      error = errorText(e);
    }
  }
  const disable = (off: boolean) => change((l) => chosen.forEach((i) => (off ? (l[i]!.disabled = true) : delete l[i]!.disabled)));
  const move = (to: number) => change((l) => l.splice(to, 0, ...l.splice(one!, 1)), [to]);

  // ---- Dragging ----

  /** Where it would land: between rows, in a cell, or on the heading of a group. */
  let target = $state.raw<{ row: number; after?: boolean; key?: string } | { tag: string } | null>(null);
  const isTarget = (i: number, key?: string) => !!desk.drag && !!target && "row" in target && target.row === i && target.key === key;
  const grab = (e: DragEvent, item: Item, i: number) => {
    const rows = chosen.includes(i) ? chosen.toSorted((a, b) => a - b) : [i];
    desk.grab(e, { kind: "row", id: keyOf(item), name: rows.length > 1 ? `${rows.length} rules` : itemName(item), rows });
  };
  const fits = (drag: Dragged | null, f: Field, item: Item) =>
    !!drag && f.type === "many" && f.kind === drag.kind && !(item[f.key] ?? []).includes(drag.id);
  function overRow(e: DragEvent, i: number) {
    if (desk.drag?.kind !== "row" || !editable) return;
    e.preventDefault();
    const box = (e.currentTarget as Element).getBoundingClientRect();
    target = { row: i, after: e.clientY > box.top + box.height / 2 };
  }
  function overCell(e: DragEvent, f: Field, item: Item, i: number) {
    if (!editable || !fits(desk.drag, f, item)) return;
    e.preventDefault();
    target = { row: i, key: f.key };
  }
  function overGroup(e: DragEvent, tag: string) {
    if (!editable || desk.drag?.kind !== "row") return;
    e.preventDefault();
    target = { tag };
  }
  function drop(e: DragEvent) {
    const [drag, to] = [desk.drag, target];
    desk.drag = target = null;
    if (!drag || !to) return;
    e.preventDefault();
    const rows = drag.rows ?? [];
    if ("tag" in to) {
      // Into the group: its tag becomes the first one.
      const rest = (x: Item) => (x.tags ?? []).slice(1).filter((t: string) => t !== to.tag);
      change((l) => rows.forEach((i) => (l[i]!.tags = to.tag ? [to.tag, ...rest(l[i]!)] : [])), rows);
    } else if (to.key) {
      change((l) => {
        const x = l[to.row]!;
        x[to.key!] = [...(x[to.key!] ?? []).filter((v: string) => v !== "any"), drag.id];
      }, [to.row]);
    } else {
      const before = to.row + (to.after ? 1 : 0);
      const at = before - rows.filter((i) => i < before).length;
      if (rows.length === 1 && at === rows[0]) return;
      change((l) => {
        const moving = rows.map((i) => l[i]!);
        for (const i of rows.toReversed()) l.splice(i, 1);
        l.splice(at, 0, ...moving);
      }, rows.map((_, n) => at + n));
    }
  }

  // ---- Menu of a value ----

  const sides: Record<string, "from" | "to" | "source" | "destination"> = { from: "from", to: "to", source: "source", destination: "destination" };
  function press(e: MouseEvent, f: Field, item: Item, i: number, id: string, name: string) {
    const kind: Kind | "action" = f.key === "action" ? "action" : f.kind!;
    desk.value = {
      at: (e.currentTarget as Element).getBoundingClientRect(),
      kind,
      id,
      name,
      side: section.ordered ? sides[f.key] : undefined,
      filter: () => (pins = [...pins.filter((p) => p.field.key !== f.key || p.id !== id), { field: f, id, name }]),
      // Without its last value a rule would match anything.
      remove: editable && f.type === "many" && (!f.any || item[f.key].length > 1) ? () => take(f, item, i, id) : undefined,
    };
  }
  function take(f: Field, item: Item, i: number, id: string) {
    if (items[i] !== item) return;
    change((l) => (l[i]![f.key] = (l[i]![f.key] as string[]).filter((v) => v !== id)));
  }
  /** What still names the items that are about to go. */
  const blockers = $derived(deleting && page !== "tags" ? chosen.flatMap((i) => uses(page, items[i]!).filter((u) => u.page !== page || !chosen.includes(u.index)).map((u) => ({ ...u, of: itemName(items[i]!) }))) : []);
  function clone() {
    const at = one! + 1;
    const copy = structuredClone(items[one!]!);
    if (copy.name) {
      const base = copy.name.replace(/ \d+$/, "");
      let n = 2;
      while (items.some((x) => x.name === `${base} ${n}`)) n++;
      copy.name = `${base} ${n}`;
    }
    if (section.id) copy.id = freshId(page, copy.name ?? "");
    change((l) => l.splice(at, 0, copy), [at]);
  }
  async function remove() {
    const gone = chosen.map((i) => items[i]!.id);
    await session.save((c) => {
      c[page] = c[page].filter((_: Item, i: number) => !chosen.includes(i));
      if (page !== "tags") return;
      // They only decorate, so nothing has to keep them.
      for (const z of c.zones ?? []) if (gone.includes(z.tag)) delete z.tag;
      for (const x of [...(c.policy ?? []), ...(c.nat ?? []), ...(c.addresses ?? [])]) if (x.tags) x.tags = x.tags.filter((t: string) => !gone.includes(t));
    });
    chosen = [];
  }
  function table() {
    // A leading sign would make a formula in spreadsheets.
    const quote = (v: string) => `"${v.replace(/^([=+\-@])/, "'$1").replaceAll('"', '""')}"`;
    const lines = [
      [...columns, ...facts].map((f) => f.label),
      ...shown.map(({ item }) => [...columns.map((f) => cell(f, item)), ...facts.map((c) => fact(c.key, used?.[item.id]))]),
    ];
    save(`${section.title.toLowerCase().replaceAll(" ", "-")}.csv`, "text/csv", lines.map((l) => l.map(quote).join(",")).join("\r\n"));
  }
</script>

{#snippet row(item: Item, i: number)}
  <tr
    class={[color(item) && `c-${color(item)}`, { tinted: color(item), off: item.disabled, before: isTarget(i) && !(target as { after?: boolean }).after, after: isTarget(i) && (target as { after?: boolean }).after }]}
    title={item.comment}
    aria-selected={chosen.includes(i)}
    onclick={(e) => editable && choose(i, e)}
    ondragover={(e) => overRow(e, i)}
  >
    {#if editable}<td class="keep pick"><input type="checkbox" aria-label="Choose {itemName(item)}" checked={chosen.includes(i)} onchange={() => toggle(i)} /></td>{/if}
    {#if section.ordered}
      <td class="num dim place">{#if editable}<span class="grip" role="img" aria-label="Rule {i + 1}" title="Drag to another place" draggable="true" ondragstart={(e) => grab(e, item, i)} ondragend={() => (desk.drag = target = null)}><GripVertical />{i + 1}</span>{:else}{i + 1}{/if}</td>
    {/if}
    {#each columns as f (f.key)}
      <td class={{ main: f.key === main, fits: fits(desk.drag, f, item), over: isTarget(i, f.key) }} ondragover={(e) => overCell(e, f, item, i)}>
        {#if f.key === main}<button class="link name" onclick={() => (editing = { item })}>{#if page === "interfaces"}{item.name}{:else}{cell(f, item)}{/if}</button>
        {:else if page === "interfaces" && f.key === "address" && !item.address}{session.adapters.find((a) => a.name === item.name)?.addresses.join(", ")}
        {:else}<Cell field={f} {item} onvalue={(e, id, name) => press(e, f, item, i, id, name)} />{/if}
      </td>
    {/each}
    {#if link}{const up = $derived(session.adapters.find((a) => a.name === item.name)?.up)}<td><span class="verdict {up ? 'link-up' : 'link-down'}"><EthernetPort />{up ? "up" : "down"}</span></td>{/if}
    {#each facts as c (c.key)}
      {const u = $derived(used?.[item.id])}
      <td class={["nowrap", { num: c.key === "hits" }]}>{#if c.key === "hits" && u?.hits}<a href={href("traffic", { rule: item.name })} title="Show its sessions">{fact(c.key, u)}</a>{:else}<span class={{ dim: c.key === "last" && !u?.last }}>{fact(c.key, u)}</span>{/if}</td>
    {/each}
  </tr>
{/snippet}

<div class="fill">
  <div class="bar">
    <h1>{section.title}</h1>
    <span class="dim">{filtered ? `${shown.length} of ${counted(items.length, "item")}` : counted(items.length, "item")}{page === "applications" ? ` of your own, ${builtin.length} built in` : ""}</span>
    {#each pins as p (p)}<button class="chip" title="Take this filter away" onclick={() => (pins = pins.filter((x) => x !== p))}>{p.field.label}: <b>{p.name}</b><X /></button>{/each}
    <span class="space"></span>
    {#if page === "policy"}
      <select aria-label="Use" bind:value={unused} onchange={() => (chosen = [])}>
        <option value="">Used or not</option><option value="0">No use counted</option><option value="30">Not used for 30 days</option><option value="90">Not used for 90 days</option>
      </select>
    {/if}
    <div class="find"><Search /><input type="search" aria-label="Search" placeholder="Search names, addresses, ports…" bind:value={text} oninput={() => (chosen = [])} /></div>
  </div>
  {#if error}<p class="error" role="alert">{error}</p>{/if}

  <div class="split">
  <div class="grid" role="presentation" ondrop={drop} ondragleave={(e) => !(e.currentTarget as Element).contains(e.relatedTarget as Node) && (target = null)}>
    <table class={{ dragging: desk.drag }}>
      <thead>
        {#if groups.some((g) => g.title)}
          <tr>
            <th colspan={(editable ? 1 : 0) + (section.ordered ? 1 : 0)}></th>
            {#each groups as g}<th class={{ over: g.title }} colspan={g.span}>{g.title ?? ""}</th>{/each}
            {#if facts.length}<th colspan={facts.length}></th>{/if}
          </tr>
        {/if}
        <tr>
          {#if editable}<th class="pick"><input type="checkbox" aria-label="Choose all" checked={chosen.length > 0 && chosen.length === shown.length} onchange={(e) => (chosen = e.currentTarget.checked ? shown.map((s) => s.i) : [])} /></th>{/if}
          {#if section.ordered}<th class="num pick">#</th>{/if}
          {#each columns as f (f.key)}<Heading columns={choice} label={f.short ?? f.label} class={{ main: f.key === main }} />{/each}
          {#if link}<Heading columns={choice} label="Link" />{/if}
          {#each facts as c (c.key)}<Heading columns={choice} label={c.label} class={{ num: c.key === "hits" }} title={c.key === "hits" ? "Sessions on this firewall" : ""} />{/each}
        </tr>
      </thead>
      <tbody>
        {#each blocks as b (b.tag)}
          {#if b.tag !== null}
            {const tag = $derived(b.tag)}
            <tr class={["group", { over: target && "tag" in target && target.tag === tag }]} ondragover={(e) => overGroup(e, tag)}>
              <td colspan={(editable ? 1 : 0) + 1 + columns.length + facts.length}>
                <button aria-expanded={!folded.includes(tag)} onclick={() => fold(tag)}>{#if folded.includes(tag)}<ChevronRight />{:else}<ChevronDown />{/if}{#if tag}<TagMark id={tag} />{:else}Without a tag{/if}<span class="dim">{counted(b.rows.length, "rule")}</span></button>
              </td>
            </tr>
          {/if}
          {#each folded.includes(b.tag ?? "-") ? [] : b.rows as { item, i } (item.id ?? i)}{@render row(item, i)}{/each}
        {/each}
        {#each filtered ? [] : spare as a (a.name)}
          <tr>
            {#if editable}<td></td>{/if}
            <td class="dim">{a.name}</td>
            <td class="dim" colspan={Math.max(1, columns.length - 1)}>Not used. {#if editable}<button class="link" onclick={() => (editing = { start: { name: a.name } })}>Set up</button>{/if}</td>
            {#if link}<td><span class="verdict {a.up ? 'link-up' : 'link-down'}"><EthernetPort />{a.up ? "up" : "down"}</span></td>{/if}
          </tr>
        {/each}
        {#each builtin as a (a.id)}
          <tr>
            {#if editable}<td></td>{/if}
            {#each columns as f (f.key)}
              <td class={["dim", { main: f.key === main }]}>{#if f.key === main}<button class="value" onclick={(e) => (desk.value = { at: e.currentTarget.getBoundingClientRect(), kind: "app", id: a.id, name: a.name })}>{a.name}</button>{:else if f.key === "category"}{a.category ? categoryName(a.category) : "Protocol"}{:else}{a.domains.join(", ")}{/if}</td>
            {/each}
          </tr>
        {/each}
        {#if page === "policy" && !filtered}
          <tr class="dim">
            {#if editable}<td></td>{/if}<td></td>
            <td colspan={columns.length + facts.length}>Everything else is denied.</td>
          </tr>
        {/if}
      </tbody>
    </table>
    {#if !shown.length && !builtin.length && (filtered || (page !== "policy" && !spare.length))}<p class="empty">{filtered ? "Nothing matches." : "Nothing here yet."}</p>{/if}
  </div>
  {#if objects && section.ordered}<Palette {page} />{/if}
  </div>
  <div class="tools" role="toolbar" aria-label="Actions">
    {#if editable}
      <button onclick={() => (editing = {})} title={section.ordered ? "Below the chosen row, or at the end" : ""}><Plus />Add</button>
      <button disabled={!chosen.length} onclick={() => (deleting = true)}><Trash />Delete</button>
      {#if section.id}<button disabled={one === null} onclick={clone}><Copy />Clone</button>{/if}
      {#if canDisable}
        <span class="line"></span>
        <button disabled={!chosen.some((i) => items[i]?.disabled)} onclick={() => disable(false)}><CircleCheck />Enable</button>
        <button disabled={!chosen.some((i) => items[i] && !items[i].disabled)} onclick={() => disable(true)}><CircleSlash />Disable</button>
      {/if}
      {#if section.ordered}
        <span class="line"></span>
        <button disabled={!one} onclick={() => move(0)}><ChevronsUp />Top</button>
        <button disabled={!one} onclick={() => move(one! - 1)}><ChevronUp />Up</button>
        <button disabled={one === null || one >= items.length - 1} onclick={() => move(one! + 1)}><ChevronDown />Down</button>
        <button disabled={one === null || one >= items.length - 1} onclick={() => move(items.length - 1)}><ChevronsDown />Bottom</button>
      {/if}
      <span class="line"></span>
    {/if}
    <ColumnMenu columns={choice} />
    <button disabled={!shown.length} onclick={table}><Download />CSV</button>
    {#if page === "applications"}
      {#if editable}<button onclick={() => (importing = true)} title="Add or change many from a file"><Upload />Import</button>{/if}
      <button disabled={!items.length} onclick={() => exportApps(chosen.length ? chosen.map((i) => items[i]!) : items)} title={chosen.length ? "The chosen ones, as a file for another firewall" : "All of your own, as a file for another firewall"}><Share />Export</button>
    {/if}
    {#if section.ordered}
      <button aria-pressed={grouped} onclick={group} title="Under the first tag of each. The order stays."><ListTree />Group by tag</button>
      <button class="wide-only" aria-pressed={objects} onclick={toggleObjects} title="Drag objects into rules"><Library />Objects</button>
    {/if}
    <span class="space"></span>
    {#if chosen.length > 1}<span class="dim">{chosen.length} chosen</span>{/if}
  </div>
</div>

{#if editing}
  <Editor {page} item={editing.item} start={editing.start} {place} onclose={() => (editing = null)} onsaved={(at) => (chosen = [at])} />
{/if}
{#if importing}<ImportApps onclose={() => (importing = false)} />{/if}
{#if deleting}
  <Dialog title="Delete" action="Delete" danger onsubmit={remove} onclose={() => (deleting = false)}>
    <p>Delete {chosen.length === 1 ? `“${itemName(items[chosen[0]!] ?? {})}”` : counted(chosen.length, "item")} from the candidate?{#if page === "tags"} Everything that has it loses it.{/if}</p>
    {#if blockers.length}
      <p class="error">Still in use. A commit fails until these no longer name {chosen.length === 1 ? "it" : "them"}:</p>
      <ul>
        {#each blockers.slice(0, 20) as b, n (n)}<li><a href={b.item ? href(b.page, { item: keyOf(b.item) }) : `#${b.page}`}>{sections[b.page]!.title}{b.item ? `: ${itemName(b.item)}` : ""}</a> <span class="dim">{b.label}{chosen.length > 1 ? `, “${b.of}”` : ""}</span></li>{/each}
      </ul>
      {#if blockers.length > 20}<p class="dim">And {blockers.length - 20} more.</p>{/if}
    {/if}
  </Dialog>
{/if}
