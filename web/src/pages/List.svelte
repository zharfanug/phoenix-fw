<script lang="ts">
  import ChevronDown from "@lucide/svelte/icons/chevron-down";
  import ChevronUp from "@lucide/svelte/icons/chevron-up";
  import ChevronsDown from "@lucide/svelte/icons/chevrons-down";
  import ChevronsUp from "@lucide/svelte/icons/chevrons-up";
  import CircleCheck from "@lucide/svelte/icons/circle-check";
  import CircleSlash from "@lucide/svelte/icons/circle-slash";
  import Copy from "@lucide/svelte/icons/copy";
  import Download from "@lucide/svelte/icons/download";
  import EthernetPort from "@lucide/svelte/icons/ethernet-port";
  import Plus from "@lucide/svelte/icons/plus";
  import Search from "@lucide/svelte/icons/search";
  import Trash from "@lucide/svelte/icons/trash-2";
  import { call, counted, errorText, save } from "../lib/api";
  import Cell from "../lib/Cell.svelte";
  import { Columns } from "../lib/columns.svelte";
  import ColumnMenu from "../lib/ColumnMenu.svelte";
  import Heading from "../lib/Heading.svelte";
  import Dialog from "../lib/Dialog.svelte";
  import Fields from "../lib/Fields.svelte";
  import { cell, describe, fromForm, itemName, newId, sections, toForm } from "../lib/sections";
  import { session, type Item } from "../lib/state.svelte";

  let { page }: { page: string } = $props();
  const section = $derived(sections[page]!);
  const items: Item[] = $derived(session.config[page] ?? []);
  const main = $derived(section.fields[0]!.key);
  const choice = new Columns(
    () => page,
    () => [
      // Whether something is disabled shows in the whole row.
      ...section.fields
        .filter((f) => f.key !== main && f.key !== "disabled" && f.type !== "block" && f.type !== "password")
        .map((f) => ({ key: f.key, label: f.label, off: f.detail || (f.key === "tags" && !items.some((i) => i.tags?.length)) })),
      ...(page === "interfaces" ? [{ key: "link", label: "Link" }] : []),
      ...(page === "policy" ? [{ key: "hits", label: "Hits" }] : []),
    ],
  );
  const columns = $derived(section.fields.filter((f) => f.key === main || (choice.all.some((c) => c.key === f.key) && choice.shows(f.key))));
  const link = $derived(page === "interfaces" && choice.shows("link"));
  const hits = $derived(page === "policy" && choice.shows("hits"));
  /** Neighbours with the same heading. */
  const groups = $derived(columns.reduce<{ title?: string; span: number }[]>((all, f) => {
    const last = all.at(-1);
    if (last && f.group && last.title === f.group) last.span++;
    else all.push({ title: f.group, span: 1 });
    return all;
  }, []));
  const editable = $derived(session.canEdit(section));
  const canDisable = $derived(section.fields.some((f) => f.key === "disabled"));

  let form = $state<Item>({});
  /** Position being edited, or -1 for a new item. */
  let editing = $state<number | null>(null);
  let deleting = $state(false);
  let error = $state("");
  let text = $state("");
  let unused = $state(false);
  /** Positions of the chosen rows. */
  let chosen = $state.raw<number[]>([]);
  /** Sessions of each rule since the firewall started. */
  let used = $state.raw<Record<string, number> | null>(null);
  $effect(() => {
    // Asks again after each commit.
    void session.status.running;
    if (page !== "policy") return;
    call<Record<string, number>>("GET", "hits").then((r) => (used = r.data), (e) => (error = errorText(e)));
  });

  /** What the search looks at: the row as shown, and the addresses behind the names. */
  const words = $derived(items.map((x) => section.fields.map((f) => `${cell(f, x)} ${f.kind && Array.isArray(x[f.key]) ? x[f.key].map((id: string) => describe(f.kind!, id)).join(" ") : ""}`).join(" ").toLowerCase()));
  const shown = $derived(items.map((item, i) => ({ item, i })).filter(({ i }) => text.toLowerCase().split(/\s+/).every((w) => words[i]!.includes(w))));
  const spare = $derived(page === "interfaces" ? session.adapters.filter((a) => !items.some((i) => i.name === a.name)) : []);
  const one = $derived(chosen.length === 1 ? chosen[0]! : null);

  function edit(index: number, start: Item = {}) {
    form = toForm(section.fields, index < 0 ? { ...section.fresh!, ...start } : items[index]!);
    editing = index;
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
  async function store() {
    const index = editing!;
    const old = index < 0 ? (section.id ? { id: newId() } : {}) : items[index]!;
    const item = { ...old, ...fromForm(section.fields, $state.snapshot(form)) };
    const at = index < 0 ? place() : index;
    await session.save((c) => (c[page] ??= []).splice(at, index < 0 ? 0 : 1, item));
    chosen = [at];
  }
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
  function clone() {
    const at = one! + 1;
    const copy = structuredClone(items[one!]!);
    if (section.id) copy.id = newId();
    if (copy.name) {
      const base = copy.name.replace(/ \d+$/, "");
      let n = 2;
      while (items.some((x) => x.name === `${base} ${n}`)) n++;
      copy.name = `${base} ${n}`;
    }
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
    const lines = [columns.map((f) => f.label), ...shown.map(({ item }) => columns.map((f) => cell(f, item)))];
    save(`${section.title.toLowerCase().replaceAll(" ", "-")}.csv`, "text/csv", lines.map((l) => l.map(quote).join(",")).join("\r\n"));
  }
</script>

<div class="fill">
  <div class="bar">
    <h1>{section.title}</h1>
    <span class="dim">{text ? `${shown.length} of ${counted(items.length, "item")}` : counted(items.length, "item")}</span>
    <span class="space"></span>
    <div class="find"><Search /><input type="search" aria-label="Search" placeholder="Search names, addresses, ports…" bind:value={text} oninput={() => (chosen = [])} /></div>
  </div>
  {#if error}<p class="error" role="alert">{error}</p>{/if}

  <div class="grid">
    <table>
      <thead>
        {#if groups.some((g) => g.title)}
          <tr>
            <th colspan={(editable ? 1 : 0) + (section.ordered ? 1 : 0)}></th>
            {#each groups as g}<th class={{ over: g.title }} colspan={g.span}>{g.title ?? ""}</th>{/each}
            {#if hits}<th></th>{/if}
          </tr>
        {/if}
        <tr>
          {#if editable}<th class="pick"><input type="checkbox" aria-label="Choose all" checked={chosen.length > 0 && chosen.length === shown.length} onchange={(e) => (chosen = e.currentTarget.checked ? shown.map((s) => s.i) : [])} /></th>{/if}
          {#if section.ordered}<th class="num pick">#</th>{/if}
          {#each columns as f (f.key)}<Heading columns={choice} label={f.short ?? f.label} class={{ main: f.key === main }} />{/each}
          {#if link}<Heading columns={choice} label="Link" />{/if}
          {#if hits}<Heading columns={choice} label="Hits" class="num" title="Sessions since the firewall started" />{/if}
        </tr>
      </thead>
      <tbody>
        {#each shown as { item, i } (item.id ?? i)}
          <tr class={[color(item) && `c-${color(item)}`, { tinted: color(item), off: item.disabled, unused: unused && used && !used[item.id] }]} title={item.comment} aria-selected={chosen.includes(i)} onclick={(e) => editable && choose(i, e)}>
            {#if editable}<td class="keep pick"><input type="checkbox" aria-label="Choose {itemName(item)}" checked={chosen.includes(i)} onchange={() => toggle(i)} /></td>{/if}
            {#if section.ordered}<td class="num dim place">{i + 1}</td>{/if}
            {#each columns as f (f.key)}
              <td class={{ main: f.key === main }}>
                {#if f.key === main}<button class="link name" onclick={() => edit(i)}>{#if page === "interfaces"}{item.name}{:else}{cell(f, item)}{/if}</button>
                {:else if page === "interfaces" && f.key === "address" && !item.address}{session.adapters.find((a) => a.name === item.name)?.addresses.join(", ")}
                {:else}<Cell field={f} {item} />{/if}
              </td>
            {/each}
            {#if link}{const up = $derived(session.adapters.find((a) => a.name === item.name)?.up)}<td><span class="verdict {up ? 'link-up' : 'link-down'}"><EthernetPort />{up ? "up" : "down"}</span></td>{/if}
            {#if hits}<td class="num">{used ? (used[item.id] ?? 0).toLocaleString() : ""}</td>{/if}
          </tr>
        {/each}
        {#each text ? [] : spare as a (a.name)}
          <tr>
            {#if editable}<td></td>{/if}
            <td class="dim">{a.name}</td>
            <td class="dim" colspan={Math.max(1, columns.length - 1)}>Not used. {#if editable}<button class="link" onclick={() => edit(-1, { name: a.name })}>Set up</button>{/if}</td>
            {#if link}<td><span class="verdict {a.up ? 'link-up' : 'link-down'}"><EthernetPort />{a.up ? "up" : "down"}</span></td>{/if}
          </tr>
        {/each}
        {#if page === "policy" && !text}
          <tr class="dim">
            {#if editable}<td></td>{/if}<td></td>
            <td colspan={columns.length}>Everything else is denied.</td>{#if hits}<td></td>{/if}
          </tr>
        {/if}
      </tbody>
    </table>
    {#if !shown.length && page !== "policy" && !spare.length}<p class="empty">{text ? "Nothing matches." : "Nothing here yet."}</p>{/if}
  </div>
  <div class="tools" role="toolbar" aria-label="Actions">
    {#if editable}
      <button onclick={() => edit(-1)} title={section.ordered ? "Below the chosen row, or at the end" : ""}><Plus />Add</button>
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
    {#if page === "policy"}<label><input type="checkbox" bind:checked={unused} />Highlight unused rules</label>{/if}
    <span class="space"></span>
    {#if chosen.length > 1}<span class="dim">{chosen.length} chosen</span>{/if}
  </div>
</div>

{#if editing !== null}
  <Dialog title="{editing < 0 ? 'Add' : editable ? 'Edit' : 'View'}: {(editing >= 0 && itemName(items[editing] ?? {})) || section.title}" action={editable ? "Save" : undefined} onsubmit={store} onclose={() => (editing = null)}>
    <fieldset disabled={!editable}><Fields fields={section.fields} bind:form /></fieldset>
  </Dialog>
{/if}
{#if deleting}
  <Dialog title="Delete" action="Delete" danger onsubmit={remove} onclose={() => (deleting = false)}>
    <p>Delete {chosen.length === 1 ? `“${itemName(items[chosen[0]!] ?? {})}”` : counted(chosen.length, "item")} from the candidate?{#if page === "tags"} Everything that has it loses it.{/if}</p>
  </Dialog>
{/if}
