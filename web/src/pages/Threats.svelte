<script lang="ts">
  import { call, errorText, when } from "../lib/api";
  import { Columns } from "../lib/columns.svelte";
  import ColumnMenu from "../lib/ColumnMenu.svelte";
  import Heading from "../lib/Heading.svelte";
  import { sections } from "../lib/sections";
  import Zone from "../lib/Zone.svelte";
  import { session } from "../lib/state.svelte";

  interface Entry {
    id: number;
    time: number;
    zone: string;
    protocol: string;
    source: string;
    source_port: number;
    destination: string;
    destination_port: number;
    rule: number;
    name: string;
    category: string;
    serious: boolean;
    about: string;
  }
  type Rules = { on: boolean; rules: number; updated: number; error: string | null };
  const columns = new Columns(
    () => "threats",
    () => [
      { key: "time", label: "Time" },
      { key: "zone", label: "Zone" },
      { key: "rule", label: "Rule" },
      { key: "number", label: "Number" },
      { key: "source", label: "From" },
      { key: "destination", label: "To" },
      { key: "about", label: "About" },
    ],
  );
  const PAGE = 100;
  const empty = { address: "", rule: "", about: "", serious: "", since: "", until: "" };
  const getRules = () => call<Rules>("GET", "detection").then((r) => r.data);
  let filter = $state({ ...empty });
  /** The filter in use. It changes only with the Search button. */
  let active = $state.raw({ ...empty });
  let list = $state.raw<Entry[]>([]);
  let more = $state(false);
  let error = $state("");
  let busy = $state(false);
  let rules = $state.raw(getRules());
  const mayEdit = $derived(session.canEdit(sections.detection!));

  async function load(older: boolean) {
    const q = new URLSearchParams({ limit: String(PAGE) });
    for (const [k, v] of Object.entries(active)) {
      const text = String(v ?? "").trim();
      if (text) q.set(k, k === "since" || k === "until" ? String(Math.floor(new Date(text).getTime() / 1000)) : text);
    }
    if (older) q.set("before", String(list.at(-1)!.id));
    try {
      const { data } = await call<Entry[]>("GET", `threats?${q}`);
      list = older ? [...list, ...data] : data;
      more = data.length === PAGE;
      error = "";
    } catch (e) {
      error = errorText(e);
    }
  }
  function search(e?: Event) {
    e?.preventDefault();
    active = { ...filter };
    return load(false);
  }
  function only(change: Partial<typeof empty>) {
    Object.assign(filter, change);
    search();
  }
  async function fetchRules() {
    busy = true;
    try {
      await call("POST", "detection/fetch", {});
    } catch (e) {
      error = errorText(e);
    }
    busy = false;
    rules = getRules();
  }
  search();
</script>

<div class="bar">
  <h1>Threats</h1>
  <span class="dim">
    {#await rules then r}
      {#if !r.on}Off. Choose zones under Policies &gt; Detection.
      {:else if r.updated}{r.rules.toLocaleString()} rules, fetched {when(r.updated)}.
      {:else}The rules were not fetched yet.{/if}
    {/await}
  </span>
  <span class="space"></span>
  <ColumnMenu {columns} />
  {#await rules then r}{#if r.on && mayEdit}<button disabled={busy} onclick={fetchRules}>Fetch rules now</button>{/if}{/await}
</div>
{#await rules then r}{#if r.error}<p class="error">Fetching the rules failed: {r.error}</p>{/if}{/await}

<form class="filters" onsubmit={search}>
  <label>Address <input bind:value={filter.address} placeholder="192.0.2.0/24" /></label>
  <label>Rule <input bind:value={filter.rule} placeholder="name or number" /></label>
  <label>Host or path <input bind:value={filter.about} placeholder="example.com" size="14" /></label>
  <label>Severity <select bind:value={filter.serious}><option value="">any</option><option value="true">serious</option><option value="false">other</option></select></label>
  <label>After <input type="datetime-local" bind:value={filter.since} /></label>
  <label>Before <input type="datetime-local" bind:value={filter.until} /></label>
  <button class="primary">Search</button>
  <button type="button" onclick={() => only(empty)}>Clear</button>
</form>
{#if error}<p class="error" role="alert">{error}</p>{/if}

<div class="scroll">
  {#if list.length}
    <table>
      <thead>
        <tr><Heading {columns} key="time" label="Time" /><Heading {columns} key="zone" label="Zone" /><Heading {columns} key="rule" label="Rule" /><Heading {columns} key="number" label="Number" /><Heading {columns} key="source" label="From" /><Heading {columns} key="destination" label="To" /><Heading {columns} key="about" label="About" /></tr>
      </thead>
      <tbody>
        {#each list as e (e.id)}
          <tr>
            {#if columns.shows("time")}<td>{when(e.time)}</td>{/if}
            {#if columns.shows("zone")}<td><Zone name={e.zone} /></td>{/if}
            {#if columns.shows("rule")}<td class={e.serious ? "deny" : ""}>{e.name} <span class="dim">{e.category}</span></td>{/if}
            {#if columns.shows("number")}<td><button class="link" title="Show only this rule" onclick={() => only({ rule: String(e.rule) })}>{e.rule}</button></td>{/if}
            {#if columns.shows("source")}<td><button class="link" title="Show only this address" onclick={() => only({ address: e.source })}>{e.source}</button>:{e.source_port}</td>{/if}
            {#if columns.shows("destination")}<td><button class="link" title="Show only this address" onclick={() => only({ address: e.destination })}>{e.destination}</button>:{e.destination_port} <span class="dim">{e.protocol}</span></td>{/if}
            {#if columns.shows("about")}<td>{e.about}</td>{/if}
          </tr>
        {/each}
      </tbody>
    </table>
  {:else}
    <p class="empty">Nothing found.</p>
  {/if}
</div>
{#if more}<p><button onclick={() => load(true)}>Show older</button></p>{/if}
