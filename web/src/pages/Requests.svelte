<script lang="ts">
  import { call, errorText, size, when } from "../lib/api";
  import { Columns } from "../lib/columns.svelte";
  import ColumnMenu from "../lib/ColumnMenu.svelte";
  import Heading from "../lib/Heading.svelte";
  import { session } from "../lib/state.svelte";

  interface Entry {
    id: number;
    time: number;
    client: string;
    site: string;
    method: string;
    host: string;
    path: string;
    status: number;
    size: number;
    milliseconds: number;
    agent: string;
    server: string;
  }
  const columns = new Columns(
    () => "requests",
    () => [
      { key: "time", label: "Time" },
      { key: "client", label: "Client" },
      { key: "site", label: "Site" },
      { key: "request", label: "Request" },
      { key: "status", label: "Status" },
      { key: "size", label: "Size" },
      { key: "took", label: "Took" },
      { key: "server", label: "Server" },
      { key: "program", label: "Program" },
    ],
  );
  const PAGE = 100;
  const empty = { client: "", site: "", host: "", path: "", status: "", method: "", since: "", until: "" };
  let filter = $state({ ...empty });
  /** The filter in use. It changes only with the Search button. */
  let active = $state.raw({ ...empty });
  let list = $state.raw<Entry[]>([]);
  let more = $state(false);
  let live = $state(false);
  let error = $state("");

  async function load(older: boolean) {
    const q = new URLSearchParams({ limit: String(PAGE) });
    for (const [k, v] of Object.entries(active)) {
      const text = String(v ?? "").trim();
      if (text) q.set(k, k === "since" || k === "until" ? String(Math.floor(new Date(text).getTime() / 1000)) : text);
    }
    if (older) q.set("before", String(list.at(-1)!.id));
    try {
      const { data } = await call<Entry[]>("GET", `requests?${q}`);
      list = older ? [...list, ...data] : data;
      more = data.length === PAGE;
      error = "";
    } catch (e) {
      error = errorText(e);
      live = false;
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
  search();

  $effect(() => {
    if (!live) return;
    const timer = setInterval(() => load(false), 3000);
    return () => clearInterval(timer);
  });

</script>

<div class="bar">
  <h1>Site requests</h1>
  <span class="dim">Requests to the web sites. The oldest are deleted when the log is full.</span>
  <span class="space"></span>
  <ColumnMenu {columns} />
  <label><input type="checkbox" bind:checked={live} /> Refresh every 3 s</label>
</div>

<form class="filters" onsubmit={search}>
  <label>Client <input bind:value={filter.client} placeholder="192.0.2.0/24" /></label>
  <label>Site <select bind:value={filter.site}><option value="">any</option>{#each session.config.sites ?? [] as s (s.id)}<option>{s.name}</option>{/each}</select></label>
  <label>Host name <input bind:value={filter.host} placeholder="example.com" size="14" /></label>
  <label>Path <input bind:value={filter.path} placeholder="/login" size="14" /></label>
  <label>Status
    <select bind:value={filter.status}><option value="">any</option><option value="2">2xx done</option><option value="3">3xx moved</option><option value="4">4xx refused</option><option value="5">5xx failed</option></select>
  </label>
  <label>Method <input bind:value={filter.method} placeholder="POST" size="6" /></label>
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
        <tr><Heading {columns} key="time" label="Time" /><Heading {columns} key="client" label="Client" /><Heading {columns} key="site" label="Site" /><Heading {columns} key="request" label="Request" /><Heading {columns} key="status" label="Status" /><Heading {columns} key="size" label="Size" /><Heading {columns} key="took" label="Took" /><Heading {columns} key="server" label="Server" /><Heading {columns} key="program" label="Program" /></tr>
      </thead>
      <tbody>
        {#each list as e (e.id)}
          <tr>
            {#if columns.shows("time")}<td>{when(e.time)}</td>{/if}
            {#if columns.shows("client")}<td><button class="link" title="Show only this client" onclick={() => only({ client: e.client })}>{e.client}</button></td>{/if}
            {#if columns.shows("site")}<td>{e.site || "none"}</td>{/if}
            {#if columns.shows("request")}<td>{e.method} <span class="dim">{e.host}</span>{e.path}</td>{/if}
            {#if columns.shows("status")}<td class={e.status >= 400 ? "deny" : ""}>{e.status}</td>{/if}
            {#if columns.shows("size")}<td>{size(e.size)}</td>{/if}
            {#if columns.shows("took")}<td>{e.milliseconds} ms</td>{/if}
            {#if columns.shows("server")}<td>{e.server || "this firewall"}</td>{/if}
            {#if columns.shows("program")}<td class="dim">{e.agent}</td>{/if}
          </tr>
        {/each}
      </tbody>
    </table>
  {:else}
    <p class="empty">No requests found.</p>
  {/if}
</div>
{#if more && !live}<p><button onclick={() => load(true)}>Show older</button></p>{/if}
