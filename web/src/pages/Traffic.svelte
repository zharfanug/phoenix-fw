<script lang="ts">
  import FileSearch from "@lucide/svelte/icons/search";
  import Cell from "../lib/Cell.svelte";
  import { Columns } from "../lib/columns.svelte";
  import ColumnMenu from "../lib/ColumnMenu.svelte";
  import Heading from "../lib/Heading.svelte";
  import Dialog from "../lib/Dialog.svelte";
  import Zone from "../lib/Zone.svelte";
  import { call, errorText, size, when } from "../lib/api";
  import { route } from "../lib/route.svelte";
  import { session } from "../lib/state.svelte";

  interface Entry {
    id: number;
    start: number;
    end: number | null;
    open: boolean;
    action: string;
    rule: string;
    from: string;
    to: string;
    protocol: string;
    app: string | null;
    host: string | null;
    source: string;
    source_port: number;
    destination: string;
    destination_port: number;
    nat_source: string | null;
    nat_source_port: number | null;
    nat_destination: string | null;
    nat_destination_port: number | null;
    sent: number;
    received: number;
  }
  const columns = new Columns(
    () => "traffic",
    () => [
      { key: "start", label: "Start" },
      { key: "end", label: "End", off: true },
      { key: "length", label: "Length" },
      { key: "from", label: "From zone" },
      { key: "source", label: "Source" },
      { key: "source_port", label: "Source port", off: true },
      { key: "seen", label: "Seen outside as", off: true },
      { key: "to", label: "To zone" },
      { key: "destination", label: "Destination" },
      { key: "service", label: "Service" },
      { key: "app", label: "Application" },
      { key: "action", label: "Action" },
      { key: "rule", label: "Rule" },
      { key: "sent", label: "Sent" },
      { key: "received", label: "Received" },
    ],
  );
  const PAGE = 100;
  const empty = { source: "", destination: "", port: "", protocol: "", app: "", host: "", action: "", rule: "", from: "", to: "", since: "", until: "" };
  /** A link can bring a filter, with times in seconds. */
  const local = (s: string) => new Date(Number(s) * 1000 - new Date(Number(s) * 1000).getTimezoneOffset() * 60000).toISOString().slice(0, 19);
  const linked = Object.fromEntries([...route.query].filter(([k]) => k in empty).map(([k, v]) => [k, k === "since" || k === "until" ? local(v) : v]));
  let filter = $state({ ...empty, ...linked });
  /** The filter in use. It changes only with the Search button. */
  let active = $state.raw({ ...empty, ...linked });
  let list = $state.raw<Entry[]>([]);
  let more = $state(false);
  let live = $state(false);
  let error = $state("");
  let extra = $state(false);
  let detail = $state.raw<Entry | null>(null);
  const verdict = { key: "action", label: "Action", type: "text" } as const;

  async function load(older: boolean) {
    const q = new URLSearchParams({ limit: String(PAGE) });
    for (const [k, v] of Object.entries(active)) {
      const text = String(v ?? "").trim();
      if (text) q.set(k, k === "since" || k === "until" ? String(Math.floor(new Date(text).getTime() / 1000)) : text);
    }
    if (older) q.set("before", String(list.at(-1)!.id));
    try {
      const { data } = await call<Entry[]>("GET", `traffic?${q}`);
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

  const zones = $derived((session.config.zones ?? []).map((z: { name: string }) => z.name) as string[]);
  const length = (e: Entry) => (e.open ? "open" : e.end === null ? "?" : `${e.end - e.start} s`);
  const appName = (id: string) => session.catalog.apps.find((a) => a.id === id)?.name ?? id;
  /** Filters in use that the short form does not show. */
  const unseen = $derived((["protocol", "host", "rule", "from", "to", "since", "until"] as const).filter((k) => active[k]).length);
  const nat = (ip: string | null, port: number | null) => (ip ? `→ ${ip}${port ? `:${port}` : ""}` : "");
</script>

<div class="fill">
<div class="bar">
  <h1>Traffic</h1>
  <span class="dim">Sessions of rules that log. The oldest are deleted when the log is full.</span>
  <span class="space"></span>
  <ColumnMenu {columns} />
  <label><input type="checkbox" bind:checked={live} /> Refresh every 3 s</label>
</div>

<form class="filters" onsubmit={search}>
  <label>Source <input bind:value={filter.source} placeholder="10.0.0.0/24" /></label>
  <label>Destination <input bind:value={filter.destination} placeholder="192.0.2.1" /></label>
  <label>Port <input size="8" bind:value={filter.port} placeholder="443" /></label>
  <label>Application
    <select bind:value={filter.app}><option value="">any</option>{#each session.catalog.apps as a (a.id)}<option value={a.id}>{a.name}</option>{/each}</select>
  </label>
  <label>Action
    <select bind:value={filter.action}>{#each ["", "allow", "deny", "reject"] as a (a)}<option value={a}>{a || "any"}</option>{/each}</select>
  </label>
  {#if extra}
  <label>From zone <select bind:value={filter.from}><option value="">any</option>{#each zones as z (z)}<option>{z}</option>{/each}</select></label>
  <label>To zone <select bind:value={filter.to}><option value="">any</option>{#each zones as z (z)}<option>{z}</option>{/each}</select></label>
  <label>Rule <input bind:value={filter.rule} size="12" /></label>
  <label>Host name <input bind:value={filter.host} placeholder="example.com" size="14" /></label>
  <label>Protocol <input bind:value={filter.protocol} placeholder="tcp" size="5" /></label>
  <label>After <input type="datetime-local" step="1" bind:value={filter.since} /></label>
  <label>Before <input type="datetime-local" step="1" bind:value={filter.until} /></label>
  {/if}
  <button class="primary">Search</button>
  <button type="button" onclick={() => only(empty)}>Clear</button>
  <button type="button" class="link" aria-expanded={extra} onclick={() => (extra = !extra)}>{extra ? "Fewer filters" : `More filters${unseen ? ` (${unseen} in use)` : ""}`}</button>
</form>
{#if error}<p class="error" role="alert">{error}</p>{/if}

<div class="grid log">
  {#if list.length}
    <table>
      <thead>
        <tr><th><span class="hidden">Details</span></th><Heading {columns} key="start" label="Start" /><Heading {columns} key="end" label="End" /><Heading {columns} key="length" label="Length" /><Heading {columns} key="from" label="From" /><Heading {columns} key="source" label="Source" /><Heading {columns} key="source_port" label="Source port" /><Heading {columns} key="seen" label="Seen outside as" /><Heading {columns} key="to" label="To" /><Heading {columns} key="destination" label="Destination" /><Heading {columns} key="service" label="Service" /><Heading {columns} key="app" label="Application" /><Heading {columns} key="action" label="Action" /><Heading {columns} key="rule" label="Rule" /><Heading {columns} key="sent" label="Sent" class="num" /><Heading {columns} key="received" label="Received" class="num" /></tr>
      </thead>
      <tbody>
        {#each list as e (e.id)}
          <tr>
            <td><button class="icon" aria-label="Details" title="Details" onclick={() => (detail = e)}><FileSearch /></button></td>
            {#if columns.shows("start")}<td class="nowrap">{when(e.start)}</td>{/if}
            {#if columns.shows("end")}<td class="nowrap">{e.open || e.end === null ? "" : when(e.end)}</td>{/if}
            {#if columns.shows("length")}<td class="dim nowrap">{length(e)}</td>{/if}
            {#if columns.shows("from")}<td><Zone name={e.from} /></td>{/if}
            {#if columns.shows("source")}<td><button class="link" title="Show only this source" onclick={() => only({ source: e.source })}>{e.source}</button></td>{/if}
            {#if columns.shows("source_port")}<td>{e.source_port || ""}</td>{/if}
            {#if columns.shows("seen")}<td>{nat(e.nat_source, e.nat_source_port).slice(2)}</td>{/if}
            {#if columns.shows("to")}<td><Zone name={e.to} /></td>{/if}
            {#if columns.shows("destination")}<td><button class="link" title="Show only this destination" onclick={() => only({ destination: e.destination })}>{e.destination}</button> <span class="dim">{nat(e.nat_destination, e.nat_destination_port)}</span></td>{/if}
            {#if columns.shows("service")}<td>{e.protocol}{e.destination_port ? `/${e.destination_port}` : ""}</td>{/if}
            {#if columns.shows("app")}<td>{#if e.app}<button class="link" title="Show only this application" onclick={() => only({ app: e.app! })}>{appName(e.app)}</button>{/if} <span class="dim">{e.host ?? ""}</span></td>{/if}
            {#if columns.shows("action")}<td><Cell field={verdict} item={{ action: e.action }} /></td>{/if}
            {#if columns.shows("rule")}<td><button class="link" title="Show only this rule" onclick={() => only({ rule: e.rule })}>{e.rule}</button></td>{/if}
            {#if columns.shows("sent")}<td class="num" title={e.open ? "Known when the session ends" : ""}>{e.open ? "–" : size(e.sent)}</td>{/if}
            {#if columns.shows("received")}<td class="num">{e.open ? "–" : size(e.received)}</td>{/if}
          </tr>
        {/each}
      </tbody>
    </table>
  {:else}
    <p class="empty">No sessions found.</p>
  {/if}
  {#if more && !live}<p class="empty"><button onclick={() => load(true)}>Show older</button></p>{/if}
</div>
</div>

{#if detail}
  {const e = $derived(detail)}
  <Dialog title="Session {e.id}" wide onclose={() => (detail = null)}>
    <dl class="know">
      <dt>Action</dt><dd><Cell field={verdict} item={{ action: e.action }} /></dd>
      <dt>Rule</dt><dd>{e.rule || "none, denied by default"}</dd>
      <dt>Start</dt><dd>{when(e.start)}</dd>
      <dt>End</dt><dd>{e.open ? "still open" : e.end === null ? "unknown" : `${when(e.end)}, after ${e.end - e.start} s`}</dd>
      <dt>Source</dt><dd><Zone name={e.from} /> {e.source}{e.source_port ? `:${e.source_port}` : ""} {#if e.nat_source}<span class="dim">seen outside as {e.nat_source}{e.nat_source_port ? `:${e.nat_source_port}` : ""}</span>{/if}</dd>
      <dt>Destination</dt><dd><Zone name={e.to} /> {e.destination}{e.destination_port ? `:${e.destination_port}` : ""} {#if e.nat_destination}<span class="dim">sent on to {e.nat_destination}{e.nat_destination_port ? `:${e.nat_destination_port}` : ""}</span>{/if}</dd>
      <dt>Protocol</dt><dd>{e.protocol}</dd>
      <dt>Application</dt><dd>{e.app ? appName(e.app) : "not known"}</dd>
      <dt>Host name</dt><dd>{e.host ?? "not seen"}</dd>
      <dt>Sent, received</dt><dd>{e.open ? "known when the session ends" : `${size(e.sent)}, ${size(e.received)}`}</dd>
    </dl>
  </Dialog>
{/if}
