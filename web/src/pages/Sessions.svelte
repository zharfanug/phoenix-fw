<script lang="ts">
  import { onMount } from "svelte";
  import CircleStop from "@lucide/svelte/icons/circle-stop";
  import { call, counted, duration, errorText, rate, size, when } from "../lib/api";
  import { Columns } from "../lib/columns.svelte";
  import ColumnMenu from "../lib/ColumnMenu.svelte";
  import Dialog from "../lib/Dialog.svelte";
  import Heading from "../lib/Heading.svelte";
  import { route } from "../lib/route.svelte";
  import { sections } from "../lib/sections";
  import { session } from "../lib/state.svelte";
  import Zone from "../lib/Zone.svelte";

  interface Entry {
    id: number;
    start: number | null;
    state: "opening" | "open" | "closing" | "refused";
    fast: boolean;
    expires: number | null;
    protocol: string;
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
    rule: string | null;
    from: string | null;
    to: string | null;
    app: string | null;
    host: string | null;
  }
  interface Found {
    total: number;
    matching: number;
    sessions: Entry[];
  }
  const columns = new Columns(
    () => "sessions",
    () => [
      { key: "start", label: "Start", off: true },
      { key: "age", label: "Age" },
      { key: "from", label: "From zone" },
      { key: "source", label: "Source" },
      { key: "source_port", label: "Source port", off: true },
      { key: "seen", label: "Seen outside as", off: true },
      { key: "to", label: "To zone" },
      { key: "destination", label: "Destination" },
      { key: "service", label: "Service" },
      { key: "app", label: "Application" },
      { key: "rule", label: "Rule" },
      { key: "state", label: "State" },
      { key: "expires", label: "Ends without use", off: true },
      { key: "sent", label: "Sent" },
      { key: "received", label: "Received" },
      { key: "rate", label: "Rate" },
    ],
  );
  const empty = { source: "", destination: "", port: "", protocol: "", app: "", host: "", rule: "", from: "", to: "" };
  const linked = Object.fromEntries([...route.query].filter(([k]) => k in empty));
  let filter = $state({ ...empty, ...linked });
  /** The filter in use. It changes only with the Search button. */
  let active = { ...empty, ...linked };
  let sort = $state("newest");
  let limit = $state(200);
  let found = $state.raw<Found | null>(null);
  /** Bits per second since the reading before, by session. */
  let rates = $state.raw(new Map<number, number>());
  let last: { at: number; bytes: Map<number, number> } | null = null;
  let live = $state(true);
  let error = $state("");
  let extra = $state(Object.keys(linked).some((k) => !["source", "destination", "port", "app"].includes(k)));
  let chosen = $state.raw<number[]>([]);
  let ending = $state.raw<Entry[] | null>(null);
  const mayEnd = $derived(session.canEdit(sections.protection!));

  let round = 0;
  async function load() {
    const mine = ++round;
    const q = new URLSearchParams({ sort, limit: String(limit) });
    for (const [k, v] of Object.entries(active)) if (v.trim()) q.set(k, v.trim());
    try {
      const { data } = await call<Found>("GET", `sessions?${q}`);
      if (mine !== round) return;
      const now = { at: performance.now(), bytes: new Map(data.sessions.map((s) => [s.id, s.sent + s.received])) };
      const before = last;
      rates = new Map(before ? [...now.bytes].flatMap(([id, n]) => (before.bytes.has(id) ? [[id, (Math.max(0, n - before.bytes.get(id)!) * 8000) / (now.at - before.at)] as const] : [])) : []);
      last = now;
      found = data;
      chosen = chosen.filter((id) => now.bytes.has(id));
      error = "";
    } catch (e) {
      if (mine !== round) return;
      error = errorText(e);
      live = false;
    }
  }
  function search(e?: Event) {
    e?.preventDefault();
    active = { ...filter };
    last = null;
    return load();
  }
  function only(change: Partial<typeof empty>) {
    Object.assign(filter, change);
    search();
  }
  onMount(load);
  $effect(() => {
    if (!live) return;
    const timer = setInterval(load, 3000);
    return () => clearInterval(timer);
  });

  async function end() {
    await call("POST", "sessions/end", { ids: ending!.map((s) => s.id) });
    chosen = [];
    await load();
  }
  const toggle = (id: number) => (chosen = chosen.includes(id) ? chosen.filter((c) => c !== id) : [...chosen, id]);
  const list = $derived(found?.sessions ?? []);
  const zones = $derived((session.config.zones ?? []).map((z: { name: string }) => z.name) as string[]);
  const appName = (id: string) => session.catalog.apps.find((a) => a.id === id)?.name ?? id;
  const at = (ip: string | null, port: number | null) => (ip ? `${ip}${port ? `:${port}` : ""}` : "");
  const age = (s: Entry) => {
    if (!s.start) return "";
    const n = Math.max(0, Math.round(Date.now() / 1000 + session.skew - s.start));
    return n < 60 ? `${n} s` : duration(n);
  };
</script>

<div class="fill">
<div class="bar">
  <h1>Sessions</h1>
  <span class="dim">{#if found}{found.matching === found.total ? `${counted(found.total, "session")} open` : `${found.matching.toLocaleString()} of ${counted(found.total, "open session")}`}{/if}</span>
  <span class="space"></span>
  {#if mayEnd}<button class="danger with-icon" disabled={!chosen.length} onclick={() => (ending = list.filter((s) => chosen.includes(s.id)))}><CircleStop />End{chosen.length ? ` ${chosen.length}` : ""}</button>{/if}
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
  <label>First <select bind:value={sort} onchange={() => search()}><option value="newest">the newest</option><option value="oldest">the oldest</option><option value="largest">the largest</option></select></label>
  {#if extra}
  <label>From zone <select bind:value={filter.from}><option value="">any</option>{#each zones as z (z)}<option>{z}</option>{/each}</select></label>
  <label>To zone <select bind:value={filter.to}><option value="">any</option>{#each zones as z (z)}<option>{z}</option>{/each}</select></label>
  <label>Rule <input bind:value={filter.rule} size="12" /></label>
  <label>Host name <input bind:value={filter.host} placeholder="example.com" size="14" /></label>
  <label>Protocol <input bind:value={filter.protocol} placeholder="tcp" size="5" /></label>
  {/if}
  <button class="primary">Search</button>
  <button type="button" onclick={() => only(empty)}>Clear</button>
  <button type="button" class="link" aria-expanded={extra} onclick={() => (extra = !extra)}>{extra ? "Fewer filters" : "More filters"}</button>
</form>
{#if error}<p class="error" role="alert">{error}</p>{/if}

<div class="grid log">
  {#if list.length}
    <table>
      <thead>
        <tr>{#if mayEnd}<th class="pick"><input type="checkbox" aria-label="Choose all" checked={chosen.length === list.length} onchange={(e) => (chosen = e.currentTarget.checked ? list.map((s) => s.id) : [])} /></th>{/if}<Heading {columns} key="start" label="Start" /><Heading {columns} key="age" label="Age" /><Heading {columns} key="from" label="From" /><Heading {columns} key="source" label="Source" /><Heading {columns} key="source_port" label="Source port" /><Heading {columns} key="seen" label="Seen outside as" /><Heading {columns} key="to" label="To" /><Heading {columns} key="destination" label="Destination" /><Heading {columns} key="service" label="Service" /><Heading {columns} key="app" label="Application" /><Heading {columns} key="rule" label="Rule" title="Empty if the rule does not log, or if the session is with the firewall itself" /><Heading {columns} key="state" label="State" /><Heading {columns} key="expires" label="Ends without use" /><Heading {columns} key="sent" label="Sent" class="num" /><Heading {columns} key="received" label="Received" class="num" /><Heading {columns} key="rate" label="Rate" class="num" title="Both ways, since the last refresh" /></tr>
      </thead>
      <tbody>
        {#each list as s (s.id)}
          <tr aria-selected={chosen.includes(s.id)}>
            {#if mayEnd}<td class="keep pick"><input type="checkbox" aria-label="Choose {s.source} to {s.destination}" checked={chosen.includes(s.id)} onchange={() => toggle(s.id)} /></td>{/if}
            {#if columns.shows("start")}<td class="nowrap">{s.start ? when(s.start) : ""}</td>{/if}
            {#if columns.shows("age")}<td class="nowrap">{age(s)}</td>{/if}
            {#if columns.shows("from")}<td>{#if s.from}<Zone name={s.from} />{/if}</td>{/if}
            {#if columns.shows("source")}<td><button class="link" title="Show only this source" onclick={() => only({ source: s.source })}>{s.source}</button></td>{/if}
            {#if columns.shows("source_port")}<td>{s.source_port || ""}</td>{/if}
            {#if columns.shows("seen")}<td>{at(s.nat_source, s.nat_source_port)}</td>{/if}
            {#if columns.shows("to")}<td>{#if s.to}<Zone name={s.to} />{/if}</td>{/if}
            {#if columns.shows("destination")}<td><button class="link" title="Show only this destination" onclick={() => only({ destination: s.destination })}>{s.destination}</button> {#if s.nat_destination}<span class="dim">→ {at(s.nat_destination, s.nat_destination_port)}</span>{/if}</td>{/if}
            {#if columns.shows("service")}<td>{s.protocol}{s.destination_port ? `/${s.destination_port}` : ""}</td>{/if}
            {#if columns.shows("app")}<td>{#if s.app}<button class="link" title="Show only this application" onclick={() => only({ app: s.app! })}>{appName(s.app)}</button>{/if} <span class="dim">{s.host ?? ""}</span></td>{/if}
            {#if columns.shows("rule")}<td>{#if s.rule}<button class="link" title="Show only this rule" onclick={() => only({ rule: s.rule! })}>{s.rule}</button>{/if}</td>{/if}
            {#if columns.shows("state")}<td class={{ dim: s.state !== "open" }} title={s.fast ? "On the fast path" : ""}>{s.state}</td>{/if}
            {#if columns.shows("expires")}<td class="nowrap">{s.expires === null ? "" : s.expires < 60 ? `${s.expires} s` : duration(s.expires)}</td>{/if}
            {#if columns.shows("sent")}<td class="num">{size(s.sent)}</td>{/if}
            {#if columns.shows("received")}<td class="num">{size(s.received)}</td>{/if}
            {#if columns.shows("rate")}<td class="num">{rates.has(s.id) ? rate(rates.get(s.id)!) : ""}</td>{/if}
          </tr>
        {/each}
      </tbody>
    </table>
  {:else if found}
    <p class="empty">No open sessions{found.total ? " match" : ""}.</p>
  {/if}
  {#if found && found.matching > list.length}
    <p class="empty">{#if limit < 1000}<button onclick={() => ((limit = 1000), load())}>Show up to 1,000</button>{:else}Only the first 1,000 are shown. Use the filters to find others.{/if}</p>
  {/if}
</div>
</div>

{#if ending}
  {const first = $derived(ending.slice(0, 10))}
  <Dialog title="End sessions" action="End" danger onsubmit={end} onclose={() => (ending = null)}>
    <p>End {ending.length === 1 ? "this session" : `these ${ending.length} sessions`} now? Further packets of a TCP connection are dropped, so the program has to connect again.</p>
    <ul>{#each first as s (s.id)}<li>{s.source} → {s.destination} <span class="dim">{s.protocol}{s.destination_port ? `/${s.destination_port}` : ""} {s.app ? appName(s.app) : ""}</span></li>{/each}</ul>
    {#if ending.length > first.length}<p class="dim">And {ending.length - first.length} more.</p>{/if}
    <p class="dim">The rules decide about new connections as always. To keep someone out, add a rule or block the address.</p>
  </Dialog>
{/if}
