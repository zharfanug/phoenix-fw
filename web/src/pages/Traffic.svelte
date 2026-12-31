<script lang="ts">
  import { call, errorText, when } from "../lib/api";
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
  const PAGE = 100;
  const empty = { source: "", destination: "", port: "", protocol: "", app: "", host: "", action: "", rule: "", from: "", to: "", since: "", until: "" };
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
  const size = (n: number) => {
    let i = 0;
    for (; n >= 1024 && i < 4; i++) n /= 1024;
    return `${i && n < 10 ? n.toFixed(1) : Math.round(n)} ${["B", "KiB", "MiB", "GiB", "TiB"][i]}`;
  };
  const length = (e: Entry) => (e.open ? "open" : e.end === null ? "?" : `${e.end - e.start} s`);
  const appName = (id: string) => session.catalog.apps.find((a) => a.id === id)?.name ?? id;
  const nat = (ip: string | null, port: number | null) => (ip ? `→ ${ip}${port ? `:${port}` : ""}` : "");
</script>

<div class="bar">
  <h1>Traffic</h1>
  <span class="dim">Sessions of rules that log. The oldest are deleted when the log is full.</span>
  <span class="space"></span>
  <label><input type="checkbox" bind:checked={live} /> Refresh every 3 s</label>
</div>

<form class="filters" onsubmit={search}>
  <label>Source <input bind:value={filter.source} placeholder="10.0.0.0/24" /></label>
  <label>Destination <input bind:value={filter.destination} placeholder="192.0.2.1" /></label>
  <label>Port <input type="number" min="0" max="65535" bind:value={filter.port} /></label>
  <label>Protocol <input bind:value={filter.protocol} placeholder="tcp" size="5" /></label>
  <label>Application
    <select bind:value={filter.app}><option value="">any</option>{#each session.catalog.apps as a (a.id)}<option value={a.id}>{a.name}</option>{/each}</select>
  </label>
  <label>Host name <input bind:value={filter.host} placeholder="example.com" size="14" /></label>
  <label>Action
    <select bind:value={filter.action}>{#each ["", "allow", "deny", "reject"] as a (a)}<option value={a}>{a || "any"}</option>{/each}</select>
  </label>
  <label>Rule <input bind:value={filter.rule} size="12" /></label>
  <label>From zone <select bind:value={filter.from}><option value="">any</option>{#each zones as z (z)}<option>{z}</option>{/each}</select></label>
  <label>To zone <select bind:value={filter.to}><option value="">any</option>{#each zones as z (z)}<option>{z}</option>{/each}</select></label>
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
        <tr><th>Start</th><th>Length</th><th>From</th><th>Source</th><th>To</th><th>Destination</th><th>Service</th><th>Application</th><th>Action</th><th>Rule</th><th>Sent</th><th>Received</th></tr>
      </thead>
      <tbody>
        {#each list as e (e.id)}
          <tr>
            <td>{when(e.start)}</td>
            <td class="dim">{length(e)}</td>
            <td>{e.from}</td>
            <td><button class="link" title="Show only this source" onclick={() => only({ source: e.source })}>{e.source}</button> <span class="dim">{nat(e.nat_source, null)}</span></td>
            <td>{e.to}</td>
            <td><button class="link" title="Show only this destination" onclick={() => only({ destination: e.destination })}>{e.destination}</button> <span class="dim">{nat(e.nat_destination, e.nat_destination_port)}</span></td>
            <td>{e.protocol}{e.destination_port ? `/${e.destination_port}` : ""}</td>
            <td>{#if e.app}<button class="link" title="Show only this application" onclick={() => only({ app: e.app! })}>{appName(e.app)}</button>{/if} <span class="dim">{e.host ?? ""}</span></td>
            <td class={e.action}>{e.action}</td>
            <td><button class="link" title="Show only this rule" onclick={() => only({ rule: e.rule })}>{e.rule}</button></td>
            <td title={e.open ? "Known when the session ends" : ""}>{e.open ? "–" : size(e.sent)}</td>
            <td>{e.open ? "–" : size(e.received)}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  {:else}
    <p class="empty">No sessions found.</p>
  {/if}
</div>
{#if more && !live}<p><button onclick={() => load(true)}>Show older</button></p>{/if}
