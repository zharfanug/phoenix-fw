<script lang="ts">
  import ArrowLeftRight from "@lucide/svelte/icons/arrow-left-right";
  import X from "@lucide/svelte/icons/x";
  import { readActivity, type Activity, type Measure, type Sum } from "../lib/activity";
  import { counted, errorText, size, when } from "../lib/api";
  import Bars from "../lib/Bars.svelte";
  import Ranking from "../lib/Ranking.svelte";
  import { go, href, route } from "../lib/route.svelte";
  import { session, type Item } from "../lib/state.svelte";

  const KEYS = ["app", "rule", "source", "destination", "host", "protocol", "port", "from", "to", "action"] as const;
  type Key = (typeof KEYS)[number];
  const labels: Record<Key, string> = { app: "Application", rule: "Rule", source: "Source", destination: "Destination", host: "Host name", protocol: "Protocol", port: "Port", from: "From zone", to: "To zone", action: "Action" };
  const periods: [hours: string, name: string][] = [["0.25", "Last 15 minutes"], ["1", "Last hour"], ["6", "Last 6 hours"], ["24", "Last 24 hours"], ["168", "Last 7 days"], ["720", "Last 30 days"]];

  // The address has the filters, so Back takes the last one away. App makes
  // this page again when it changes.
  const query: Record<string, string> = Object.fromEntries(route.query);
  const by: Measure = query.by === "sessions" ? "sessions" : "bytes";
  const hours = query.hours ?? "1";
  const filters = KEYS.filter((k) => query[k]);
  const change = (next: Record<string, string>) => go(href("activity", { ...query, ...next }));

  let data = $state.raw<Activity | null>(null);
  let error = $state("");
  let busy = $state(true);
  const times = () => {
    if (query.since && query.until) return { since: query.since, until: query.until };
    const now = Math.floor(Date.now() / 1000 + session.skew);
    return { since: String(now - Math.round(Number(hours) * 3600) || now - 3600), until: String(now) };
  };
  const asked = times();
  readActivity({ ...Object.fromEntries(filters.map((k) => [k, query[k]!])), ...asked }).then(
    (d) => (data = d),
    (e) => (error = errorText(e)),
  ).finally(() => (busy = false));

  const appName = (id: string) => session.catalog.apps.find((a) => a.id === id)?.name ?? id;
  /** An address with the name of its object, if it has one of its own. */
  const owners = $derived(new Map(((session.config.addresses ?? []) as Item[]).filter((a) => a.type === "network").map((a) => [String(a.value).replace(/\/32$/, ""), a.name as string])));
  const address = (ip: string) => (owners.has(ip) ? `${owners.get(ip)} (${ip})` : ip);
  const shownFilter = (k: Key) => (k === "app" ? appName(query[k]!) : query[k]!);

  const lists: { key: keyof Activity["top"]; title: string; name?: (v: string) => string }[] = [
    { key: "app", title: "Applications", name: appName },
    { key: "rule", title: "Rules" },
    { key: "source", title: "Sources", name: address },
    { key: "destination", title: "Destinations", name: address },
    { key: "host", title: "Host names" },
    { key: "service", title: "Services" },
    { key: "from", title: "From zones" },
    { key: "to", title: "To zones" },
  ];
  function pick(key: keyof Activity["top"], value: string) {
    if (key !== "service") return change({ [key]: value });
    const [protocol = "", port = ""] = value.split("/");
    change({ protocol, port });
  }
  const part = (s: Sum) => (s.sessions ? ` (${((s.blocked / s.sessions) * 100).toFixed(s.blocked * 100 < s.sessions * 10 ? 1 : 0)}%)` : "");
</script>

<div class="bar">
  <h1>Activity</h1>
  <span class="dim">Sums over the traffic log. Press a name to see only that.</span>
  <span class="space"></span>
  <a class="button with-icon" href={href("traffic", { ...Object.fromEntries(filters.map((k) => [k, query[k]])), ...asked })}><ArrowLeftRight />Show sessions</a>
</div>

<div class="filters chips">
  <label>Time
    <select value={query.since ? "" : hours} onchange={(e) => change({ hours: e.currentTarget.value, since: "", until: "" })}>
      {#if query.since}<option value="">{when(Number(query.since))} – {when(Number(query.until))}</option>{/if}
      {#each periods as [h, name] (h)}<option value={h}>{name}</option>{/each}
    </select>
  </label>
  <label>Measure
    <select value={by} onchange={(e) => change({ by: e.currentTarget.value })}><option value="bytes">Bytes</option><option value="sessions">Sessions</option></select>
  </label>
  <label>Action
    <select value={query.action ?? ""} onchange={(e) => change({ action: e.currentTarget.value })}>{#each ["", "allow", "deny", "reject"] as a (a)}<option value={a}>{a || "any"}</option>{/each}</select>
  </label>
  {#each filters.filter((k) => k !== "action") as k (k)}
    <button class="chip" title="Take this filter away" onclick={() => change({ [k]: "" })}>{labels[k]}: <b>{shownFilter(k)}</b><X /></button>
  {/each}
  {#if filters.length > 1}<button class="link" onclick={() => go(href("activity", { hours, by: query.by }))}>Clear</button>{/if}
</div>

{#if error}<p class="error" role="alert">{error}</p>{/if}
{#if busy}<p class="dim" role="status">Adding up…</p>{/if}
{#if data}
  {const d = $derived(data)}
  {#if d.begins}<p class="dim">The sums begin at {when(d.begins)}. Older sessions are no longer in the log, or too many for one sum.</p>{/if}
  <div class="cards">
    <section class="card s12">
      <h2>{counted(d.total.sessions, "session")}, {d.total.blocked.toLocaleString()} blocked{part(d.total)}, {size(d.total.sent + d.total.received)}</h2>
      <div class="inside"><Bars data={d} {by} onpick={(since, until) => change({ since: String(since), until: String(until) })} /></div>
    </section>
    {#each lists as l (l.key)}
      <section class="card s6">
        <h2>{l.title}<span class="dim">{d.top[l.key].different > 10 ? `the first 10 of ${d.top[l.key].different.toLocaleString()}` : ""}</span></h2>
        <div class="inside"><Ranking values={d.top[l.key].values} {by} name={l.name} onpick={(v) => pick(l.key, v)} /></div>
      </section>
    {/each}
  </div>
  <p class="dim">Bytes of a session count when it ends, at the time it began. Only rules with “Log” appear. Applications are known for rules that look at them, or with Policies &gt; App-ID for all.</p>
{/if}
