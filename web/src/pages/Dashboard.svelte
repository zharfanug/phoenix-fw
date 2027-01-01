<script lang="ts">
  import { call, counted, duration, errorText, rate, size, when, type Health } from "../lib/api";
  import Chart from "../lib/Chart.svelte";
  import { session, type Item } from "../lib/state.svelte";
  import Zone from "../lib/Zone.svelte";

  const EVERY = 3000;
  const SPAN = 180_000;
  type Reading = { time: number; health: Health["reading"] };
  type Session = { id: number; start: number; app: string | null; rule: string; source: string; destination: string; destination_port: number; protocol: string; from: string; to: string };
  type Version = { number: number; time: number; author: string; comment: string };

  let readings = $state.raw<Reading[]>([]);
  let alerts = $state.raw<Health["alerts"]>([]);
  let error = $state("");
  let paused = $state(false);
  let picked = $state("");

  async function read() {
    try {
      const { data } = await call<Health>("GET", "health");
      const time = Date.now();
      readings = [...readings.filter((r) => time - r.time <= SPAN + EVERY), { time, health: data.reading }];
      alerts = data.alerts;
      error = "";
    } catch (e) {
      error = errorText(e);
    }
  }
  $effect(() => {
    if (paused) return;
    read();
    // Not for ever, or an open page would keep its login alive.
    let left = 200;
    const timer = setInterval(() => (--left ? read() : (paused = true)), EVERY);
    return () => clearInterval(timer);
  });

  const last = $derived(readings.at(-1)?.health);
  const before = $derived(readings.at(-2));
  const names = $derived(Object.keys(last?.interfaces ?? {}));
  const busiest = $derived(names.toSorted((a, b) => last!.interfaces[b]!.received_bytes - last!.interfaces[a]!.received_bytes)[0] ?? "");
  const shown = $derived(picked || busiest);
  function rates(name: string, from?: Reading, to?: Reading) {
    const [a, b] = [from?.health.interfaces[name], to?.health.interfaces[name]];
    if (!a || !b) return { received: 0, sent: 0 };
    // The counters start again after a restart.
    const per = (k: "received_bytes" | "sent_bytes") => Math.max(0, ((b[k] - a[k]) * 8000) / (to!.time - from!.time));
    return { received: per("received_bytes"), sent: per("sent_bytes") };
  }
  const points = $derived(readings.slice(1).map((r, i) => ({ time: r.time, ...rates(shown, readings[i], r) })));
  const processor = $derived(last && before ? Math.max(0, (last.cpu_seconds - before.health.cpu_seconds) / (((readings.at(-1)!.time - before.time) / 1000) * last.processors)) : 0);

  const meters = $derived(last ? [
    { name: "Processor", part: processor, text: `${Math.round(Math.min(1, processor) * 100)} % of ${counted(last.processors, "core")}` },
    { name: "Memory", part: last.memory.used / last.memory.total, text: `${size(last.memory.used)} of ${size(last.memory.total)}` },
    { name: "Disk", part: last.disk.used / last.disk.total, text: `${size(last.disk.used)} of ${size(last.disk.total)}` },
    { name: "Sessions", part: last.sessions.used / last.sessions.total, text: `${last.sessions.used.toLocaleString()} of ${last.sessions.total.toLocaleString()}` },
  ] : []);

  const traffic = (query: string) => call<Session[]>("GET", `traffic?${query}`).then((r) => r.data);
  const apps = traffic("action=allow&limit=1000").then((list) => {
    const count = new Map<string, number>();
    for (const s of list) if (s.app) count.set(s.app, (count.get(s.app) ?? 0) + 1);
    return [...count].sort((a, b) => b[1] - a[1]).slice(0, 8);
  });
  const denied = traffic("action=deny&limit=7");
  const versions = $derived.by(() => (void session.status.running, call<Version[]>("GET", "versions").then((r) => r.data.slice(0, 5))));
  const appName = (id: string) => session.catalog.apps.find((a) => a.id === id)?.name ?? id;
  const interfaceOf = (name: string): Item | undefined => [...(session.config.interfaces ?? []), ...(session.config.tunnels ?? [])].find((i) => i.name === name);
</script>

{#if error}<p class="error" role="alert">{error}</p>{/if}
{#if paused}<p class="dim">Paused after ten minutes. <button onclick={() => (paused = false)}>Continue</button></p>{/if}
<div class="cards">
  <section class="card s4">
    <h2>Firewall</h2>
    <div class="inside">
      <dl class="know">
        <dt>Host name</dt><dd>{session.status.ha?.hostname ?? session.config.hostname}</dd>
        <dt>Release</dt><dd><a href="#releases">{session.status.release}</a></dd>
        <dt>Configuration</dt><dd><a href="#versions">Version {session.status.running}</a>{#if session.changes}, {counted(session.changes, "change")} not committed{/if}</dd>
        <dt>Running for</dt><dd>{last ? duration(last.uptime) : ""}</dd>
        <dt>High availability</dt><dd><a href="#ha">{session.status.ha ? (session.status.ha.active ? "Active" : "Standby") : "Single firewall"}</a></dd>
        <dt>Rules</dt><dd><a href="#policy">{session.config.policy?.length ?? 0} security</a>, <a href="#nat">{session.config.nat?.length ?? 0} NAT</a></dd>
      </dl>
    </div>
  </section>
  <section class="card s4">
    <h2>Resources</h2>
    <div class="inside">
      {#each meters as m (m.name)}
        <div class={["meter", { full: m.part > 0.9 }]}>
          <span>{m.name}</span><span class="dim">{m.text}{m.part > 0.9 ? ", nearly full" : ""}</span>
          <svg viewBox="0 0 100 7" preserveAspectRatio="none" aria-hidden="true"><rect width={Math.min(100, m.part * 100)} height="7" /></svg>
        </div>
      {/each}
    </div>
  </section>
  <section class="card s4">
    <h2>Alerts</h2>
    {#if alerts.length}
      <table><tbody>{#each alerts as a (a.text)}<tr><td class="error">{a.text}<div class="dim">since {when(a.since)}</div></td></tr>{/each}</tbody></table>
    {:else}<p class="empty">Nothing is wrong.</p>{/if}
  </section>

  <section class="card s8">
    <h2>Traffic <select aria-label="Interface" value={shown} onchange={(e) => (picked = e.currentTarget.value)}>{#each names as n (n)}<option>{n}</option>{/each}</select></h2>
    <div class="inside"><Chart {points} span={SPAN} /></div>
  </section>
  <section class="card s4">
    <h2>Applications <a href="#activity">Activity</a></h2>
    {#await apps then list}
      {#if list.length}
        <div class="inside">
          <div class="rank">
            {#each list as [id, n] (id)}
              <span>{appName(id)}</span>
              <svg viewBox="0 0 100 12" preserveAspectRatio="none" aria-hidden="true"><rect width={(n / list[0]![1]) * 100} height="12" /></svg>
              <span class="dim">{n}</span>
            {/each}
          </div>
          <p class="dim">Sessions among the last 1,000 in the log.</p>
        </div>
      {:else}<p class="empty">None seen. Policies &gt; App-ID can look at all traffic.</p>{/if}
    {:catch e}<p class="error">{errorText(e)}</p>{/await}
  </section>

  <section class="card s6">
    <h2>Interfaces</h2>
    <table>
      <thead><tr><th>Name</th><th>Zone</th><th>Address</th><th class="num">Receiving</th><th class="num">Sending</th></tr></thead>
      <tbody>
        {#each names as n (n)}
          {const i = $derived(interfaceOf(n))}
          {const a = $derived(session.adapters.find((x) => x.name === n))}
          {const r = $derived(rates(n, before, readings.at(-1)))}
          <tr>
            <td class="nowrap"><span class={["dot", { off: a && !a.up }]}></span>{n}<span class="hidden">{a && !a.up ? "down" : "up"}</span></td>
            <td>{#if i?.zone}<Zone id={i.zone} />{:else}<span class="dim">{i ? "management" : "not used"}</span>{/if}</td>
            <td>{i?.address ?? a?.addresses.join(", ") ?? ""}</td>
            <td class="num">{rate(r.received)}</td><td class="num">{rate(r.sent)}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </section>
  <section class="card s6">
    <h2>Last commits</h2>
    {#await versions then list}
      <table>
        <thead><tr><th>Version</th><th>Time</th><th>By</th><th>Comment</th></tr></thead>
        <tbody>{#each list as v (v.number)}<tr><td>{v.number}</td><td class="nowrap">{when(v.time)}</td><td>{v.author}</td><td>{v.comment}</td></tr>{/each}</tbody>
      </table>
    {:catch e}<p class="error">{errorText(e)}</p>{/await}
  </section>
  <section class="card s12">
    <h2>Last denied sessions</h2>
    {#await denied then list}
      {#if list.length}
        <table>
          <thead><tr><th>Time</th><th>From</th><th>Source</th><th>Destination</th><th>Service</th></tr></thead>
          <tbody>{#each list as s (s.id)}<tr><td class="nowrap">{new Date(s.start * 1000).toLocaleTimeString()}</td><td><Zone name={s.from} /></td><td>{s.source}</td><td>{s.destination}</td><td>{s.protocol}{s.destination_port ? `/${s.destination_port}` : ""}</td></tr>{/each}</tbody>
        </table>
      {:else}<p class="empty">None in the log.</p>{/if}
    {:catch e}<p class="error">{errorText(e)}</p>{/await}
  </section>
</div>
