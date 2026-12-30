<script lang="ts">
  import { call, errorText, when } from "../lib/api";

  type Usage = { used: number; total: number };
  type Traffic = Record<"received_bytes" | "sent_bytes" | "received_dropped" | "sent_dropped" | "received_errors" | "sent_errors", number>;
  interface Health {
    alerts: { since: number; text: string }[];
    syslog: { server: string; connected: boolean; error: string | null; dropped: number }[];
    reading: { uptime: number; processors: number; load: number; memory: Usage; disk: Usage; sessions: Usage; interfaces: Record<string, Traffic> };
  }
  const get = () => call<Health>("GET", "health");
  let current = $state.raw(get());

  function size(n: number) {
    const units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let i = 0;
    for (; n >= 1024 && i < units.length - 1; i++) n /= 1024;
    return `${i ? n.toFixed(1) : n} ${units[i]}`;
  }
  const of = (u: Usage, text: (n: number) => string) => `${text(u.used)} of ${text(u.total)} (${u.total ? Math.round((u.used / u.total) * 100) : 0} %)`;
  const count = (n: number) => n.toLocaleString();
  function duration(s: number) {
    const [d, h, m] = [Math.floor(s / 86400), Math.floor(s / 3600) % 24, Math.floor(s / 60) % 60];
    return d ? `${d} d ${h} h` : h ? `${h} h ${m} min` : `${m} min`;
  }
</script>

<div class="bar">
  <h1>System</h1>
  <span class="space"></span>
  <button onclick={() => (current = get())}>Refresh</button>
</div>
{#await current then { data }}
  <h2 class="top">Alerts</h2>
  <div class="scroll">
    {#if data.alerts.length}
      <table>
        <thead><tr><th>Since</th><th>Alert</th></tr></thead>
        <tbody>{#each data.alerts as a (a.text)}<tr><td>{when(a.since)}</td><td class="error">{a.text}</td></tr>{/each}</tbody>
      </table>
    {:else}
      <p class="empty">Nothing is wrong.</p>
    {/if}
  </div>

  <h2 class="top">Load</h2>
  <div class="scroll">
    <table class="facts">
      <tbody>
        <tr><th>Running for</th><td>{duration(data.reading.uptime)}</td></tr>
        <tr><th>Processor load</th><td>{data.reading.load.toFixed(2)} of {data.reading.processors}, average of the last minute</td></tr>
        <tr><th>Memory</th><td>{of(data.reading.memory, size)}</td></tr>
        <tr><th>Disk</th><td>{of(data.reading.disk, size)}</td></tr>
        <tr><th>Sessions</th><td>{of(data.reading.sessions, count)}</td></tr>
      </tbody>
    </table>
  </div>

  <h2 class="top">Interfaces since boot</h2>
  <div class="scroll">
    <table>
      <thead><tr><th>Interface</th><th>Received</th><th>Sent</th><th>Dropped</th><th>Errors</th></tr></thead>
      <tbody>
        {#each Object.entries(data.reading.interfaces) as [name, t] (name)}
          <tr><td>{name}</td><td>{size(t.received_bytes)}</td><td>{size(t.sent_bytes)}</td><td>{count(t.received_dropped + t.sent_dropped)}</td><td>{count(t.received_errors + t.sent_errors)}</td></tr>
        {/each}
      </tbody>
    </table>
  </div>

  {#if data.syslog.length}
    <h2 class="top">Syslog servers</h2>
    <div class="scroll">
      <table>
        <thead><tr><th>Server</th><th>State</th><th>Messages lost</th></tr></thead>
        <tbody>
          {#each data.syslog as s, n (n)}
            <tr><td>{s.server}</td><td class={{ error: s.error }}>{s.error ?? (s.connected ? "Working" : "Connecting…")}</td><td>{count(s.dropped)}</td></tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
{:catch e}
  <p class="error" role="alert">{errorText(e)}</p>
{/await}
