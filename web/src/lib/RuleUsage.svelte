<script lang="ts">
  import { isPartial, readActivity, readUsage } from "./activity";
  import { counted, errorText, size, when } from "./api";
  import Ranking from "./Ranking.svelte";
  import { href } from "./route.svelte";
  import { session, type Item } from "./state.svelte";

  let { rule }: { rule: Item } = $props();
  const DAYS = 30;
  const since = Math.floor(Date.now() / 1000 + session.skew) - DAYS * 86400;
  const appName = (id: string) => session.catalog.apps.find((a) => a.id === id)?.name ?? id;
</script>

{#await readUsage() then all}
  {const u = $derived(all[rule.id])}
  {#if u}
    <dl class="know">
      <dt>Sessions</dt><dd>{u.hits.toLocaleString()} <span class="dim">{isPartial(u) ? `counted since ${when(u.since)}` : ""}</span></dd>
      <dt>First used</dt><dd>{u.first ? `${isPartial(u) ? "by " : ""}${when(u.first)}` : isPartial(u) ? "not since then" : "never"}</dd>
      <dt>Last used</dt><dd>{u.last ? when(u.last) : isPartial(u) ? "not since then" : "never"}</dd>
      <dt>Created</dt><dd>{when(u.created)}</dd>
      <dt>Last changed</dt><dd>{when(u.changed)}, by {u.author}</dd>
    </dl>
  {:else}<p class="dim">This rule is not in the running configuration yet.</p>{/if}
{:catch e}<p class="error">{errorText(e)}</p>{/await}

<h2 class="top">Last {DAYS} days in the traffic log</h2>
{#if !rule.log}<p class="dim">This rule does not log now.</p>{/if}
{#await readActivity({ rule: rule.name, since: String(since) })}<p class="dim">Adding up…</p>
{:then a}
  {#if a.total.sessions}
    <p>{counted(a.total.sessions, "session")}, {size(a.total.sent)} sent, {size(a.total.received)} received.
      {#if a.begins}<span class="dim">Only since {when(a.begins)}.</span>{/if}
      <a href={href("traffic", { rule: rule.name })}>Show sessions</a>, <a href={href("activity", { rule: rule.name, hours: DAYS * 24 })}>show activity</a></p>
    <div class="halves">
      <section><h2>Applications</h2><Ranking values={a.top.app.values} by="sessions" name={appName} most={6} /></section>
      <section><h2>Sources</h2><Ranking values={a.top.source.values} by="sessions" most={6} /></section>
    </div>
  {:else}<p class="dim">No sessions.</p>{/if}
{:catch e}<p class="error">{errorText(e)}</p>{/await}
