<script lang="ts">
  import type { Activity, Measure, Sum } from "./activity";
  import { size } from "./api";

  let { data, by, onpick }: { data: Activity; by: Measure; onpick: (since: number, until: number) => void } = $props();
  const H = 190, LEFT = 74, TOP = 10, BOTTOM = 22;
  let width = $state(600);
  let over = $state<number | null>(null);
  /** Two parts of each bar, the lower one first. */
  const parts = (s: Sum): [number, number] => (by === "bytes" ? [s.received, s.sent] : [s.sessions - s.blocked, s.blocked]);
  const names = $derived(by === "bytes" ? ["Received", "Sent"] : ["Allowed", "Blocked"]);
  const text = (n: number) => (by === "bytes" ? size(n) : n.toLocaleString());

  /** A round number, also for bytes. */
  function round(n: number) {
    const unit = by === "bytes" ? 1024 ** Math.floor(Math.log(n) / Math.log(1024)) : 1;
    const p = 10 ** Math.floor(Math.log10(n / unit));
    return [1, 2, 4, 5, 10].map((f) => f * p * unit).find((v) => v >= n)!;
  }
  const most = $derived(round(Math.max(by === "bytes" ? 1024 : 10, ...data.times.map((t) => parts(t)[0] + parts(t)[1]))));
  const wide = $derived((width - LEFT - 8) / data.times.length);
  const y = (v: number) => (v / most) * (H - TOP - BOTTOM);
  const shown = $derived(over !== null ? data.times[over] : undefined);
  const day = $derived(data.until - data.since >= 86400);
  const time = (s: number) => new Date(s * 1000).toLocaleString([], day ? { dateStyle: "short", timeStyle: "short" } : { timeStyle: data.step < 60 ? "medium" : "short" });
  const start = (n: number) => data.since + n * data.step;
  const sum = $derived(parts(shown ?? data.total));
</script>

<div class="chart" bind:clientWidth={width}>
  <div class="legend">
    <span><i class="one"></i>{names[0]} <b>{text(sum[0])}</b></span>
    <span><i class="two"></i>{names[1]} <b>{text(sum[1])}</b></span>
    <span class="dim">{over !== null ? `${time(start(over))} – ${time(Math.min(start(over + 1), data.until))}` : "in all"}</span>
  </div>
  <!-- The lists below say the same in words, and the filters do what a click does. -->
  <svg viewBox="0 0 {width} {H}" role="img" aria-label="{names[0]} and {names[1]!.toLowerCase()} over the time" onpointerleave={() => (over = null)}>
    {#each [0, 0.5, 1] as part (part)}
      <line class="gridline" x1={LEFT} x2={width - 8} y1={H - BOTTOM - y(most * part)} y2={H - BOTTOM - y(most * part)} />
      <text x={LEFT - 8} y={H - BOTTOM - y(most * part) + 4} text-anchor="end">{text(most * part)}</text>
    {/each}
    <text x={LEFT} y={H - 5}>{time(data.since)}</text>
    <text x={width - 8} y={H - 5} text-anchor="end">{time(data.until)}</text>
    {#each data.times as t, n (n)}
      {const [low, high] = $derived(parts(t))}
      {const gap = $derived(wide > 5 ? 2 : 0.5)}
      <g class={["bar-of", { over: over === n }]}>
        {#if low}<rect class="one" x={LEFT + n * wide} width={Math.max(0.5, wide - gap)} y={H - BOTTOM - y(low)} height={y(low)} />{/if}
        {#if high}<rect class="two" x={LEFT + n * wide} width={Math.max(0.5, wide - gap)} y={H - BOTTOM - y(low + high)} height={Math.max(0.5, y(high) - (low ? 1 : 0))} />{/if}
        <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
        <rect class="hit" x={LEFT + n * wide} width={wide} y={TOP} height={H - TOP - BOTTOM} onpointerenter={() => (over = n)} onclick={() => data.step >= 60 && onpick(start(n), Math.min(start(n + 1), data.until))} />
      </g>
    {/each}
  </svg>
</div>
