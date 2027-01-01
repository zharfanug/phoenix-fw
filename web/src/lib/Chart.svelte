<script lang="ts">
  import { rate } from "./api";

  interface Point {
    /** In milliseconds. */
    time: number;
    received: number;
    sent: number;
  }
  let { points, span }: { points: Point[]; span: number } = $props();
  const H = 190, LEFT = 74, TOP = 10, BOTTOM = 22;
  let width = $state(600);
  let over = $state<number | null>(null);

  const end = $derived(points.at(-1)?.time ?? Date.now());
  /** The next round number: 1, 2 or 5 and zeros. */
  function round(n: number) {
    const p = 10 ** Math.floor(Math.log10(n));
    return [1, 2, 5, 10].map((f) => f * p).find((v) => v >= n)!;
  }
  const most = $derived(round(Math.max(1000, ...points.flatMap((p) => [p.received, p.sent]))));
  const x = (t: number) => LEFT + (1 - (end - t) / span) * (width - LEFT - 8);
  const y = (v: number) => TOP + (1 - v / most) * (H - TOP - BOTTOM);
  const line = (key: "received" | "sent") => points.map((p) => `${x(p.time).toFixed(1)},${y(p[key]).toFixed(1)}`).join(" ");
  const shown = $derived((over !== null && points[over]) || points.at(-1));

  function move(e: PointerEvent) {
    const at = e.clientX - (e.currentTarget as Element).getBoundingClientRect().left;
    let best = 0;
    points.forEach((p, i) => Math.abs(x(p.time) - at) < Math.abs(x(points[best]!.time) - at) && (best = i));
    over = points.length ? best : null;
  }
</script>

<div class="chart" bind:clientWidth={width}>
  <div class="legend">
    <span><i class="one"></i>Received <b>{rate(shown?.received ?? 0)}</b></span>
    <span><i class="two"></i>Sent <b>{rate(shown?.sent ?? 0)}</b></span>
    <span class="dim">{over !== null && shown ? new Date(shown.time).toLocaleTimeString() : "now"}</span>
  </div>
  <svg viewBox="0 0 {width} {H}" role="img" aria-label="Traffic of the last minutes" onpointermove={move} onpointerleave={() => (over = null)}>
    {#each [0, 0.5, 1] as part (part)}
      <line class="gridline" x1={LEFT} x2={width - 8} y1={y(most * part)} y2={y(most * part)} />
      <text x={LEFT - 8} y={y(most * part) + 4} text-anchor="end">{rate(most * part)}</text>
    {/each}
    <text x={LEFT} y={H - 5}>{Math.round(span / 60000)} min ago</text>
    <text x={width - 8} y={H - 5} text-anchor="end">now</text>
    <polyline class="two" points={line("sent")} />
    <polyline class="one" points={line("received")} />
    {#if over !== null && shown}<line class="cross" x1={x(shown.time)} x2={x(shown.time)} y1={TOP} y2={H - BOTTOM} />{/if}
  </svg>
</div>
