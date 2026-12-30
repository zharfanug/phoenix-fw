<script lang="ts">
  import { ApiError, errorText } from "../lib/api";
  import { session } from "../lib/state.svelte";

  let form = $state({ interface: session.adapters[0]?.name ?? "", host: "", protocol: "", port: "", seconds: "60" });
  let error = $state("");
  let running = $state.raw<AbortController | null>(null);
  let packets = $state(0);
  let bytes = $state(0);
  let file = $state("");

  /** Counts whole packets, and where the last one ends: a stop can cut one. */
  function whole(b: Uint8Array): [count: number, end: number] {
    const v = new DataView(b.buffer, b.byteOffset, b.length);
    let [count, at] = [0, 24];
    while (at + 16 <= b.length) {
      const next = at + 16 + v.getUint32(at + 8, true);
      if (next > b.length) break;
      [count, at] = [count + 1, next];
    }
    return [count, at];
  }

  async function start(e: SubmitEvent) {
    e.preventDefault();
    if (file) URL.revokeObjectURL(file);
    [error, file, packets, bytes] = ["", "", 0, 0];
    const stop = (running = new AbortController());
    let all = new Uint8Array(1 << 20);
    try {
      const q = new URLSearchParams(Object.entries(form).map(([k, v]) => [k, String(v ?? "").trim()] as [string, string]).filter(([, v]) => v));
      const r = await fetch(`/api/v1/capture?${q}`, { signal: stop.signal });
      if (!r.ok) throw new ApiError(r.status, await r.json().catch(() => ({})));
      const reader = r.body!.getReader();
      for (let part; !(part = await reader.read()).done; bytes += part.value.length) {
        if (bytes + part.value.length > all.length) {
          const larger = new Uint8Array((bytes + part.value.length) * 2);
          larger.set(all.subarray(0, bytes));
          all = larger;
        }
        all.set(part.value, bytes);
      }
    } catch (x) {
      if (!stop.signal.aborted) error = errorText(x);
    }
    running = null;
    const [count, end] = whole(all.subarray(0, bytes));
    packets = count;
    if (count) file = URL.createObjectURL(new Blob([all.slice(0, end)], { type: "application/vnd.tcpdump.pcap" }));
  }
  // Leaving the page ends the capture.
  $effect(() => () => running?.abort());
</script>

<div class="bar">
  <h1>Packet capture</h1>
  <span class="dim">The file opens in Wireshark. It can hold passwords and other private data.</span>
</div>
<form class="filters" onsubmit={start}>
  <label>Interface <select bind:value={form.interface}>{#each session.adapters as a (a.name)}<option>{a.name}</option>{/each}</select></label>
  <label>Host <input bind:value={form.host} placeholder="any" /></label>
  <label>Protocol <select bind:value={form.protocol}><option value="">any</option><option>tcp</option><option>udp</option><option>icmp</option></select></label>
  <label>Port <input type="number" min="1" max="65535" bind:value={form.port} placeholder="any" /></label>
  <label>Seconds <input type="number" min="1" max="600" required bind:value={form.seconds} /></label>
  {#if running}<button type="button" onclick={() => running?.abort()}>Stop</button>{:else}<button class="primary">Start</button>{/if}
</form>
<p class="dim">Ends after the time, at 100 MiB, or when you leave this page. Your own connection to this page is left out.</p>
<div role="status">
  {#if error}<p class="error">{error}</p>{/if}
  {#if running}<p>Capturing, {bytes.toLocaleString()} bytes so far.</p>
  {:else if file}<p>{packets.toLocaleString()} packets. <a class="button" href={file} download="{form.interface}.pcap">Save file</a></p>
  {:else if bytes}<p>No packets matched.</p>{/if}
</div>
