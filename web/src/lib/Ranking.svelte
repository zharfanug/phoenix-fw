<script lang="ts">
  import { measured, type Measure, type Value } from "./activity";
  import { size } from "./api";

  interface Props {
    values: Value[];
    by: Measure;
    name?: (value: string) => string;
    /** Called with the value that was pressed. */
    onpick?: (value: string) => void;
    most?: number;
  }
  let { values, by, name = (v) => v, onpick, most = 10 }: Props = $props();
  const list = $derived(values.filter((v) => measured(v, by) > 0).toSorted((a, b) => measured(b, by) - measured(a, by)).slice(0, most));
  const show = (v: Value) => (by === "bytes" ? size(measured(v, by)) : v.sessions.toLocaleString());
</script>

{#if list.length}
  <div class="rank">
    {#each list as v (v.value)}
      {const text = $derived(v.value ? name(v.value) : "not known")}
      <span class="what" title={text}>{#if onpick && v.value}<button class="link" onclick={() => onpick(v.value)}>{text}</button>{:else}<span class="dim">{text}</span>{/if}</span>
      <svg viewBox="0 0 100 12" preserveAspectRatio="none" aria-hidden="true"><rect width={(measured(v, by) / measured(list[0]!, by)) * 100} height="12" /></svg>
      <span class="dim num" title="{v.sessions.toLocaleString()} sessions, {v.blocked.toLocaleString()} blocked. Sent {size(v.sent)}, received {size(v.received)}">{show(v)}</span>
    {/each}
  </div>
{:else}<p class="empty">{by === "bytes" ? "No bytes yet. They count when a session ends." : "None."}</p>{/if}
