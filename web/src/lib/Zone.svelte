<script lang="ts">
  import { session, type Item } from "./state.svelte";

  /** `id` or `name` of a zone. Logs know only names. */
  let { id, name }: { id?: string; name?: string } = $props();
  const zones: Item[] = $derived(session.config.zones ?? []);
  const at = $derived(zones.findIndex((z) => (id ? z.id === id : z.name === name)));
  const tag = $derived((session.config.tags as Item[] | undefined)?.find((t) => t.id === zones[at]?.tag));
  const color = $derived(tag ? `c-${tag.color}` : `z${at < 0 ? "x" : at % 8}`);
  const text = $derived(zones[at]?.name ?? name ?? id);
</script>

{#if text}<span class="zone {color}">{text}</span>{/if}
