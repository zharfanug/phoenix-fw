<script lang="ts">
  import { session, type Item } from "./state.svelte";

  /** `id` or `name` of a zone. Logs know only names. */
  let { id, name }: { id?: string; name?: string } = $props();
  const zones: Item[] = $derived(session.config.zones ?? []);
  const at = $derived(zones.findIndex((z) => (id ? z.id === id : z.name === name)));
  const text = $derived(zones[at]?.name ?? name ?? id);
</script>

{#if text}<span class="zone z{at < 0 ? 'x' : at % 8}">{text}</span>{/if}
