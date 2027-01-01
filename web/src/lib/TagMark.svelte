<script lang="ts">
  import { session, type Item } from "./state.svelte";

  let { id }: { id: string } = $props();
  const tag = $derived((session.config.tags as Item[] | undefined)?.find((t) => t.id === id));
</script>

<span class="tag c-{tag?.color ?? 'gray'}">{tag?.name ?? id}</span>
