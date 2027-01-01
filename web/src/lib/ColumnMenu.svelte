<script lang="ts">
  import Columns3 from "@lucide/svelte/icons/columns-3";
  import type { Columns } from "./columns.svelte";

  let { columns }: { columns: Columns } = $props();
  function found(node: HTMLElement) {
    columns.menu = node;
  }
</script>

<button type="button" class="with-icon" onclick={columns.open}><Columns3 />Columns</button>
<div class="columns" popover role="group" aria-label="Columns" {@attach found}>
  {#each columns.all as c (c.key)}
    <label><input type="checkbox" checked={columns.shows(c.key)} onchange={() => columns.toggle(c.key)} />{c.label}</label>
  {/each}
  <button type="button" disabled={!columns.changed} onclick={() => columns.reset()}>Usual columns</button>
</div>
