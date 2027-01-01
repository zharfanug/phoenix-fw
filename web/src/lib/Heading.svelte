<script lang="ts">
  import ChevronDown from "@lucide/svelte/icons/chevron-down";
  import type { ClassValue } from "svelte/elements";
  import type { Columns } from "./columns.svelte";

  interface Props {
    columns: Columns;
    /** Without one the column is always shown. */
    key?: string;
    label: string;
    class?: ClassValue;
    title?: string;
  }
  let { columns, key, label, class: extra, title }: Props = $props();
</script>

<!-- With the keyboard, the button "Columns" opens the same menu. -->
{#if !key || columns.shows(key)}
  <th class={extra} {title}><span class="heading">{label}<button type="button" tabindex="-1" aria-label="Choose columns" title="Choose columns" onclick={columns.open}><ChevronDown /></button></span></th>
{/if}
