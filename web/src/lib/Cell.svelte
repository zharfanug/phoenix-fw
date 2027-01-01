<script lang="ts">
  import AppWindow from "@lucide/svelte/icons/app-window";
  import Ban from "@lucide/svelte/icons/ban";
  import Check from "@lucide/svelte/icons/check";
  import CircleCheck from "@lucide/svelte/icons/circle-check";
  import CircleX from "@lucide/svelte/icons/circle-x";
  import CloudDownload from "@lucide/svelte/icons/cloud-download";
  import Folder from "@lucide/svelte/icons/folder";
  import Boxes from "@lucide/svelte/icons/boxes";
  import Monitor from "@lucide/svelte/icons/monitor";
  import Network from "@lucide/svelte/icons/network";
  import Plug from "@lucide/svelte/icons/plug";
  import Tag from "@lucide/svelte/icons/tag";
  import type { Snippet } from "svelte";
  import { desk } from "./desk.svelte";
  import { cell, describe, nameOf, type Field, type Kind } from "./sections";
  import { session, type Item } from "./state.svelte";
  import TagMark from "./TagMark.svelte";
  import Zone from "./Zone.svelte";

  interface Props {
    field: Field;
    item: Item;
    /** Makes the values buttons, called with the one that was pressed. */
    onvalue?: ((e: MouseEvent, id: string, name: string) => void) | undefined;
  }
  let { field, item, onvalue }: Props = $props();
  const SHOWN = 6;
  const value = $derived(item[field.key]);
  const names = $derived(field.type === "many" ? new Map(field.options()) : null);

  const short = (id: string) => (names?.get(id) ?? nameOf(id)).replace(field.kind === "app" ? / \([^)]*\)$|, protocol$/ : /$^/, "");

  function icon(kind: Kind, id: string) {
    const has = (list: string) => (session.config[list] ?? []).find((x: Item) => x.id === id) as Item | undefined;
    if (kind === "address") {
      const a = has("addresses");
      if (!a) return Folder;
      if (a.type === "list") return CloudDownload;
      return a.type === "range" || (String(a.value).includes("/") && !String(a.value).endsWith("/32")) ? Network : Monitor;
    }
    if (kind === "service") return has("services") ? Plug : Boxes;
    return kind === "app" ? AppWindow : Tag;
  }
</script>

{#snippet press(id: string, content: Snippet<[string]>)}
  {const name = $derived(short(id))}
  {#if onvalue}<button class="value" draggable={!!field.kind && field.type === "many"} ondragstart={(e) => desk.grab(e, { kind: field.kind!, id, name })} ondragend={() => (desk.drag = null)} onclick={(e) => onvalue(e, id, name)}>{@render content(id)}</button>
  {:else}{@render content(id)}{/if}
{/snippet}
{#snippet verdict(value: string)}<span class="verdict {value}">{#if value === "allow"}<CircleCheck />{:else if value === "deny"}<Ban />{:else}<CircleX />{/if}{value}</span>{/snippet}
{#snippet zone(id: string)}<Zone {id} />{/snippet}
{#snippet tag(id: string)}<TagMark {id} />{/snippet}
{#snippet object(id: string)}
  {const Icon = $derived(icon(field.kind!, id))}
  <span class="object" title={describe(field.kind!, id)}><Icon />{short(id)}</span>
{/snippet}

{#if field.key === "action" && value}{@render press(value, verdict)}
{:else if field.type === "flag"}
  {#if value}<span class="yes"><Check /><span class="hidden">yes</span></span>{/if}
{:else if field.type === "many"}
  {#if !value || (value.length === 1 && value[0] === "any")}
    <span class="dim">{value || field.any ? "any" : ""}</span>
  {:else}
    <div class={["values", { row: !field.kind }]}>
      {#each value.slice(0, SHOWN) as id (id)}
        {#if field.kind}{@render press(id, field.kind === "zone" ? zone : field.kind === "tag" ? tag : object)}
        {:else}<span class="tag">{names?.get(id) ?? id}</span>{/if}
      {/each}
      {#if value.length > SHOWN}<span class="dim" title={value.slice(SHOWN).map((v: string) => names?.get(v) ?? v).join(", ")}>and {value.length - SHOWN} more</span>{/if}
    </div>
  {/if}
{:else if field.kind === "tag"}
  {#if value}{@render press(value, tag)}{/if}
{:else if field.type === "color"}
  <span class="zone c-{value}">{value}</span>
{:else if field.kind === "zone"}
  {#if value}{@render press(value, zone)}{:else}<span class="dim">management</span>{/if}
{:else if field.type === "lines"}
  {#each (value ?? []).slice(0, SHOWN) as line}<div>{line}</div>{/each}
  {#if value?.length > SHOWN}<span class="dim">and {value.length - SHOWN} more</span>{/if}
{:else}
  {cell(field, item)}
{/if}
