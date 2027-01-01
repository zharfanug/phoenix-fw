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
  import { cell, describe, type Field, type Kind } from "./sections";
  import { session, type Item } from "./state.svelte";
  import TagMark from "./TagMark.svelte";
  import Zone from "./Zone.svelte";

  let { field, item }: { field: Field; item: Item } = $props();
  const SHOWN = 6;
  const value = $derived(item[field.key]);
  const names = $derived(field.type === "many" ? new Map(field.options()) : null);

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

{#if field.key === "action" && value}
  <span class="verdict {value}">{#if value === "allow"}<CircleCheck />{:else if value === "deny"}<Ban />{:else}<CircleX />{/if}{value}</span>
{:else if field.type === "flag"}
  {#if value}<span class="yes"><Check /><span class="hidden">yes</span></span>{/if}
{:else if field.type === "many"}
  {#if !value || (value.length === 1 && value[0] === "any")}
    <span class="dim">{value || field.any ? "any" : ""}</span>
  {:else}
    <div class={["values", { row: !field.kind }]}>
      {#each value.slice(0, SHOWN) as id (id)}
        {#if field.kind === "zone"}<Zone {id} />
        {:else if field.kind === "tag"}<TagMark {id} />
        {:else if field.kind}
          {const Icon = $derived(icon(field.kind, id))}
          <span class="object" title={describe(field.kind, id)}><Icon />{(names?.get(id) ?? id).replace(/ \(.*\)$|, protocol$/, "")}</span>
        {:else}<span class="tag">{names?.get(id) ?? id}</span>{/if}
      {/each}
      {#if value.length > SHOWN}<span class="dim" title={value.slice(SHOWN).map((v: string) => names?.get(v) ?? v).join(", ")}>and {value.length - SHOWN} more</span>{/if}
    </div>
  {/if}
{:else if field.kind === "tag"}
  {#if value}<TagMark id={value} />{/if}
{:else if field.type === "color"}
  <span class="zone c-{value}">{value}</span>
{:else if field.kind === "zone"}
  {#if value}<Zone id={value} />{:else}<span class="dim">management</span>{/if}
{:else if field.type === "lines"}
  {#each (value ?? []).slice(0, SHOWN) as line}<div>{line}</div>{/each}
  {#if value?.length > SHOWN}<span class="dim">and {value.length - SHOWN} more</span>{/if}
{:else}
  {cell(field, item)}
{/if}
