<script lang="ts">
  import { desk } from "./desk.svelte";
  import { describe, sections, type Field, type Kind } from "./sections";
  import { session } from "./state.svelte";
  import TagMark from "./TagMark.svelte";
  import Zone from "./Zone.svelte";

  /** The objects that fit into the rules of this page, to drag them there. */
  let { page }: { page: string } = $props();
  const MOST = 200;
  const names: Partial<Record<Kind, string>> = { zone: "Zones", address: "Addresses", service: "Services", app: "Applications", category: "Categories", tag: "Tags" };
  const fields = $derived(sections[page]!.fields.filter((f): f is Extract<Field, { type: "many" }> => f.type === "many" && !!f.kind));
  const kinds = $derived([...new Map(fields.map((f) => [f.kind!, f]))]);
  let kind = $state<Kind>("address");
  let text = $state("");
  const all = $derived((kinds.find(([k]) => k === kind)?.[1].options() ?? []).map(([id, name]) => ({ id, name, about: describe(kind, id) })));
  const shown = $derived(all.filter((o) => `${o.name} ${o.about}`.toLowerCase().includes(text.trim().toLowerCase())));
</script>

<aside class="palette" aria-label="Objects">
  <select aria-label="Kind" bind:value={kind}>{#each kinds as [k] (k)}<option value={k}>{names[k]}</option>{/each}</select>
  <input type="search" aria-label="Search objects" placeholder="Search" bind:value={text} />
  <p class="dim">{session.canEdit(sections[page]!) ? "Drag one into a rule." : "Press one for more."}</p>
  <div class="things">
    {#each shown.slice(0, MOST) as o (o.id)}
      <button class="thing" draggable="true" ondragstart={(e) => desk.grab(e, { kind, id: o.id, name: o.name })} ondragend={() => (desk.drag = null)} onclick={(e) => (desk.value = { at: e.currentTarget.getBoundingClientRect(), kind, id: o.id, name: o.name })}>
        {#if kind === "zone"}<Zone id={o.id} />{:else if kind === "tag"}<TagMark id={o.id} />{:else}<span>{o.name}</span>{#if o.about}<small class="dim">{o.about}</small>{/if}{/if}
      </button>
    {:else}<p class="empty">Nothing here.</p>{/each}
    {#if shown.length > MOST}<p class="dim">And {shown.length - MOST} more. Search for them.</p>{/if}
  </div>
</aside>
