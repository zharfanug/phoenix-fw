<script lang="ts">
  import { call, errorText } from "../lib/api";
  import Dialog from "../lib/Dialog.svelte";
  import Fields from "../lib/Fields.svelte";
  import { cell, fromForm, itemName, newId, sections, toForm } from "../lib/sections";
  import { session, type Item } from "../lib/state.svelte";

  let { page }: { page: string } = $props();
  const section = $derived(sections[page]!);
  const items: Item[] = $derived(session.config[page] ?? []);
  const columns = $derived(section.fields.filter((f) => !f.detail));
  const editable = $derived(session.canEdit(section.area));

  let form = $state<Item>({});
  /** Position being edited, or -1 for a new item. */
  let editing = $state<number | null>(null);
  let deleting = $state<number | null>(null);
  let error = $state("");
  // Asks again after each commit.
  const hits = $derived(page === "policy" ? (void session.status.running, call<Record<string, number>>("GET", "hits").then((r) => r.data)) : null);

  function edit(index: number) {
    form = toForm(section.fields, index < 0 ? section.fresh! : items[index]!);
    editing = index;
  }

  function store() {
    const index = editing!;
    const old = index < 0 ? (section.id ? { id: newId() } : {}) : items[index]!;
    const item = { ...old, ...fromForm(section.fields, $state.snapshot(form)) };
    return session.save((c) => {
      const list = (c[page] ??= []);
      if (index < 0) list.push(item);
      else list[index] = item;
    });
  }

  async function move(index: number, by: number) {
    error = "";
    try {
      await session.save((c) => c[page].splice(index + by, 0, ...c[page].splice(index, 1)));
    } catch (e) {
      error = errorText(e);
    }
  }
</script>

<div class="bar">
  <h1>{section.title}</h1>
  <span class="space"></span>
  {#if editable}<button class="primary" onclick={() => edit(-1)}>Add</button>{/if}
</div>
{#if error}<p class="error" role="alert">{error}</p>{/if}

<div class="scroll">
  {#if items.length}
    <table>
      <thead>
        <tr>
          {#if section.ordered}<th>#</th>{/if}
          {#each columns as f (f.key)}<th>{f.label}</th>{/each}
          {#if hits}<th title="Since the firewall started">Sessions</th>{/if}
          {#if editable}<th><span class="hidden">Actions</span></th>{/if}
        </tr>
      </thead>
      <tbody>
        {#each items as item, i (item.id ?? i)}
          <tr class={{ off: item.disabled }} title={item.comment}>
            {#if section.ordered}<td class="dim">{i + 1}</td>{/if}
            {#each columns as f (f.key)}<td class={f.key === "action" ? item.action : ""}>{cell(f, item)}</td>{/each}
            {#if hits}<td class="dim">{#await hits then h}{(h[item.id] ?? 0).toLocaleString()}{:catch}?{/await}</td>{/if}
            {#if editable}
              <td class="actions">
                {#if section.ordered}
                  <button aria-label="Move {itemName(item)} up" disabled={i === 0} onclick={() => move(i, -1)}>↑</button>
                  <button aria-label="Move {itemName(item)} down" disabled={i === items.length - 1} onclick={() => move(i, 1)}>↓</button>
                {/if}
                <button aria-label="Edit {itemName(item)}" onclick={() => edit(i)}>Edit</button>
                <button aria-label="Delete {itemName(item)}" onclick={() => (deleting = i)}>Delete</button>
              </td>
            {/if}
          </tr>
        {/each}
      </tbody>
    </table>
  {:else}
    <p class="empty">Nothing here yet.</p>
  {/if}
</div>

{#if editing !== null}
  <Dialog title="{editing < 0 ? 'Add' : 'Edit'}: {section.title}" action="Save" onsubmit={store} onclose={() => (editing = null)}>
    <Fields fields={section.fields} bind:form />
  </Dialog>
{/if}
{#if deleting !== null}
  {const index = $derived(deleting)}
  <Dialog title="Delete" action="Delete" onsubmit={() => session.save((c) => c[page].splice(index, 1))} onclose={() => (deleting = null)}>
    <p>Delete “{itemName(items[index] ?? {})}” from the candidate?</p>
  </Dialog>
{/if}
