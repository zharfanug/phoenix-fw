<script lang="ts">
  import { untrack } from "svelte";
  import Dialog from "./Dialog.svelte";
  import Fields from "./Fields.svelte";
  import RuleUsage from "./RuleUsage.svelte";
  import { freshId, fromForm, itemName, sections, toForm } from "./sections";
  import { session, type Item } from "./state.svelte";

  interface Props {
    page: string;
    /** Missing for a new one. */
    item?: Item | undefined;
    /** First values of a new one, and its place. */
    start?: Item;
    place?: () => number;
    onclose: () => void;
    onsaved?: (at: number) => void;
  }
  let { page, item, start = {}, place, onclose, onsaved }: Props = $props();
  const section = untrack(() => sections[page]!);
  const editable = $derived(session.canEdit(section));
  let form = $state<Item>(untrack(() => toForm(section.fields, item ?? { ...section.fresh!, ...start })));

  async function store() {
    const list: Item[] = session.config[page] ?? [];
    const index = item ? list.indexOf(item) : -1;
    if (item && index < 0) throw new Error("It was changed in the meantime. Open it again.");
    const values = fromForm(section.fields, $state.snapshot(form));
    const next = { ...(item ?? (section.id ? { id: freshId(page, values.name ?? "") } : {})), ...values };
    const at = item ? index : (place?.() ?? list.length);
    await session.save((c) => (c[page] ??= []).splice(at, item ? 1 : 0, next));
    onsaved?.(at);
  }
</script>

{#snippet usage()}<RuleUsage rule={item!} />{/snippet}
<Dialog title="{!item ? 'Add' : editable ? 'Edit' : 'View'}: {(item && itemName(item)) || section.title}" action={editable ? "Save" : undefined} onsubmit={store} {onclose}>
  <Fields fields={section.fields} bind:form disabled={!editable} more={page === "policy" && item ? { title: "Usage", content: usage } : undefined} />
</Dialog>
