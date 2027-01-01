<script lang="ts">
  import type { Snippet } from "svelte";
  import { colors, type Field } from "./sections";
  import type { Item } from "./state.svelte";

  interface Props {
    fields: Field[];
    form: Item;
    disabled?: boolean;
    /** One more tab, not part of the form. */
    more?: { title: string; content: Snippet } | undefined;
  }
  let { fields, form = $bindable(), disabled = false, more }: Props = $props();
  const uid = $props.id();
  /** Search text of long lists, by field. */
  const search = $state<Record<string, string>>({});
  const LONG = 8;
  const tabs = $derived([...new Set(fields.map((f) => f.tab))].filter((t) => t !== undefined).concat(more ? [more.title] : []));
  let chosen = $state<string>();
  const tab = $derived(chosen ?? tabs[0]);

  /** The browser cannot point at a missing value on a hidden tab. */
  function invalid(e: Event) {
    const field = e.target as HTMLInputElement;
    const at = field.closest<HTMLElement>("[data-tab]")?.dataset.tab;
    if (!at || at === tab || field.form?.querySelector(":invalid:not(fieldset)") !== field) return;
    chosen = at;
    setTimeout(() => field.reportValidity());
  }

  /** What is chosen comes first, so nothing is hidden. */
  function choices(f: Extract<Field, { type: "many" }>) {
    const all = [...(f.any ? [["any", "any"] as const] : []), ...f.options()];
    if (all.length <= LONG) return all;
    const text = (search[f.key] ?? "").trim().toLowerCase();
    const chosen = form[f.key] as string[];
    return [...all.filter(([v]) => chosen.includes(v)), ...all.filter(([v, l]) => !chosen.includes(v) && l.toLowerCase().includes(text))];
  }

  /** “any” excludes everything else. */
  function toggle(f: Field, value: string, on: boolean) {
    const rest = (form[f.key] as string[]).filter((v) => v !== value && (!on || (value !== "any" && v !== "any")));
    form[f.key] = on ? [...rest, value] : rest;
  }
</script>

{#if tabs.length > 1}
  <div class="tabs" role="tablist">
    {#each tabs as t (t)}<button type="button" role="tab" aria-selected={t === tab} onclick={() => (chosen = t)}>{t}</button>{/each}
  </div>
{/if}
<fieldset class="fields" hidden={!!more && tab === more.title} {disabled} oninvalidcapture={invalid}>
{#each fields as f (f.key)}
  {const id = $derived(`${uid}-${f.key}`)}
  <div class="field" data-tab={f.tab} hidden={tabs.length > 1 && f.tab !== tab}>
    {#if f.type === "many"}
      <span id="{id}-label">{f.label}</span>
      <div>
      {#if f.options().length > LONG}<input type="search" aria-label="Search {f.label}" placeholder="Search" bind:value={search[f.key]} />{/if}
      <div class="picks" role="group" aria-labelledby="{id}-label">
        {#each choices(f) as [value, label] (value)}
          <label><input type="checkbox" checked={form[f.key].includes(value)} onchange={(e) => toggle(f, value, e.currentTarget.checked)} /> {label}</label>
        {:else}
          <span class="dim">Nothing to choose from yet.</span>
        {/each}
      </div>
      </div>
    {:else}
      <label for={id}>{f.label}</label>
      {#if f.type === "flag"}
        <input {id} class="switch" type="checkbox" role="switch" bind:checked={form[f.key]} />
      {:else if f.type === "pick"}
        <select {id} bind:value={form[f.key]}>
          {#each f.options() as [value, label] (value)}<option {value}>{label}</option>{/each}
        </select>
      {:else if f.type === "color"}
        <div {id} class="colors" role="radiogroup" aria-label={f.label}>
          {#each colors as c (c)}<label class="c-{c}" title={c}><input type="radio" name={id} value={c} bind:group={form[f.key]} /><span class="hidden">{c}</span></label>{/each}
        </div>
      {:else if f.type === "lines" || f.type === "rows" || f.type === "block"}
        <textarea {id} rows="4" spellcheck="false" bind:value={form[f.key]}></textarea>
      {:else if f.type === "number"}
        <input {id} type="number" min="0" bind:value={form[f.key]} />
      {:else if f.type === "password"}
        <input {id} type="password" autocomplete="new-password" required={f.required} bind:value={form[f.key]} />
      {:else}
        <input {id} type="text" autocomplete="off" required={f.required} bind:value={form[f.key]} />
      {/if}
    {/if}
    {#if f.hint}<small>{f.hint}</small>{/if}
  </div>
{/each}
</fieldset>
{#if more && tab === more.title}{@render more.content()}{/if}
