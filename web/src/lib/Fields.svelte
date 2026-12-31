<script lang="ts">
  import type { Field } from "./sections";
  import type { Item } from "./state.svelte";

  let { fields, form = $bindable() }: { fields: Field[]; form: Item } = $props();
  const uid = $props.id();
  /** Search text of long lists, by field. */
  const search = $state<Record<string, string>>({});
  const LONG = 20;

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

{#each fields as f (f.key)}
  {const id = $derived(`${uid}-${f.key}`)}
  <div class="field">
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
        <input {id} type="checkbox" bind:checked={form[f.key]} />
      {:else if f.type === "pick"}
        <select {id} bind:value={form[f.key]}>
          {#each f.options() as [value, label] (value)}<option {value}>{label}</option>{/each}
        </select>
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
