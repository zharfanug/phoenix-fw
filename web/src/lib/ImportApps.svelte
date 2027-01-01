<script lang="ts">
  import { counted, errorText, save } from "./api";
  import { planImport, type Plan } from "./apps";
  import Dialog from "./Dialog.svelte";
  import { session } from "./state.svelte";

  let { onclose }: { onclose: () => void } = $props();
  const MOST = 12;
  const MAX_SIZE = 5 << 20;
  let text = $state("");
  let fileName = $state("");
  const checked = $derived.by((): Plan | string | null => {
    if (!text.trim()) return null;
    try {
      return planImport(text);
    } catch (e) {
      return errorText(e);
    }
  });
  const ready = $derived(checked && typeof checked === "object" && !checked.problems.length && checked.added.length + checked.changed.length > 0);

  async function read(e: Event & { currentTarget: HTMLInputElement }) {
    const file = e.currentTarget.files?.[0];
    e.currentTarget.value = "";
    if (!file) return;
    [fileName, text] = [file.name, ""];
    if (file.size > MAX_SIZE) fileName = `${file.name} is larger than 5 MB`;
    else text = await file.text();
  }
  async function store() {
    // The candidate can have changed since the file was chosen.
    const plan = planImport(text);
    if (plan.problems.length) throw new Error(plan.problems[0]);
    await session.save((c) => (c.applications = plan.result));
  }
  const example = () => save("applications.csv", "text/csv", "name,category,domains\r\nIntranet,,intranet.example.com wiki.example.com\r\nVideo calls,collaboration,meet.example.com\r\n");
</script>

<Dialog title="Import applications" action={ready ? "Import" : undefined} onsubmit={store} {onclose} wide>
  <p>A CSV file with the columns <b>name</b>, <b>category</b> and <b>domains</b>, with spaces between domains, or a file from Export. <button type="button" class="link" onclick={example}>Get an example</button></p>
  <p><label class="button">Choose a file<input class="hidden" type="file" accept=".csv,.json,.txt,text/csv,application/json" onchange={read} /></label> <span class="dim">{fileName}</span></p>
  <label class="paste"><span class="dim">Or paste it here</span><textarea rows="7" spellcheck="false" bind:value={text}></textarea></label>
  <div role="status">
    {#if typeof checked === "string"}<p class="error">{checked}</p>
    {:else if checked}
      {#if checked.problems.length}
        <p class="error">{counted(checked.problems.length, "problem")}. Nothing is imported until they are gone.</p>
        <ul>{#each checked.problems.slice(0, MOST) as p, n (n)}<li>{p}</li>{/each}</ul>
        {#if checked.problems.length > MOST}<p class="dim">And {checked.problems.length - MOST} more.</p>{/if}
      {:else}
        <p><b>{checked.added.length} new, {checked.changed.length} changed</b>, {checked.same} the same. Those that are not in the file stay.</p>
        <ul>
          {#each [...checked.added.map((a) => ({ a, what: "New" })), ...checked.changed.map((a) => ({ a, what: "Changed" }))].slice(0, MOST) as { a, what } (a.id)}
            <li><span class={what === "New" ? "added" : "changed"}>{what}</span> {a.name} <span class="dim">{a.domains.slice(0, 5).join(", ")}{a.domains.length > 5 ? ` and ${a.domains.length - 5} more` : ""}</span></li>
          {/each}
        </ul>
        {#if checked.added.length + checked.changed.length > MOST}<p class="dim">And {checked.added.length + checked.changed.length - MOST} more.</p>{/if}
      {/if}
    {/if}
  </div>
</Dialog>
