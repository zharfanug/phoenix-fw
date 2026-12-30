<script lang="ts">
  import { call, errorText } from "../lib/api";
  import Dialog from "../lib/Dialog.svelte";
  import { session } from "../lib/state.svelte";

  let { onclose }: { onclose: () => void } = $props();
  type Change = { section: string; item: string; op: string; before?: unknown; after?: unknown };
  const changes = call<Change[]>("GET", "candidate/diff");
  let comment = $state("");
  let safe = $state(session.status.running > 0);

  async function commit() {
    await call("POST", "commit", { comment, undo_after_seconds: safe ? 120 : null });
    await session.reload();
  }
</script>

<Dialog title="Commit" action="Commit" onsubmit={commit} {onclose}>
  {#await changes}
    <p class="dim">Comparing…</p>
  {:then { data }}
    {#each data as c}
      <details>
        <summary><span class={c.op}>{c.op}</span> {c.section} {c.item}</summary>
        {#if c.before !== undefined}<pre class="removed">- {JSON.stringify(c.before)}</pre>{/if}
        {#if c.after !== undefined}<pre class="added">+ {JSON.stringify(c.after)}</pre>{/if}
      </details>
    {:else}
      <p class="dim">No changes. Committing applies the same configuration again.</p>
    {/each}
  {:catch e}
    <p class="error">{errorText(e)}</p>
  {/await}
  <div class="field top">
    <label for="comment">Comment</label>
    <input id="comment" bind:value={comment} />
  </div>
  <div class="field">
    <label for="safe">Undo by itself</label>
    <input id="safe" type="checkbox" bind:checked={safe} disabled={session.status.running === 0} />
    <small>Returns to the previous version unless you keep it within 2 minutes.</small>
  </div>
</Dialog>
