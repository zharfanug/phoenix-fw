<script lang="ts">
  import { call, errorText, when } from "../lib/api";
  import Dialog from "../lib/Dialog.svelte";
  import { session } from "../lib/state.svelte";

  type Version = { number: number; time: number; author: string; comment: string };
  // Asks again after each commit.
  const list = $derived.by(() => (void session.status.running, call<Version[]>("GET", "versions")));
  let loading = $state<number | null>(null);

  async function load(n: number) {
    await call("POST", `versions/${n}/load`, {});
    await session.reload();
  }
</script>

<div class="bar">
  <h1>Versions</h1>
  <span class="dim">Loading a version makes it the candidate. It takes effect when you commit.</span>
</div>
{#await list then { data }}
  <div class="scroll">
    <table>
      <thead><tr><th>Version</th><th>Time</th><th>Author</th><th>Comment</th><th><span class="hidden">Actions</span></th></tr></thead>
      <tbody>
        {#each data as v (v.number)}
          <tr>
            <td>{v.number}{v.number === session.status.running ? " (running)" : ""}</td>
            <td>{when(v.time)}</td>
            <td>{v.author}</td>
            <td>{v.comment}</td>
            <td class="actions">{#if session.me?.rights.edit.length}<button aria-label="Load version {v.number}" onclick={() => (loading = v.number)}>Load</button>{/if}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{:catch e}
  <p class="error" role="alert">{errorText(e)}</p>
{/await}

{#if loading !== null}
  {const n = $derived(loading)}
  <Dialog title="Load version {n}" action="Load" onsubmit={() => load(n)} onclose={() => (loading = null)}>
    <p>Replace the candidate with version {n}? Changes that are not committed are lost.</p>
  </Dialog>
{/if}
