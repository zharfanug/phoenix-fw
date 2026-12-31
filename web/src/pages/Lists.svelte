<script lang="ts">
  import { call, errorText, when } from "../lib/api";
  import { sections } from "../lib/sections";
  import { session } from "../lib/state.svelte";

  type Item = { id: string; name: string; url: string; entries: number; updated: number; error: string | null };
  const get = () => call<Item[]>("GET", "lists").then((r) => r.data);
  let found = $state.raw(get());
  let error = $state("");
  const mayEdit = $derived(session.canEdit(sections.addresses!));

  async function fetchNow(id: string) {
    error = "";
    try {
      await call("POST", `lists/${id}/fetch`, {});
    } catch (e) {
      error = errorText(e);
    }
    found = get();
  }
</script>

<div class="bar">
  <h1>Address lists</h1>
  <span class="dim">Fetched every hour. If that fails, the last content stays in use.</span>
  <span class="space"></span>
  <button onclick={() => (found = get())}>Refresh</button>
</div>
{#if error}<p class="error" role="alert">{error}</p>{/if}
{#await found then all}
  <div class="scroll">
    {#if all.length}
      <table>
        <thead><tr><th>Name</th><th>Source</th><th>Entries</th><th>Fetched</th><th>Problem</th><th><span class="hidden">Actions</span></th></tr></thead>
        <tbody>
          {#each all as l (l.id)}
            <tr>
              <td>{l.name}</td>
              <td>{l.url}</td>
              <td>{l.entries.toLocaleString()}</td>
              <td>{l.updated ? when(l.updated) : "never"}</td>
              <td>{#if l.error}<span class="error">{l.error}</span>{/if}</td>
              <td>{#if mayEdit}<button class="link" onclick={() => fetchNow(l.id)}>Fetch now</button>{/if}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    {:else}
      <p class="empty">No lists. Add an address of the type “List from the web” under Objects, use it in a rule and commit.</p>
    {/if}
  </div>
{:catch e}<p class="error">{errorText(e)}</p>{/await}
