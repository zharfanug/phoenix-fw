<script lang="ts">
  import { call, errorText, when } from "../lib/api";
  import Dialog from "../lib/Dialog.svelte";
  import { session, type Config } from "../lib/state.svelte";

  type Version = { number: number; time: number; author: string; comment: string };
  // Asks again after each commit.
  const list = $derived.by(() => (void session.status.running, call<Version[]>("GET", "versions")));
  let loading = $state<number | null>(null);

  let error = $state("");
  let restoring = $state.raw<{ file: string; config: Config } | null>(null);

  async function download(n: number) {
    error = "";
    try {
      const { data } = await call<{ config: Config }>("GET", `versions/${n}`);
      const url = URL.createObjectURL(new Blob([JSON.stringify(data.config, null, 2)], { type: "application/json" }));
      const a = Object.assign(document.createElement("a"), { href: url, download: `${data.config.hostname}-version-${n}.json` });
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (e) {
      error = errorText(e);
    }
  }
  async function choose(input: HTMLInputElement) {
    const file = input.files?.[0];
    error = "";
    try {
      if (file) restoring = { file: file.name, config: JSON.parse(await file.text()) };
    } catch {
      error = `${file!.name} is not a configuration file.`;
    }
    input.value = "";
  }
  async function restore(next: Config) {
    await session.save((c) => {
      for (const k of Object.keys(c)) delete c[k];
      Object.assign(c, next);
    });
    await session.reload();
  }

  async function load(n: number) {
    await call("POST", `versions/${n}/load`, {});
    await session.reload();
  }
</script>

<div class="bar">
  <h1>Versions</h1>
  <span class="dim">Loading a version makes it the candidate. It takes effect when you commit.</span>
  <span class="space"></span>
  {#if session.me?.rights.edit.length}
    <label class="button">Restore from file<input class="hidden" type="file" accept=".json,application/json" onchange={(e) => choose(e.currentTarget)} /></label>
  {/if}
</div>
{#if error}<p class="error" role="alert">{error}</p>{/if}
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
            <td class="actions"><button aria-label="Download version {v.number}" onclick={() => download(v.number)}>Download</button> {#if session.me?.rights.edit.length}<button aria-label="Load version {v.number}" onclick={() => (loading = v.number)}>Load</button>{/if}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{:catch e}
  <p class="error" role="alert">{errorText(e)}</p>
{/await}

{#if restoring}
  {const r = $derived(restoring)}
  <Dialog title="Restore" action="Restore" onsubmit={() => restore(r.config)} onclose={() => (restoring = null)}>
    <p>Replace the candidate with “{r.file}”? Changes that are not committed are lost. Administrators and tokens are not part of the file.</p>
  </Dialog>
{/if}
{#if loading !== null}
  {const n = $derived(loading)}
  <Dialog title="Load version {n}" action="Load" onsubmit={() => load(n)} onclose={() => (loading = null)}>
    <p>Replace the candidate with version {n}? Changes that are not committed are lost.</p>
  </Dialog>
{/if}
