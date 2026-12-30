<script lang="ts">
  import { ApiError, call, errorText, when } from "../lib/api";
  import Dialog from "../lib/Dialog.svelte";
  import { session } from "../lib/state.svelte";

  type Release = { number: number; version: string; installed: number; running: boolean; next: boolean };
  const get = () => call<Release[]>("GET", "releases");
  let list = $state.raw(get());
  let message = $state("");
  let error = $state("");
  let busy = $state(false);
  let restarting = $state(false);

  async function work(text: string, f: () => Promise<string>) {
    [busy, error, message] = [true, "", text];
    try {
      message = await f();
    } catch (e) {
      [error, message] = [errorText(e), ""];
    } finally {
      busy = false;
      list = get();
    }
  }
  function install(input: HTMLInputElement) {
    const file = input.files?.[0];
    if (!file) return;
    work(`Uploading and installing ${file.name}. This can take a few minutes, keep this page open.`, async () => {
      const r = await fetch("/api/v1/releases", { method: "POST", body: file });
      const data = await r.json().catch(() => ({}));
      if (!r.ok) throw new ApiError(r.status, data);
      return `Version ${data.version} is installed and runs after a restart.`;
    });
    input.value = "";
  }
  const choose = (r: Release) =>
    work("Preparing…", async () => {
      await call("POST", `releases/${r.number}/choose`, {});
      return `Version ${r.version} runs after a restart.`;
    });

  async function restart() {
    await call("POST", "restart", {});
    [busy, error, message] = [true, "", "Restarting. This page comes back by itself."];
    let gone = false;
    const timer = setInterval(async () => {
      // Sessions end with the restart, so any answer after that will do.
      const answer = await fetch("/api/v1/status", { signal: AbortSignal.timeout(2500) }).catch(() => null);
      if (answer?.status === 401 || (answer && gone)) {
        clearInterval(timer);
        location.reload();
      }
      gone ||= !answer;
    }, 3000);
  }
</script>

<div class="bar">
  <h1>Releases</h1>
  <span class="dim">The configuration stays the same. If a new release does not start, the old one returns by itself.</span>
  <span class="space"></span>
  {#if session.me?.rights.superuser}
    <label class={["button", { off: busy }]}>Install from file<input class="hidden" type="file" accept=".upgrade" disabled={busy} onchange={(e) => install(e.currentTarget)} /></label>
    <button disabled={busy} onclick={() => (restarting = true)}>Restart firewall</button>
  {/if}
</div>
<div role="status">
  {#if message}<p>{message}</p>{/if}
  {#if error}<p class="error">{error}</p>{/if}
</div>
{#await list then { data }}
  <div class="scroll">
    {#if data.length}
      <table>
        <thead><tr><th>Version</th><th>Installed</th><th>State</th><th><span class="hidden">Actions</span></th></tr></thead>
        <tbody>
          {#each data as r (r.number)}
            <tr>
              <td>{r.version}</td>
              <td>{when(r.installed)}</td>
              <td>{[r.running && "Running", r.next && !r.running && "Runs after a restart"].filter(Boolean).join(", ")}</td>
              <td class="actions">{#if session.me?.rights.superuser && !r.next}<button disabled={busy} aria-label="Use version {r.version}" onclick={() => choose(r)}>Use after restart</button>{/if}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    {:else}
      <p class="empty">This system does not support upgrades.</p>
    {/if}
  </div>
{:catch e}
  <p class="error" role="alert">{errorText(e)}</p>
{/await}

{#if restarting}
  <Dialog title="Restart the firewall?" action="Restart" onsubmit={restart} onclose={() => (restarting = false)}>
    <p>All traffic stops until it is up again, about a minute. Everyone has to log in again.</p>
  </Dialog>
{/if}
