<script lang="ts">
  import { call, errorText } from "../lib/api";
  import Dialog from "../lib/Dialog.svelte";
  import Fields from "../lib/Fields.svelte";
  import type { Field } from "../lib/sections";
  import type { Item } from "../lib/state.svelte";

  type Found = { dn: string; role: string | null; groups: string[] };
  const get = () => call<{ set: boolean }>("GET", "ldap/password").then((r) => r.data.set);
  let isSet = $state.raw(get());
  let changing = $state(false);
  let form = $state<Item>({ password: "" });
  let user = $state("");
  let busy = $state(false);
  let error = $state("");
  let found = $state.raw<Found | null>(null);
  const fields: Field[] = [{ key: "password", label: "Password", type: "password", required: true }];

  async function save() {
    await call("PUT", "ldap/password", { password: form.password });
    isSet = get();
  }
  async function test(e: SubmitEvent) {
    e.preventDefault();
    [busy, error, found] = [true, "", null];
    try {
      found = (await call<Found>("POST", "ldap/test", { user })).data;
    } catch (x) {
      error = errorText(x);
    } finally {
      busy = false;
    }
  }
</script>

<h2>Password of the bind account</h2>
<p>
  {#await isSet then s}{s ? "Set." : "Not set."}{:catch e}<span class="error">{errorText(e)}</span>{/await}
  <button onclick={() => ((form = { password: "" }), (changing = true))}>Change</button>
  <span class="dim">Applies at once and is not part of the configuration.</span>
</p>

<h2>Test</h2>
<form class="bar" onsubmit={test}>
  <label>User name <input required autocomplete="off" bind:value={user} /></label>
  <button disabled={busy}>Look up</button>
  <span class="dim">Uses the settings saved in the candidate.</span>
</form>
<div role="status">
  {#if error}<p class="error">{error}</p>{/if}
  {#if found}
    <p>Found <code>{found.dn}</code>. {found.role ? `Role: ${found.role}.` : "No LDAP group with a role, so this user cannot log in."}</p>
    <ul>{#each found.groups as g (g)}<li><code>{g}</code></li>{:else}<li class="dim">In no group.</li>{/each}</ul>
  {/if}
</div>

{#if changing}
  <Dialog title="Password of the bind account" action="Save" onsubmit={save} onclose={() => (changing = false)}>
    <Fields {fields} bind:form />
  </Dialog>
{/if}
