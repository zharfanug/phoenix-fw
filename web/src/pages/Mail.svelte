<script lang="ts">
  import { call, errorText } from "../lib/api";
  import Dialog from "../lib/Dialog.svelte";
  import Fields from "../lib/Fields.svelte";
  import type { Field } from "../lib/sections";
  import type { Item } from "../lib/state.svelte";

  const get = () => call<{ set: boolean }>("GET", "email/password").then((r) => r.data.set);
  let isSet = $state.raw(get());
  let changing = $state(false);
  let form = $state<Item>({ password: "" });
  let busy = $state(false);
  let error = $state("");
  let sent = $state(false);
  const fields: Field[] = [{ key: "password", label: "Password", type: "password", required: true }];

  async function save() {
    await call("PUT", "email/password", { password: form.password });
    isSet = get();
  }
  async function test() {
    [busy, error, sent] = [true, "", false];
    try {
      await call("POST", "email/test", {});
      sent = true;
    } catch (x) {
      error = errorText(x);
    } finally {
      busy = false;
    }
  }
</script>

<h2>Password for the mail server</h2>
<p>
  {#await isSet then s}{s ? "Set." : "Not set."}{:catch e}<span class="error">{errorText(e)}</span>{/await}
  <button onclick={() => ((form = { password: "" }), (changing = true))}>Change</button>
  <span class="dim">Applies at once and is not part of the configuration.</span>
</p>

<h2>Test</h2>
<p>
  <button disabled={busy} onclick={test}>Send a test message</button>
  <span class="dim">Uses the settings saved in the candidate.</span>
</p>
<div role="status">
  {#if error}<p class="error">{error}</p>{/if}
  {#if sent}<p>The mail server took the message.</p>{/if}
</div>

{#if changing}
  <Dialog title="Password for the mail server" action="Save" onsubmit={save} onclose={() => (changing = false)}>
    <Fields {fields} bind:form />
  </Dialog>
{/if}
