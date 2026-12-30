<script lang="ts">
  import { call, errorText } from "../lib/api";
  import Dialog from "../lib/Dialog.svelte";
  import Fields from "../lib/Fields.svelte";
  import type { Field } from "../lib/sections";
  import type { Item } from "../lib/state.svelte";

  const get = () => call<{ password_set: boolean }>("GET", "ospf").then((r) => r.data.password_set);
  let isSet = $state.raw(get());
  let changing = $state(false);
  let form = $state<Item>({ password: "" });
  const fields: Field[] = [{ key: "password", label: "Password", type: "password", required: true, hint: "Up to 16 characters, without spaces." }];

  async function save() {
    await call("PUT", "ospf/password", { password: form.password });
    isSet = get();
  }
</script>

<h2>Password of the neighbours</h2>
<p>
  {#await isSet then s}{s ? "Set." : "Not set."}{:catch e}<span class="error">{errorText(e)}</span>{/await}
  <button onclick={() => ((form = { password: "" }), (changing = true))}>Change</button>
  <span class="dim">Applies at once and is not part of the configuration.</span>
</p>

{#if changing}
  <Dialog title="Password of the neighbours" action="Save" onsubmit={save} onclose={() => (changing = false)}>
    <Fields {fields} bind:form />
  </Dialog>
{/if}
