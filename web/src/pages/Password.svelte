<script lang="ts">
  import { call } from "../lib/api";
  import Dialog from "../lib/Dialog.svelte";
  import Fields from "../lib/Fields.svelte";
  import type { Field } from "../lib/sections";
  import { session, type Item } from "../lib/state.svelte";

  let { onclose }: { onclose: () => void } = $props();
  let form = $state<Item>({ current: "", new: "", again: "" });
  const fields: Field[] = [
    { key: "current", label: "Current password", type: "password", required: true },
    { key: "new", label: "New password", type: "password", required: true, hint: "At least 12 characters. The console password stays as it is." },
    { key: "again", label: "Repeat", type: "password", required: true },
  ];

  async function save() {
    if (form.new !== form.again) throw new Error("The new passwords differ.");
    await call("PUT", "me/password", { current: form.current, new: form.new });
    session.me = null;
  }
</script>

<Dialog title="Change password" action="Change and log out" onsubmit={save} {onclose}>
  <Fields {fields} bind:form />
</Dialog>
