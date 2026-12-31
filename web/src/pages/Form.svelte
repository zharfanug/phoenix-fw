<script lang="ts">
  import { untrack } from "svelte";
  import { errorText } from "../lib/api";
  import Fields from "../lib/Fields.svelte";
  import { fromForm, sections, toForm } from "../lib/sections";
  import { session, type Item } from "../lib/state.svelte";

  let { page }: { page: "dns" | "app_id" | "protection" | "detection" | "proxy" | "portal" | "ospf" | "device" | "ha" | "ldap" | "email" | "syslog" } = $props();
  const section = untrack(() => sections[page]!);
  // The device page edits top-level values, the others their own section.
  const top = untrack(() => page === "device");
  let form = $state<Item>(untrack(() => toForm(section.fields, top ? session.config : (session.config[page] ?? {}))));
  let message = $state("");
  let failed = $state(false);

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    try {
      const value = fromForm(section.fields, $state.snapshot(form));
      await session.save((c) => (top ? Object.assign(c, value) : (c[page] = value)));
      [message, failed] = ["Saved to the candidate.", false];
    } catch (x) {
      [message, failed] = [errorText(x), true];
    }
  }
</script>

<h1>{section.title}</h1>
<form class="page" onsubmit={submit}>
  <fieldset disabled={!session.canEdit(section)}>
    <Fields fields={section.fields} bind:form />
    <p class={failed ? "error" : "dim"} role="status">{message}</p>
    <button class="primary">Save</button>
  </fieldset>
</form>
