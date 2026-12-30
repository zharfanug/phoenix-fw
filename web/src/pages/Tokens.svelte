<script lang="ts">
  import { call, errorText } from "../lib/api";
  import Dialog from "../lib/Dialog.svelte";
  import Fields from "../lib/Fields.svelte";
  import type { Field, Option } from "../lib/sections";
  import type { Item } from "../lib/state.svelte";

  let { roles }: { roles: () => Option[] } = $props();
  type Token = { name: string; role: string };
  const get = () => call<Token[]>("GET", "tokens");
  let list = $state.raw(get());
  let form = $state<Item | null>(null);
  let deleting = $state<Token | null>(null);
  let created = $state("");

  const fields: Field[] = $derived([
    { key: "name", label: "Name", type: "text", required: true, hint: "An existing name replaces that token." },
    { key: "role", label: "Role", type: "pick", options: roles },
  ]);
  async function save() {
    const { data } = await call<{ token: string }>("PUT", `tokens/${encodeURIComponent(form!.name.trim())}`, { role: form!.role });
    created = data.token;
    list = get();
  }
  async function remove(t: Token) {
    await call("DELETE", `tokens/${encodeURIComponent(t.name)}`);
    list = get();
  }
</script>

<div class="bar">
  <h1>API tokens</h1>
  <span class="dim">For scripts. Send as “Authorization: Bearer …”.</span>
  <span class="space"></span>
  <button class="primary" onclick={() => (form = { name: "", role: "readonly" })}>Add token</button>
</div>
{#if created}<p role="status">New token, shown only once: <code>{created}</code></p>{/if}
{#await list then { data }}
  <div class="scroll">
    {#if data.length}
      <table>
        <thead><tr><th>Name</th><th>Role</th><th><span class="hidden">Actions</span></th></tr></thead>
        <tbody>
          {#each data as t (t.name)}
            <tr>
              <td>{t.name}</td>
              <td>{new Map(roles()).get(t.role) ?? `${t.role} (missing, can only read)`}</td>
              <td class="actions"><button aria-label="Delete token {t.name}" onclick={() => (deleting = t)}>Delete</button></td>
            </tr>
          {/each}
        </tbody>
      </table>
    {:else}
      <p class="empty">Nothing here yet.</p>
    {/if}
  </div>
{:catch e}
  <p class="error" role="alert">{errorText(e)}</p>
{/await}

{#if form}
  <Dialog title="Add token" action="Create" onsubmit={save} onclose={() => (form = null)}>
    <Fields {fields} bind:form />
  </Dialog>
{/if}
{#if deleting}
  {const t = $derived(deleting)}
  <Dialog title="Delete" action="Delete" onsubmit={() => remove(t)} onclose={() => (deleting = null)}>
    <p>Delete token “{t.name}”? Scripts that use it stop working.</p>
  </Dialog>
{/if}
