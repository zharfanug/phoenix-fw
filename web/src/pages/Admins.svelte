<script lang="ts">
  import { call, errorText } from "../lib/api";
  import Dialog from "../lib/Dialog.svelte";
  import Fields from "../lib/Fields.svelte";
  import type { Field, Option } from "../lib/sections";
  import { session, type Item } from "../lib/state.svelte";

  import Tokens from "./Tokens.svelte";

  type Admin = { name: string; role: string };
  const get = () => call<Admin[]>("GET", "admins");
  let list = $state.raw(get());
  let form = $state<Item>({});
  let editing = $state<"new" | Admin | null>(null);
  let deleting = $state<Admin | null>(null);

  const roles = (): Option[] => [["superuser", "superuser"], ["readonly", "readonly"], ...(session.config.roles ?? []).map((r: Item): Option => [r.id, r.name])];
  const fields: Field[] = $derived([
    ...(editing === "new" ? [{ key: "name", label: "User name", type: "text", required: true } as const] : []),
    { key: "role", label: "Role", type: "pick", options: roles },
    { key: "password", label: "Password", type: "password", required: editing === "new", hint: `At least 12 characters.${editing === "new" ? "" : " Empty: unchanged."}` },
  ]);

  function edit(a: "new" | Admin) {
    form = { name: "", password: "", role: a === "new" ? "readonly" : a.role };
    editing = a;
  }
  async function save() {
    const name = editing === "new" ? form.name.trim() : (editing as Admin).name;
    await call("PUT", `admins/${encodeURIComponent(name)}`, { role: form.role, password: form.password || undefined });
    list = get();
  }
  async function remove(a: Admin) {
    await call("DELETE", `admins/${encodeURIComponent(a.name)}`);
    list = get();
  }
</script>

<div class="bar">
  <h1>Administrators</h1>
  <span class="dim">Changes here apply at once, without a commit.</span>
  <span class="space"></span>
  <button class="primary" onclick={() => edit("new")}>Add</button>
</div>
{#await list then { data }}
  <div class="scroll">
    <table>
      <thead><tr><th>Name</th><th>Role</th><th><span class="hidden">Actions</span></th></tr></thead>
      <tbody>
        {#each data as a (a.name)}
          <tr>
            <td>{a.name}</td>
            <td>{new Map(roles()).get(a.role) ?? `${a.role} (missing, can only read)`}</td>
            <td class="actions">
              <button aria-label="Edit {a.name}" onclick={() => edit(a)}>Edit</button>
              <button aria-label="Delete {a.name}" onclick={() => (deleting = a)}>Delete</button>
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{:catch e}
  <p class="error" role="alert">{errorText(e)}</p>
{/await}

<Tokens {roles} />

{#if editing}
  <Dialog title={editing === "new" ? "Add administrator" : `Edit ${editing.name}`} action="Save" onsubmit={save} onclose={() => (editing = null)}>
    <Fields {fields} bind:form />
  </Dialog>
{/if}
{#if deleting}
  {const a = $derived(deleting)}
  <Dialog title="Delete" action="Delete" onsubmit={() => remove(a)} onclose={() => (deleting = null)}>
    <p>Delete administrator “{a.name}”? This ends their sessions.</p>
  </Dialog>
{/if}
