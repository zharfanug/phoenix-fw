<script lang="ts">
  import { call, errorText } from "../lib/api";
  import Dialog from "../lib/Dialog.svelte";
  import Fields from "../lib/Fields.svelte";
  import { vpnRole, type Field, type Option } from "../lib/sections";
  import { session, type Item } from "../lib/state.svelte";

  import Tokens from "./Tokens.svelte";

  type Admin = { name: string; role: string };
  const get = () => call<Admin[]>("GET", "admins");
  let list = $state.raw(get());
  const getCodes = () => call<string[]>("GET", "mfa").then((r) => r.data);
  let codes = $state.raw(getCodes());
  let removing = $state<string | null>(null);
  let form = $state<Item>({});
  let editing = $state<"new" | Admin | null>(null);
  let deleting = $state<Admin | null>(null);

  const roles = (): Option[] => [["superuser", "superuser"], ["readonly", "readonly"], vpnRole, ...(session.config.roles ?? []).map((r: Item): Option => [r.id, r.name])];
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
    [list, codes] = [get(), getCodes()];
  }
  async function removeCodes(name: string) {
    await call("DELETE", `mfa/${encodeURIComponent(name)}`);
    codes = getCodes();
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

<h2 class="top">Login codes</h2>
{#await codes then names}
  {#if names.length}
    <p class="dim">These accounts also need a code of an authenticator app. Remove it when someone has lost the phone.</p>
    <ul class="codes">
      {#each names as n (n)}<li>{n} <button aria-label="Remove codes of {n}" onclick={() => (removing = n)}>Remove</button></li>{/each}
    </ul>
  {:else}
    <p class="dim">Nobody uses codes yet. Everyone can turn them on with “Login codes” in the menu under their name.</p>
  {/if}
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
{#if removing}
  {const name = $derived(removing)}
  <Dialog title="Remove codes" action="Remove" onsubmit={() => removeCodes(name)} onclose={() => (removing = null)}>
    <p>“{name}” can then log in with only the password.</p>
  </Dialog>
{/if}
