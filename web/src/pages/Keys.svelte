<script lang="ts">
  import { call, errorText } from "../lib/api";
  import Dialog from "../lib/Dialog.svelte";
  import Fields from "../lib/Fields.svelte";
  import { sections, type Field } from "../lib/sections";
  import { session, type Item } from "../lib/state.svelte";

  interface Keys {
    keys: string[];
    certificates: { id: string; name: string; key: string }[];
  }
  const get = () => call<Keys>("GET", "keys").then((r) => r.data);
  let found = $state.raw(get());
  let adding = $state(false);
  let error = $state("");
  let form = $state<Item>({ key: "" });
  const fields: Field[] = [{ key: "key", label: "Private key", type: "block", required: true, hint: "In PEM form, without a password. It cannot be read again here." }];
  const mayEdit = $derived(session.canEdit(sections.certificates!));

  // A new certificate in the list may need a key.
  $effect(() => {
    void session.config.certificates;
    found = get();
  });

  async function save() {
    await call("POST", "keys", { key: form.key });
    found = get();
  }
  async function remove(id: string) {
    error = "";
    try {
      await call("DELETE", `keys/${id}`);
    } catch (e) {
      error = errorText(e);
    }
    found = get();
  }
</script>

<h2>Private keys</h2>
<p>
  {#if mayEdit}<button onclick={() => ((form = { key: "" }), (adding = true))}>Add private key</button>{/if}
  <span class="dim">Kept at once, and not part of the configuration. Each key finds its certificates by itself.</span>
</p>
{#if error}<p class="error" role="alert">{error}</p>{/if}
{#await found then s}
  {#each s.certificates.filter((c) => !s.keys.includes(c.key)) as c (c.id)}
    <p class="error">The private key of “{c.name}” is missing.</p>
  {/each}
  {#if s.keys.length}
    <table>
      <thead><tr><th>Key</th><th>Certificates</th><th><span class="hidden">Actions</span></th></tr></thead>
      <tbody>
        {#each s.keys as id (id)}
          <tr>
            <td title={id}>{id.slice(0, 16)}</td>
            <td>{s.certificates.filter((c) => c.key === id).map((c) => c.name).join(", ") || "none in the candidate"}</td>
            <td>{#if mayEdit}<button class="link" onclick={() => remove(id)}>Delete</button>{/if}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  {/if}
{:catch e}<p class="error">{errorText(e)}</p>{/await}

{#if adding}
  <Dialog title="Add private key" action="Save" onsubmit={save} onclose={() => (adding = false)}>
    <Fields {fields} bind:form />
  </Dialog>
{/if}
