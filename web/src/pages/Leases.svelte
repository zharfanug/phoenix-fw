<script lang="ts">
  import { call, errorText, when } from "../lib/api";
  import Dialog from "../lib/Dialog.svelte";
  import Fields from "../lib/Fields.svelte";
  import { newId, type Field } from "../lib/sections";
  import { session, type Item } from "../lib/state.svelte";

  type Lease = { ip: string; mac: string; hostname: string; expires: number };
  const get = () => call<Lease[]>("GET", "leases");
  let list = $state.raw(get());
  let adding = $state<Lease | null>(null);
  let form = $state<Item>({});
  const fields: Field[] = [{ key: "name", label: "Object name", type: "text", required: true, hint: "Use it in rules. It follows this client to any address it gets by DHCP." }];

  const objects = (l: Lease) =>
    (session.config.addresses ?? []).filter((a: Item) => a.type === "mac" && a.value.toLowerCase().replaceAll("-", ":") === l.mac).map((a: Item) => a.name).join(", ");
  function add(l: Lease) {
    form = { name: l.hostname.split(".")[0] || l.mac };
    adding = l;
  }
  const save = () => session.save((c) => (c.addresses ??= []).push({ id: newId(), name: form.name.trim(), type: "mac", value: adding!.mac }));
</script>

<div class="bar">
  <h1>DHCP leases</h1>
  <span class="space"></span>
  <button onclick={() => (list = get())}>Refresh</button>
</div>
{#await list then { data }}
  <div class="scroll">
    {#if data.length}
      <table>
        <thead><tr><th>Address</th><th>MAC</th><th>Name</th><th>Expires</th><th>Object</th><th><span class="hidden">Actions</span></th></tr></thead>
        <tbody>
          {#each data as l (l.ip)}
            <tr>
              <td>{l.ip}</td>
              <td>{l.mac}</td>
              <td>{l.hostname}</td>
              <td>{when(l.expires)}</td>
              <td>{objects(l)}</td>
              <td class="actions">{#if session.canEdit({ area: "objects" }) && !objects(l)}<button aria-label="Create object for {l.ip}" onclick={() => add(l)}>Create object</button>{/if}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    {:else}
      <p class="empty">No client has a lease.</p>
    {/if}
  </div>
{:catch e}
  <p class="error" role="alert">{errorText(e)}</p>
{/await}

{#if adding}
  <Dialog title="Create object for {adding.mac}" action="Save" onsubmit={save} onclose={() => (adding = null)}>
    <Fields {fields} bind:form />
  </Dialog>
{/if}
