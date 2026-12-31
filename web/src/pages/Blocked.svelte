<script lang="ts">
  import { call, errorText } from "../lib/api";
  import Dialog from "../lib/Dialog.svelte";
  import Fields from "../lib/Fields.svelte";
  import { sections, type Field } from "../lib/sections";
  import { session, type Item } from "../lib/state.svelte";

  interface Blocked {
    on: boolean;
    list: { address: string; reason: string; manual: boolean; remaining: string; blocked: boolean }[];
  }
  const get = () => call<Blocked>("GET", "blocked").then((r) => r.data);
  let found = $state.raw(get());
  let adding = $state(false);
  let error = $state("");
  let form = $state<Item>({});
  const mayEdit = $derived(session.canEdit(sections.protection!));
  const fields: Field[] = [
    { key: "address", label: "Address", type: "text", required: true, hint: "192.0.2.9 or 192.0.2.0/24" },
    { key: "hours", label: "Hours", type: "number", required: true },
    { key: "reason", label: "Reason", type: "text", required: true },
  ];

  async function save() {
    await call("POST", "blocked", { address: form.address, hours: Number(form.hours), reason: form.reason });
    found = get();
  }
  async function remove(address: string) {
    error = "";
    try {
      await call("DELETE", `blocked/${encodeURIComponent(address)}`);
    } catch (e) {
      error = errorText(e);
    }
    found = get();
  }
  /** `3h59m53s` without the seconds. */
  const left = (s: string) => s.replace(/(m)[\d.]+s$/, "$1");
</script>

<div class="bar">
  <h1>Blocked</h1>
  <span class="dim">Addresses whose packets are dropped. Changes take up to 5 seconds.</span>
  <span class="space"></span>
  <button onclick={() => (found = get())}>Refresh</button>
  {#if mayEdit}<button class="primary" onclick={() => ((form = { address: "", hours: 4, reason: "" }), (adding = true))}>Block</button>{/if}
</div>
{#if error}<p class="error" role="alert">{error}</p>{/if}
{#await found then b}
  <div class="scroll">
    {#if b.list.length}
      <table>
        <thead><tr><th>Address</th><th>Reason</th><th>By</th><th>Time left</th><th>State</th><th><span class="hidden">Actions</span></th></tr></thead>
        <tbody>
          {#each b.list as d (d.address)}
            <tr>
              <td>{d.address}</td>
              <td>{d.reason}</td>
              <td>{d.manual ? "administrator" : "detection"}</td>
              <td>{left(d.remaining)}</td>
              <td>{d.blocked ? "blocked" : "never blocked"}</td>
              <td>{#if mayEdit}<button class="link" onclick={() => remove(d.address)}>Unblock</button>{/if}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    {:else}
      <p class="empty">{b.on ? "Nobody is blocked." : "Off. Turn it on under Policies > Protection."}</p>
    {/if}
  </div>
{:catch e}<p class="error">{errorText(e)}</p>{/await}

{#if adding}
  <Dialog title="Block an address" action="Block" onsubmit={save} onclose={() => (adding = false)}>
    <Fields {fields} bind:form />
  </Dialog>
{/if}
