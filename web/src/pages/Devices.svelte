<script lang="ts">
  import { call, errorText, when } from "../lib/api";
  import Dialog from "../lib/Dialog.svelte";
  import { session } from "../lib/state.svelte";

  type Device = { id: string; owner: string; name: string; address: string; created: number; blocked: boolean; works: boolean };
  const get = () => call<Device[]>("GET", "devices").then((r) => r.data);
  let list = $state.raw(get());
  let removing = $state<Device | null>(null);

  async function remove(d: Device) {
    await call("DELETE", `devices/${d.id}`);
    list = get();
  }
</script>

<div class="bar">
  <h1>VPN devices</h1>
  <span class="dim">Added by their owners in the VPN portal. Who is connected is under VPN.</span>
  <span class="space"></span>
  <button onclick={() => (list = get())}>Refresh</button>
</div>
{#await list then devices}
  <div class="scroll">
    {#if devices.length}
      <table>
        <thead><tr><th>Owner</th><th>Device</th><th>Address</th><th>State</th><th>Added</th><th><span class="hidden">Actions</span></th></tr></thead>
        <tbody>
          {#each devices as d (d.id)}
            <tr>
              <td>{d.owner}</td>
              <td>{d.name}</td>
              <td>{d.address}</td>
              <td>{d.blocked ? "Blocked: no role in the directory" : d.works ? "Allowed" : "Off: the address does not fit the portal's tunnel"}</td>
              <td>{when(d.created)}</td>
              <td class="actions">
                {#if session.me?.rights.superuser}<button aria-label="Remove {d.name} of {d.owner}" onclick={() => (removing = d)}>Remove</button>{/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    {:else}
      <p class="empty">No devices. Set up the portal under Network, VPN portal.</p>
    {/if}
  </div>
{:catch e}
  <p class="error" role="alert">{errorText(e)}</p>
{/await}

{#if removing}
  {const d = $derived(removing)}
  <Dialog title="Remove device" action="Remove" onsubmit={() => remove(d)} onclose={() => (removing = null)}>
    <p>“{d.name}” of {d.owner} can then no longer connect. The owner can add it again while they have a role.</p>
  </Dialog>
{/if}
