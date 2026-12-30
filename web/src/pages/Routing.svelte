<script lang="ts">
  import { call, errorText } from "../lib/api";

  type State = {
    running: boolean;
    neighbours: { router: string; address: string; interface: string; state: string }[];
    routes: { destination: string; gateways: string[] }[];
  };
  const get = () => call<State>("GET", "ospf");
  let current = $state.raw(get());
</script>

<div class="bar">
  <h1>OSPF</h1>
  <span class="space"></span>
  <button onclick={() => (current = get())}>Refresh</button>
</div>
{#await current then { data }}
  {#if !data.running}
    <p class="empty">OSPF does not run here: it has no interfaces, or this firewall is on standby.</p>
  {:else}
    <h2>Neighbours</h2>
    <div class="scroll">
      {#if data.neighbours.length}
        <table>
          <thead><tr><th>Router ID</th><th>Address</th><th>Interface</th><th>State</th></tr></thead>
          <tbody>
            {#each data.neighbours as n (n.interface + n.router)}<tr><td>{n.router}</td><td>{n.address}</td><td>{n.interface}</td><td>{n.state}</td></tr>{/each}
          </tbody>
        </table>
      {:else}
        <p class="empty">No neighbours. They need the same area, times and password.</p>
      {/if}
    </div>
    <h2>Learned routes</h2>
    <div class="scroll">
      {#if data.routes.length}
        <table>
          <thead><tr><th>Destination</th><th>Via</th></tr></thead>
          <tbody>
            {#each data.routes as r (r.destination)}<tr><td>{r.destination}</td><td>{r.gateways.join(", ")}</td></tr>{/each}
          </tbody>
        </table>
      {:else}
        <p class="empty">None.</p>
      {/if}
    </div>
  {/if}
{:catch e}
  <p class="error" role="alert">{errorText(e)}</p>
{/await}
