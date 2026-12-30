<script lang="ts">
  import { call, errorText, when } from "../lib/api";

  type Peer = { name: string; tunnel: string; endpoint: string | null; connected: boolean; handshake: number; received: number; sent: number };
  const get = () => call<{ public_key: string; peers: Peer[] }>("GET", "vpn");
  let current = $state.raw(get());
  const size = (n: number) => (n < 1e6 ? `${Math.ceil(n / 1e3)} kB` : n < 1e9 ? `${(n / 1e6).toFixed(1)} MB` : `${(n / 1e9).toFixed(1)} GB`);
</script>

<div class="bar">
  <h1>VPN</h1>
  <span class="space"></span>
  <button onclick={() => (current = get())}>Refresh</button>
</div>
{#await current then { data }}
  <p>Public key of this firewall: <code>{data.public_key}</code></p>
  <div class="scroll">
    {#if data.peers.length}
      <table>
        <thead><tr><th>Peer</th><th>Tunnel</th><th>State</th><th>Address</th><th>Last handshake</th><th>Received</th><th>Sent</th></tr></thead>
        <tbody>
          {#each data.peers as p (p.name)}
            <tr>
              <td>{p.name}</td>
              <td>{p.tunnel}</td>
              <td>{p.connected ? "Connected" : "Silent"}</td>
              <td>{p.endpoint ?? ""}</td>
              <td>{p.handshake ? when(p.handshake) : "never"}</td>
              <td>{size(p.received)}</td>
              <td>{size(p.sent)}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    {:else}
      <p class="empty">No peers. Add a tunnel and its peers under Network.</p>
    {/if}
  </div>
{:catch e}
  <p class="error" role="alert">{errorText(e)}</p>
{/await}
