<script lang="ts">
  import { call, errorText, when } from "../lib/api";

  type Entry = { time: number; user: string; source: string; action: string; detail: string };
  const list = call<Entry[]>("GET", "audit");
</script>

<div class="bar">
  <h1>Audit log</h1>
  <span class="dim">Newest 500 entries</span>
</div>
{#await list then { data }}
  <div class="scroll">
    <table>
      <thead><tr><th>Time</th><th>User</th><th>From</th><th>Action</th><th>Detail</th></tr></thead>
      <tbody>
        {#each data as e}
          <tr><td>{when(e.time)}</td><td>{e.user}</td><td>{e.source}</td><td>{e.action}</td><td class="pre">{e.detail}</td></tr>
        {/each}
      </tbody>
    </table>
  </div>
{:catch e}
  <p class="error" role="alert">{errorText(e)}</p>
{/await}
