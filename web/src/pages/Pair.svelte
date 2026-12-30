<script lang="ts">
  import { call, errorText, when } from "../lib/api";
  import Dialog from "../lib/Dialog.svelte";
  import Fields from "../lib/Fields.svelte";
  import type { Field } from "../lib/sections";
  import { session, type Item } from "../lib/state.svelte";

  type Report = { hostname: string; active: boolean; suspended: boolean; release: string; alerts: number; version: [number, number] | null };
  type Status = { configured: boolean; paired: boolean; report: Report; peer: (Report & { seen: number; on_link: boolean }) | null; error: string | null };
  const get = () => call<Status>("GET", "ha");
  let current = $state.raw(get());
  let code = $state("");
  let error = $state("");
  let joining = $state(false);
  let suspending = $state(false);
  let form = $state<Item>({});
  const superuser = session.me?.rights.superuser;
  const fields: Field[] = [
    { key: "address", label: "Address of the first firewall", type: "text", required: true, hint: "Where its web interface is reachable from here." },
    { key: "code", label: "Pairing code", type: "text", required: true, hint: "From the same page of the first firewall." },
  ];

  $effect(() => {
    // Not for ever, or an open page would keep its login alive.
    let left = 100;
    const timer = setInterval(async () => {
      if (--left < 0) return clearInterval(timer);
      const next = await get().catch(() => null);
      if (next) current = Promise.resolve(next);
      await session.refreshStatus().catch(() => null);
    }, 3000);
    return () => clearInterval(timer);
  });

  async function newCode() {
    error = "";
    try {
      code = (await call<{ code: string }>("POST", "ha/code", {})).data.code;
    } catch (e) {
      error = errorText(e);
    }
  }
  async function join() {
    await call("POST", "ha/join", { address: form.address.trim(), code: form.code.trim() });
    // The accounts are replaced, so this session has ended.
    location.reload();
  }
  async function suspend(suspended: boolean) {
    await call("POST", "ha/suspend", { suspended });
    current = get();
  }
  const role = (r: Report) => (r.active ? "Active" : r.suspended ? "Suspended" : "Standby");
  // It is asked every second. The status is read just after the peer.
  const silent = (seen: number) => session.status.now - seen > 10;
</script>

{#await current then { data }}
  <div class="bar top">
    <h2>The two firewalls</h2>
    <span class="space"></span>
    {#if superuser}
      {#if data.configured}
        <button onclick={newCode}>Let a firewall join</button>
        {#if data.report.suspended}<button onclick={() => suspend(false).catch((e) => (error = errorText(e)))}>Resume</button>
        {:else}<button onclick={() => (suspending = true)}>Suspend this firewall</button>{/if}
      {:else}
        <button onclick={() => ((form = { address: "", code: "" }), (joining = true))}>Join another firewall</button>
      {/if}
    {/if}
  </div>
  <div role="status">
    {#if error}<p class="error">{error}</p>{/if}
    {#if data.error}<p class="error">The settings of the other firewall cannot be used here: {data.error}</p>{/if}
    {#if code}<p>Enter this on the other firewall within 15 minutes, under Join another firewall. It works once:</p><p><code>{code}</code></p>{/if}
  </div>
  {#if data.configured}
    <div class="scroll">
      <table>
        <thead><tr><th>Firewall</th><th>State</th><th>Running version</th><th>Release</th><th>Alerts</th><th>Last answer</th></tr></thead>
        <tbody>
          <tr><td>{data.report.hostname} (this one)</td><td>{role(data.report)}</td><td>{data.report.version?.[0] ?? "not confirmed yet"}</td><td>{data.report.release}</td><td>{data.report.alerts}</td><td></td></tr>
          {#if data.peer}
            <tr>
              <td>{data.peer.hostname}</td><td>{silent(data.peer.seen) ? "No answer" : role(data.peer)}</td><td>{data.peer.version?.[0] ?? "not confirmed yet"}</td><td>{data.peer.release}</td><td>{data.peer.alerts}</td>
              <td>{when(data.peer.seen)}{data.peer.on_link ? "" : ", not on the link"}</td>
            </tr>
          {:else}
            <tr><td colspan="6" class="dim">{data.paired ? "The other firewall has not answered since the start." : "No other firewall has joined yet."}</td></tr>
          {/if}
        </tbody>
      </table>
    </div>
  {:else}
    <p class="dim">Off. On the first firewall, commit the settings above and create a code. On the second, a new one with the same adapters, join with it.</p>
  {/if}
{:catch e}
  <p class="error" role="alert">{errorText(e)}</p>
{/await}

{#if joining}
  <Dialog title="Join another firewall" action="Join" onsubmit={join} onclose={() => (joining = false)}>
    <p>This replaces the configuration, administrators and API tokens of this firewall. Log in afterwards with an account of the first one. If the address of this firewall changes, open the new one.</p>
    <Fields {fields} bind:form />
  </Dialog>
{/if}
{#if suspending}
  <Dialog title="Suspend this firewall?" action="Suspend" onsubmit={() => suspend(true)} onclose={() => (suspending = false)}>
    <p>The other firewall becomes active, if it works. This one stays on standby until you resume it, or it restarts.</p>
  </Dialog>
{/if}
