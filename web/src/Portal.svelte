<script lang="ts">
  import { encode } from "uqr";
  import { call, errorText, when } from "./lib/api";
  import Dialog from "./lib/Dialog.svelte";
  import { session, type Me } from "./lib/state.svelte";
  import { newKeys, settings, type Server } from "./lib/wireguard";
  import Codes from "./pages/Codes.svelte";
  import { stack } from "./lib/stack";
  import Login from "./pages/Login.svelte";
  import Password from "./pages/Password.svelte";

  type Device = { id: string; name: string; address: string; created: number; works: boolean };
  type Reply = Server & { devices: Device[]; max: number };

  let data = $state.raw<Reply | null>(null);
  let error = $state("");
  let changing = $state<"password" | "codes" | null>(null);
  let adding = $state(false);
  let name = $state("");
  let removing = $state<Device | null>(null);
  let created = $state.raw<{ name: string; text: string } | null>(null);

  async function reload() {
    data = (await call<Reply>("GET", "devices")).data;
  }
  async function start() {
    const me = (await call<Me>("GET", "me")).data;
    if (!me.codes_required) await reload();
    session.me = me;
  }
  // Without a session the login form appears.
  const ready = start().catch(() => {});

  async function attempt(f: () => Promise<unknown>) {
    error = "";
    try {
      await f();
    } catch (e) {
      error = errorText(e);
    }
  }
  async function add() {
    const { secret, open } = await newKeys();
    const { data: d } = await call<Device>("POST", "devices", { name, public_key: open });
    await reload();
    created = { name: d.name, text: settings(data!, d.address, secret) };
  }
  async function remove(d: Device) {
    await call("DELETE", `devices/${d.id}`);
    created = null;
    await reload();
  }
  async function logout() {
    await session.logout();
    created = null;
  }
  function picture(text: string) {
    const { size, data } = encode(text, { border: 0 });
    return { size, path: data.flatMap((row, y) => row.flatMap((on, x) => (on ? [`M${x} ${y}h1v1h-1z`] : []))).join("") };
  }
  /** WireGuard takes the name of the tunnel from the file, up to 15 characters. */
  const fileName = (s: string) => (s.toLowerCase().replace(/[^a-z0-9]+/g, "-").slice(0, 15).replace(/^-|-$/g, "") || "vpn") + ".conf";
</script>

{#await ready then}
  {#if !session.me}
    <Login title="VPN" onlogin={start} />
  {:else if session.me.codes_required}
    <Codes onclose={() => attempt(() => (session.me?.mfa ? start() : logout()))} />
  {:else if data}
    <header>
      <strong>VPN</strong>
      <span class="space"></span>
      <span class="dim">{session.me.name.replace(/^ldap:/, "")}</span>
      {#if !session.me.name.startsWith("ldap:")}<button onclick={() => (changing = "password")}>Password</button>{/if}
      <button onclick={() => (changing = "codes")}>Login codes</button>
      <button onclick={() => attempt(logout)}>Log out</button>
    </header>
    <main class="narrow" {@attach stack}>
      {#if error}<p class="error" role="alert">{error}</p>{/if}
      {#if created}
        {const { name, text } = $derived(created)}
        {const qr = $derived(picture(text))}
        <section class="card" aria-label="Settings for {name}">
          <h2>Connect “{name}”</h2>
          <p>Install the <strong>WireGuard</strong> app on the device. On a phone, add a tunnel there and scan this code. On a computer, import the file.</p>
          <svg class="qr" viewBox="-4 -4 {qr.size + 8} {qr.size + 8}" role="img" aria-label="QR code"><path d={qr.path} /></svg>
          <p>These settings contain the key of the device. They are shown only now: if you lose them, remove the device and add it again.</p>
          <div class="bar">
            <a class="button" href="data:application/octet-stream,{encodeURIComponent(text)}" download={fileName(name)}>Download file</a>
            <button onclick={() => (created = null)}>Done</button>
          </div>
        </section>
      {/if}
      <div class="bar">
        <h1>My devices</h1>
        <span class="dim">{data.devices.length} of {data.max}</span>
        <span class="space"></span>
        <button class="primary" disabled={data.devices.length >= data.max} onclick={() => ((name = ""), (adding = true))}>Add device</button>
      </div>
      <div class="scroll">
        {#if data.devices.length}
          <table>
            <thead><tr><th>Name</th><th>Address</th><th>Added</th><th><span class="hidden">Actions</span></th></tr></thead>
            <tbody>
              {#each data.devices as d (d.id)}
                <tr>
                  <td>{d.name}{#if !d.works}<div class="error">Cannot connect any more. Remove it and add it again.</div>{/if}</td>
                  <td>{d.address}</td>
                  <td>{when(d.created)}</td>
                  <td class="actions"><button aria-label="Remove {d.name}" onclick={() => (removing = d)}>Remove</button></td>
                </tr>
              {/each}
            </tbody>
          </table>
        {:else}
          <p class="empty">No devices yet. Add one for each phone or computer that you want to connect.</p>
        {/if}
      </div>
    </main>
    {#if adding}
      <Dialog title="Add device" action="Add" onsubmit={add} onclose={() => (adding = false)}>
        <div class="field">
          <label for="name">Name</label>
          <input id="name" required maxlength="24" autocomplete="off" bind:value={name} />
          <small>For example “Phone” or “Work laptop”.</small>
        </div>
      </Dialog>
    {/if}
    {#if removing}
      {const d = $derived(removing)}
      <Dialog title="Remove device" action="Remove" onsubmit={() => remove(d)} onclose={() => (removing = null)}>
        <p>“{d.name}” can then no longer connect.</p>
      </Dialog>
    {/if}
    {#if changing === "password"}<Password onclose={() => (changing = null)} />{/if}
    {#if changing === "codes"}<Codes onclose={() => (changing = null)} />{/if}
  {/if}
{/await}
