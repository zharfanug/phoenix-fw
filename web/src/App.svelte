<script lang="ts">
  import { call, errorText } from "./lib/api";
  import { otherPages, sections, tabs } from "./lib/sections";
  import { session } from "./lib/state.svelte";
  import Admins from "./pages/Admins.svelte";
  import Codes from "./pages/Codes.svelte";
  import Devices from "./pages/Devices.svelte";
  import Directory from "./pages/Directory.svelte";
  import Audit from "./pages/Audit.svelte";
  import Blocked from "./pages/Blocked.svelte";
  import Capture from "./pages/Capture.svelte";
  import Commit from "./pages/Commit.svelte";
  import Form from "./pages/Form.svelte";
  import Lists from "./pages/Lists.svelte";
  import Threats from "./pages/Threats.svelte";
  import Mail from "./pages/Mail.svelte";
  import Health from "./pages/Health.svelte";
  import Keys from "./pages/Keys.svelte";
  import Leases from "./pages/Leases.svelte";
  import List from "./pages/List.svelte";
  import Login from "./pages/Login.svelte";
  import Pair from "./pages/Pair.svelte";
  import OspfPassword from "./pages/OspfPassword.svelte";
  import Password from "./pages/Password.svelte";
  import PolicyTest from "./pages/PolicyTest.svelte";
  import Releases from "./pages/Releases.svelte";
  import Requests from "./pages/Requests.svelte";
  import Routing from "./pages/Routing.svelte";
  import Traffic from "./pages/Traffic.svelte";
  import Vpn from "./pages/Vpn.svelte";
  import Versions from "./pages/Versions.svelte";

  const all = { ...sections, ...otherPages };
  const fromUrl = () => (location.hash.slice(1) in all ? location.hash.slice(1) : "policy");
  let wanted = $state(fromUrl());
  const page = $derived(otherPages[wanted]?.superuser && !session.me?.rights.superuser ? "policy" : wanted);
  let committing = $state(false);
  let changing = $state<"password" | "codes" | null>(null);
  let error = $state("");
  let left = $state(0);

  const tab = $derived(all[page]!.tab);
  const pagesOf = (t: string) => Object.entries(all).filter(([k, p]) => p.tab === t && (!otherPages[k]?.superuser || session.me?.rights.superuser));

  const ready = session.start().catch(() => (session.me = null));

  $effect(() => {
    const until = session.status.undo_at;
    if (!session.me || until === null) return;
    const tick = () => {
      left = Math.ceil(until - Date.now() / 1000 - session.skew);
      if (left < -1) session.reload().catch((e) => (error = errorText(e)));
    };
    tick();
    const timer = setInterval(tick, 1000);
    return () => clearInterval(timer);
  });

  async function attempt(f: () => Promise<unknown>) {
    error = "";
    try {
      await f();
    } catch (e) {
      error = errorText(e);
    }
  }
  const keep = () => attempt(() => call("POST", "commit/confirm", {}).then(() => session.reload()));
</script>

<svelte:window onhashchange={() => (wanted = fromUrl())} />

{#await ready then}
  {#if !session.me}
    <Login />
  {:else if session.me.codes_required}
    <Codes onclose={() => attempt(() => (session.me?.mfa ? session.start() : session.logout()))} />
  {:else}
    {#if session.status.undo_at !== null}
      <div class="banner" role="status">
        {left > 0 ? `Version ${session.status.running} will be undone in ${left} s.` : "Returning to the previous version…"}
        {#if left > 0 && session.me.rights.edit.length}<button onclick={keep}>Keep it</button>{/if}
      </div>
    {/if}
    {#if session.status.ha?.changes_belong_to}
      <div class="banner" role="status">This firewall is on standby. Make changes on {session.status.ha.changes_belong_to}.</div>
    {/if}
    <header>
      <strong>Phoenix FW</strong>
      <span class="dim">{session.status.ha?.hostname ?? session.config.hostname}</span>
      {#if session.status.ha}<a href="#ha">{session.status.ha.active ? "Active" : "Standby"}</a>{/if}
      <nav aria-label="Main">
        {#each tabs as t (t)}<a href="#{pagesOf(t)[0]![0]}" aria-current={t === tab}>{t}</a>{/each}
      </nav>
      <span class="space"></span>
      {#if session.status.alerts}<a class="alerts" href="#health">{session.status.alerts} {session.status.alerts === 1 ? "alert" : "alerts"}</a>{/if}
      {#if session.me.rights.edit.length}
        <button class="primary" disabled={session.status.undo_at !== null || !!session.status.ha?.changes_belong_to} onclick={() => (committing = true)}>Commit</button>
      {/if}
      <span class="dim">{session.me.name}</span>
      {#if !session.me.name.startsWith("ldap:")}<button onclick={() => (changing = "password")}>Password</button>{/if}
      <button onclick={() => (changing = "codes")}>Login codes</button>
      <button onclick={() => attempt(() => session.logout())}>Log out</button>
    </header>
    <nav class="sub" aria-label={tab}>
      {#each pagesOf(tab) as [key, p] (key)}<a href="#{key}" aria-current={key === page}>{p.title}</a>{/each}
    </nav>
    <main>
      {#if error}<p class="error" role="alert">{error}</p>{/if}
      {#key page}
        {#if page === "traffic"}<Traffic />
        {:else if page === "requests"}<Requests />
        {:else if page === "blocked"}<Blocked />
        {:else if page === "threats"}<Threats />
        {:else if page === "lists"}<Lists />
        {:else if page === "leases"}<Leases />
        {:else if page === "vpn"}<Vpn />
        {:else if page === "devices"}<Devices />
        {:else if page === "routing"}<Routing />
        {:else if page === "health"}<Health />
        {:else if page === "capture"}<Capture />
        {:else if page === "test"}<PolicyTest />
        {:else if page === "versions"}<Versions />
        {:else if page === "releases"}<Releases />
        {:else if page === "admins"}<Admins />
        {:else if page === "audit"}<Audit />
        {:else if page === "dns" || page === "app_id" || page === "protection" || page === "detection" || page === "proxy" || page === "portal" || page === "device" || page === "syslog"}<Form {page} />
        {:else if page === "certificates"}<List {page} /><Keys />
        {:else if page === "ha"}<Form {page} /><Pair />
        {:else if page === "ospf"}<Form {page} />{#if session.me.rights.superuser}<OspfPassword />{/if}
        {:else if page === "email"}<Form {page} />{#if session.me.rights.superuser}<Mail />{/if}
        {:else if page === "ldap"}<Form {page} />{#if session.me.rights.superuser}<Directory />{/if}
        {:else}<List {page} />{/if}
      {/key}
    </main>
    {#if changing === "password"}<Password onclose={() => (changing = null)} />{/if}
    {#if changing === "codes"}<Codes onclose={() => (changing = null)} />{/if}
    {#if committing}<Commit onclose={() => (committing = false)} />{/if}
  {/if}
{/await}
