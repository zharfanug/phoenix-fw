<script lang="ts">
  import { MediaQuery } from "svelte/reactivity";
  import ChevronLeft from "@lucide/svelte/icons/chevron-left";
  import ChevronRight from "@lucide/svelte/icons/chevron-right";
  import GitCommit from "@lucide/svelte/icons/git-commit-vertical";
  import KeyRound from "@lucide/svelte/icons/key-round";
  import LogOut from "@lucide/svelte/icons/log-out";
  import Menu from "@lucide/svelte/icons/menu";
  import Search from "@lucide/svelte/icons/search";
  import Smartphone from "@lucide/svelte/icons/smartphone";
  import TriangleAlert from "@lucide/svelte/icons/triangle-alert";
  import User from "@lucide/svelte/icons/user";
  import { call, counted, errorText } from "./lib/api";
  import { desk } from "./lib/desk.svelte";
  import Editor from "./lib/Editor.svelte";
  import Finder from "./lib/Finder.svelte";
  import Mark from "./lib/Mark.svelte";
  import { menu, tabOf } from "./lib/menu";
  import { route } from "./lib/route.svelte";
  import { otherPages, sections } from "./lib/sections";
  import ValueMenu from "./lib/ValueMenu.svelte";
  import { stack } from "./lib/stack";
  import { session } from "./lib/state.svelte";
  import Activity from "./pages/Activity.svelte";
  import Admins from "./pages/Admins.svelte";
  import Codes from "./pages/Codes.svelte";
  import Devices from "./pages/Devices.svelte";
  import Directory from "./pages/Directory.svelte";
  import Audit from "./pages/Audit.svelte";
  import Blocked from "./pages/Blocked.svelte";
  import Capture from "./pages/Capture.svelte";
  import Commit from "./pages/Commit.svelte";
  import Dashboard from "./pages/Dashboard.svelte";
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
  import Sessions from "./pages/Sessions.svelte";
  import Traffic from "./pages/Traffic.svelte";
  import Vpn from "./pages/Vpn.svelte";
  import Versions from "./pages/Versions.svelte";

  const all = { ...sections, ...otherPages };
  const wanted = $derived(route.page in all ? route.page : "dashboard");
  const page = $derived(otherPages[wanted]?.superuser && !session.me?.rights.superuser ? "dashboard" : wanted);
  /** The side menu shows only its icons: by choice, or on a small window. */
  let short = $state(localStorage.getItem("side") === "short");
  const small = new MediaQuery("max-width: 1100px");
  function toggleSide() {
    short = !short;
    localStorage.setItem("side", short ? "short" : "full");
  }
  let committing = $state(false);
  let changing = $state<"password" | "codes" | null>(null);
  let error = $state("");
  let left = $state(0);

  const tab = $derived(tabOf(page));
  const allowed = (key: string) => !otherPages[key]?.superuser || session.me?.rights.superuser;
  const groups = (t: string) => menu[t]!.map((g) => ({ ...g, pages: g.pages.filter(([key]) => allowed(key)) })).filter((g) => g.pages.length);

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
  /** Nothing of the last page stays open. */
  function leave() {
    document.getElementById("drawer")?.hidePopover();
    desk.value = desk.editing = desk.finder = null;
  }
  /** / or Ctrl+K searches, unless someone is writing or a window is open. */
  function keys(e: KeyboardEvent) {
    const writing = (e.target as Element).closest?.("input, textarea, select, dialog");
    if (!session.me || session.me.codes_required || document.querySelector("dialog[open]")) return;
    if ((e.key === "/" && !writing && !e.ctrlKey && !e.metaKey) || (e.key === "k" && (e.ctrlKey || e.metaKey))) {
      e.preventDefault();
      desk.finder = {};
    }
  }
  const keep = () => attempt(() => call("POST", "commit/confirm", {}).then(() => session.reload()));
</script>

<svelte:window onhashchange={leave} onkeydown={keys} />

{#await ready then}
  {#if !session.me}
    <Login />
  {:else if session.me.codes_required}
    <Codes onclose={() => attempt(() => (session.me?.mfa ? session.start() : session.logout()))} />
  {:else}
    <div class="app">
    {#if session.status.undo_at !== null}
      <div class="banner" role="status">
        {left > 0 ? `Version ${session.status.running} will be undone in ${left} s.` : "Returning to the previous version…"}
        {#if left > 0 && session.me.rights.edit.length}<button onclick={keep}>Keep it</button>{/if}
      </div>
    {/if}
    {#if session.status.ha?.changes_belong_to}
      <div class="banner" role="status">This firewall is on standby. Make changes on {session.status.ha.changes_belong_to}.</div>
    {/if}
    <div class="topbar">
      <button class="open-menu" popovertarget="drawer" aria-label="Menu"><Menu /></button>
      <a class="brand" href="#dashboard"><Mark /><span>Phoenix FW</span></a>
      <nav class="main-tabs" aria-label="Main">
        {#each Object.keys(menu) as t (t)}<a href="#{groups(t)[0]!.pages[0]![0]}" aria-current={t === tab}>{t}</a>{/each}
      </nav>
      <div class="right">
        <button aria-label="Search everything" title="Search everything ( / )" onclick={() => (desk.finder = {})}><Search /><span class="wide-only">Search</span></button>
        {#if session.status.alerts}<a class="alerts" href="#health"><TriangleAlert />{counted(session.status.alerts, "alert")}</a>{/if}
        {#if session.me.rights.edit.length}
          <button
            class={{ pending: session.changes }}
            disabled={session.status.undo_at !== null || !!session.status.ha?.changes_belong_to}
            title={session.changes ? `${counted(session.changes, "change")} not committed` : "Nothing to commit"}
            onclick={() => (committing = true)}><GitCommit />Commit{#if session.changes}<span class="count">{session.changes}</span>{/if}</button>
        {/if}
        <button popovertarget="account"><User />{session.me.name}</button>
        <div id="account" class="menu" popover>
          <p class="dim">Role: {session.me.role}</p>
          {#if !session.me.name.startsWith("ldap:")}<button popovertarget="account" onclick={() => (changing = "password")}><KeyRound />Change password</button>{/if}
          <button popovertarget="account" onclick={() => (changing = "codes")}><Smartphone />Login codes</button>
          <button onclick={() => attempt(() => session.logout())}><LogOut />Log out</button>
        </div>
      </div>
    </div>
    <nav id="drawer" popover aria-label="Menu">
      {#each Object.keys(menu) as t (t)}
        {#if t === "Dashboard"}<a href="#dashboard" aria-current={page === "dashboard"}>Dashboard</a>
        {:else}
          <details name="menu" open={t === tab}>
            <summary>{t}</summary>
            {#each groups(t).flatMap((g) => g.pages) as [key, Icon] (key)}<a href="#{key}" aria-current={key === page}><Icon />{all[key]!.title}</a>{/each}
          </details>
        {/if}
      {/each}
    </nav>
    <div class="body">
      {#if tab !== "Dashboard"}
        <nav class={["side", { short: short || small.current }]} aria-label={tab}>
          {#each groups(tab) as g (g.title)}
            <h2>{g.title}</h2>
            {#each g.pages as [key, Icon] (key)}
              <a href="#{key}" aria-current={key === page} title={all[key]!.title}><Icon /><span>{all[key]!.title}</span>{#if sections[key]?.fresh}<small>{session.config[key]?.length || ""}</small>{/if}</a>
            {/each}
          {/each}
        </nav>
        {#if !small.current}
          <button class={["shrink", { short }]} aria-pressed={short} aria-label="Only icons in the side menu" title={short ? "Show the names" : "Only icons"} onclick={toggleSide}>{#if short}<ChevronRight />{:else}<ChevronLeft />{/if}</button>
        {/if}
      {/if}
    <main {@attach stack}>
      {#if error}<p class="error" role="alert">{error}</p>{/if}
      {#key route.hash}
        {#if page === "dashboard"}<Dashboard />
        {:else if page === "activity"}<Activity />
        {:else if page === "traffic"}<Traffic />
        {:else if page === "sessions"}<Sessions />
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
    </div>
    <div class="foot">
      <span><span class={["dot", { off: session.status.ha && !session.status.ha.active }]}></span><b>{session.status.ha?.hostname ?? session.config.hostname}</b></span>
      {#if session.status.ha}<a href="#ha">{session.status.ha.active ? "Active" : "Standby"}</a>{/if}
      <span>Configuration <b>{session.status.running}</b></span>
      <span>Release <b>{session.status.release}</b></span>
      <span class="space"></span>
      <span>Logged in as <b>{session.me.name}</b></span>
    </div>
    </div>
    {#if desk.value}{#key desk.value}<ValueMenu target={desk.value} />{/key}{/if}
    {#if desk.editing}<Editor page={desk.editing.page} item={desk.editing.item} onclose={() => (desk.editing = null)} />{/if}
    {#if desk.finder}<Finder />{/if}
    {#if changing === "password"}<Password onclose={() => (changing = null)} />{/if}
    {#if changing === "codes"}<Codes onclose={() => (changing = null)} />{/if}
    {#if committing}<Commit onclose={() => (committing = false)} />{/if}
  {/if}
{/await}
