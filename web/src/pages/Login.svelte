<script lang="ts">
  import { ApiError, call, errorText } from "../lib/api";
  import Mark from "../lib/Mark.svelte";
  import { session } from "../lib/state.svelte";

  let { title = "Phoenix FW", onlogin = () => session.start() }: { title?: string; onlogin?: () => Promise<void> } = $props();
  let user = $state("");
  let password = $state("");
  let code = $state("");
  let askCode = $state(false);
  let error = $state("");
  let busy = $state(false);

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    error = "";
    try {
      await call("POST", "login", { user, password, code: code || undefined });
      await onlogin();
    } catch (x) {
      if (x instanceof ApiError && x.codeNeeded) askCode = true;
      else error = errorText(x);
    } finally {
      busy = false;
    }
  }
</script>

<div class="door">
<form class="login" onsubmit={submit}>
  <h1><Mark />{title}</h1>
  <label>User name <input name="username" autocomplete="username" required bind:value={user} /></label>
  <label>Password <input name="password" type="password" autocomplete="current-password" required bind:value={password} /></label>
  {#if askCode}
    <label>Code of your authenticator app <input name="code" inputmode="numeric" autocomplete="one-time-code" required {@attach (e: HTMLInputElement) => e.focus()} bind:value={code} /></label>
  {/if}
  <div class="error" role="alert" hidden={!error}>{error}</div>
  <button class="primary" disabled={busy}>Log in</button>
</form>
</div>
