<script lang="ts">
  import { call, errorText } from "../lib/api";
  import { session } from "../lib/state.svelte";

  let user = $state("");
  let password = $state("");
  let error = $state("");
  let busy = $state(false);

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    error = "";
    try {
      await call("POST", "login", { user, password });
      await session.start();
    } catch (x) {
      error = errorText(x);
    } finally {
      busy = false;
    }
  }
</script>

<form class="login" onsubmit={submit}>
  <h1>Phoenix FW</h1>
  <label>User name <input name="username" autocomplete="username" required bind:value={user} /></label>
  <label>Password <input name="password" type="password" autocomplete="current-password" required bind:value={password} /></label>
  <div class="error" role="alert">{error}</div>
  <button class="primary" disabled={busy}>Log in</button>
</form>
