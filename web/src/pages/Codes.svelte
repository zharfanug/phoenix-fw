<script lang="ts">
  import { call, errorText } from "../lib/api";
  import Dialog from "../lib/Dialog.svelte";
  import { session } from "../lib/state.svelte";

  let { onclose }: { onclose: () => void } = $props();
  type Setup = { secret: string; qr: { size: number; path: string } };
  const on = session.me!.mfa;
  const setup = on ? null : call<Setup>("POST", "me/mfa", {}).then((r) => r.data);
  let code = $state("");

  async function save() {
    await call(on ? "DELETE" : "PUT", "me/mfa", { code });
    session.me!.mfa = !on;
  }
</script>

<Dialog title={on ? "Turn off login codes" : "Turn on login codes"} action={on ? "Turn off" : "Turn on"} onsubmit={save} {onclose}>
  {#if setup}
    {#await setup then { secret, qr }}
      {#if session.me?.codes_required}<p>This firewall requires login codes for everyone.</p>{/if}
      <p>Scan this with an authenticator app, then enter the code it shows.</p>
      <svg class="qr" viewBox="-4 -4 {qr.size + 8} {qr.size + 8}" role="img" aria-label="QR code"><path d={qr.path} /></svg>
      <p class="dim">Or enter this key: <code>{secret.match(/.{1,4}/g)!.join(" ")}</code></p>
    {:catch e}
      <p class="error" role="alert">{errorText(e)}</p>
    {/await}
  {/if}
  <div class="field">
    <label for="code">Code</label>
    <input id="code" inputmode="numeric" autocomplete="one-time-code" required bind:value={code} />
  </div>
</Dialog>
