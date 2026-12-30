<script lang="ts">
  import type { Snippet } from "svelte";
  import { errorText } from "./api";

  let { title, action, onsubmit, onclose, children }: { title: string; action: string; onsubmit: () => Promise<unknown>; onclose: () => void; children: Snippet } = $props();
  let busy = $state(false);
  let error = $state("");

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    error = "";
    try {
      await onsubmit();
      onclose();
    } catch (x) {
      error = errorText(x);
    } finally {
      busy = false;
    }
  }
  const open = (d: HTMLDialogElement) => d.showModal();
</script>

<dialog {@attach open} {onclose} aria-label={title}>
  <form onsubmit={submit}>
    <h2>{title}</h2>
    {@render children()}
    <p class="error" role="alert">{error}</p>
    <div class="bar">
      <button class="primary" disabled={busy}>{action}</button>
      <button type="button" onclick={onclose}>Cancel</button>
    </div>
  </form>
</dialog>
