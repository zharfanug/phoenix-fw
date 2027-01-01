<script lang="ts">
  import type { Snippet } from "svelte";
  import X from "@lucide/svelte/icons/x";
  import { errorText } from "./api";

  interface Props {
    title: string;
    /** Without one it only shows something. */
    action?: string;
    onsubmit?: () => Promise<unknown>;
    onclose: () => void;
    danger?: boolean;
    wide?: boolean;
    children: Snippet;
  }
  let { title, action, onsubmit, onclose, danger = false, wide = false, children }: Props = $props();
  let busy = $state(false);
  let error = $state("");

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    error = "";
    try {
      await onsubmit?.();
      onclose();
    } catch (x) {
      error = errorText(x);
    } finally {
      busy = false;
    }
  }
  function open(d: HTMLDialogElement) {
    d.showModal();
    // Otherwise the cross in the corner has it.
    const fields = [...d.querySelectorAll<HTMLElement>(".dialog-body :is(input, select, textarea), .dialog-foot button")];
    fields.find((f) => f.offsetParent && !f.matches(":disabled"))?.focus();
  }
</script>

<dialog {@attach open} {onclose} class={{ wide }} aria-label={title}>
  <form onsubmit={submit}>
    <div class="dialog-head">
      <h2>{title}</h2>
      <button type="button" class="icon" aria-label="Close" onclick={onclose}><X /></button>
    </div>
    <div class="dialog-body">{@render children()}</div>
    {#if error}<p class="error notice" role="alert">{error}</p>{/if}
    <div class="dialog-foot">
      <button type="button" onclick={onclose}>{action ? "Cancel" : "Close"}</button>
      {#if action}<button class={danger ? "danger" : "primary"} disabled={busy}>{action}</button>{/if}
    </div>
  </form>
</dialog>
