<script lang="ts">
  import { call, errorText } from "../lib/api";
  import Dialog from "../lib/Dialog.svelte";
  import { nameOf, sections } from "../lib/sections";
  import { session } from "../lib/state.svelte";

  let { onclose }: { onclose: () => void } = $props();
  type Change = { section: string; item: string; op: string; before?: unknown; after?: unknown };
  const changes = call<Change[]>("GET", "candidate/diff");
  let comment = $state("");
  let safe = $state(session.status.running > 0);

  async function commit() {
    await call("POST", "commit", { comment, undo_after_seconds: safe ? 120 : null });
    await session.reload();
  }

  /** Values as people know them: names instead of ids. */
  function text(v: unknown): string {
    if (v === undefined || v === null) return "";
    if (Array.isArray(v)) return v.map(text).join(", ");
    if (typeof v === "object") return Object.entries(v).map(([k, x]) => `${k}: ${text(x)}`).join("; ");
    return typeof v === "string" ? nameOf(v) : v === true ? "yes" : v === false ? "no" : String(v);
  }
  /** The parts of one item that differ. */
  function parts(c: Change) {
    const plain = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
    const [a, b] = [c.before, c.after];
    if (!plain(a ?? {}) || !plain(b ?? {})) return [{ label: "Value", before: text(a), after: text(b) }];
    const [x, y] = [(a ?? {}) as Record<string, unknown>, (b ?? {}) as Record<string, unknown>];
    const label = (k: string) => sections[c.section]?.fields.find((f) => f.key === k)?.label ?? k;
    return [...new Set([...Object.keys(x), ...Object.keys(y)])]
      .filter((k) => k !== "id" && JSON.stringify(x[k]) !== JSON.stringify(y[k]))
      .map((k) => ({ label: label(k), before: text(x[k]), after: text(y[k]) }));
  }
</script>

<Dialog title="Commit" action="Commit" wide onsubmit={commit} {onclose}>
  {#await changes}
    <p class="dim">Comparing…</p>
  {:then { data }}
    {#each data as c}
      <details class="diff" open={data.length <= 5}>
        <summary><span class="op {c.op}">{c.op}</span>{sections[c.section]?.title ?? c.section} <b>{c.item}</b></summary>
        <dl>
          {#each parts(c) as p (p.label)}<dt>{p.label}</dt><dd>{#if p.before}<del>{p.before}</del>{/if} {#if p.after}<ins>{p.after}</ins>{/if}</dd>{/each}
        </dl>
      </details>
    {:else}
      <p class="dim">No changes. Committing applies the same configuration again.</p>
    {/each}
  {:catch e}
    <p class="error">{errorText(e)}</p>
  {/await}
  <div class="field top">
    <label for="comment">Comment</label>
    <input id="comment" bind:value={comment} />
  </div>
  <div class="field">
    <label for="safe">Undo by itself</label>
    <input id="safe" class="switch" role="switch" type="checkbox" bind:checked={safe} disabled={session.status.running === 0} />
    <small>Returns to the previous version unless you keep it within 2 minutes.</small>
  </div>
</Dialog>
