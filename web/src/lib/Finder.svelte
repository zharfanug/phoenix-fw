<script lang="ts">
  import Search from "@lucide/svelte/icons/search";
  import { range } from "./address";
  import { counted } from "./api";
  import { desk } from "./desk.svelte";
  import Dialog from "./Dialog.svelte";
  import { find, uses } from "./find";
  import { href } from "./route.svelte";
  import { itemName, keyOf, sections } from "./sections";

  const MOST = 100;
  let text = $state("");
  /** Until something is typed. */
  const used = $derived(text ? undefined : desk.finder?.used);
  const result = $derived(used ? { pages: [], items: uses(used.page, used.item) } : find(text));
  const ip = $derived(range(text.trim()) ? text.trim() : "");
  const close = () => (desk.finder = null);
  function first(e: KeyboardEvent) {
    if (e.key !== "Enter") return;
    e.preventDefault();
    (e.currentTarget as Element).closest("dialog")!.querySelector<HTMLAnchorElement>(".found a")?.click();
  }
</script>

<Dialog title={used ? `Where “${itemName(used.item)}” is used` : "Search everything"} wide onclose={close}>
  <div class="find whole"><Search /><input type="search" aria-label="Search everything" placeholder="Name, address, port, application, comment…" bind:value={text} onkeydown={first} /></div>
  <div class="found">
    {#if ip}
      <a href={href("traffic", { source: ip })} onclick={close}><small>Traffic</small><span>From {ip}</span></a>
      <a href={href("traffic", { destination: ip })} onclick={close}><small>Traffic</small><span>To {ip}</span></a>
    {/if}
    {#each result.pages as [key, title] (key)}
      <a href="#{key}" onclick={close}><small>Page</small><span>{title}</span></a>
    {/each}
    {#each result.items.slice(0, MOST) as f, n (n)}
      <a href={f.item ? href(f.page, { item: keyOf(f.item) }) : `#${f.page}`} onclick={close}>
        <small>{sections[f.page]!.title}{#if sections[f.page]!.ordered} {f.index + 1}{/if}</small>
        <span>{f.item ? itemName(f.item) : sections[f.page]!.title}
          {#if !f.item || f.text !== itemName(f.item)}<span class="dim">{f.label}: {f.text.length > 160 ? `${f.text.slice(0, 160)}…` : f.text}</span>{/if}</span>
      </a>
    {/each}
  </div>
  {#if result.items.length > MOST}<p class="dim">And {counted(result.items.length - MOST, "more place")}.</p>{/if}
  {#if used && !result.items.length}<p class="empty">Nowhere. It can be deleted.</p>
  {:else if text.trim() && !ip && !result.items.length && !result.pages.length}<p class="empty">Nothing found in the candidate.</p>
  {:else if !used && !text.trim()}<p class="empty">Looks through the whole candidate. An address also finds the networks it is in.</p>{/if}
</Dialog>
