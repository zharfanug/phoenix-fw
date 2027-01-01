<script lang="ts">
  import { untrack } from "svelte";
  import ArrowLeftRight from "@lucide/svelte/icons/arrow-left-right";
  import Copy from "@lucide/svelte/icons/copy";
  import Crosshair from "@lucide/svelte/icons/crosshair";
  import Funnel from "@lucide/svelte/icons/funnel";
  import Pencil from "@lucide/svelte/icons/pencil";
  import X from "@lucide/svelte/icons/x";
  import { errorText } from "./api";
  import { desk, type Target } from "./desk.svelte";
  import { home } from "./find";
  import { go, href } from "./route.svelte";
  import { describe, sections } from "./sections";
  import { session } from "./state.svelte";
  import { trafficOf } from "./traffic";

  let props: { target: Target } = $props();
  // Stays the same while the menu closes. App makes a new menu for each value.
  const target = untrack(() => props.target);
  const found = $derived(target.kind === "action" ? null : home(target.kind, target.id));
  /** Also built-in applications, which cannot be edited. */
  const named = $derived(found ?? (target.kind === "app" ? { page: "applications", item: { id: target.id, name: target.name } } : null));
  const about = $derived(target.kind === "action" ? "" : describe(target.kind, target.id));
  const sides = $derived<[string, string][]>(
    target.side
      ? [[target.side, "Show its traffic"]]
      : target.kind === "address"
        ? [["source", "Show traffic from it"], ["destination", "Show traffic to it"]]
        : target.kind === "zone"
          ? [["from", "Show traffic from it"], ["to", "Show traffic to it"]]
          : target.kind === "tag" || target.kind === "category"
            ? []
            : [["", "Show its traffic"]],
  );
  let problem = $state("");

  function open(menu: HTMLElement) {
    menu.showPopover();
    const { at } = target;
    const top = at.bottom + 4 + menu.offsetHeight > innerHeight ? at.top - menu.offsetHeight - 4 : at.bottom + 4;
    menu.style.top = `${Math.max(8, top)}px`;
    menu.style.left = `${Math.max(8, Math.min(at.left, innerWidth - menu.offsetWidth - 8))}px`;
    menu.querySelector("button")?.focus();
  }
  function arrows(e: KeyboardEvent) {
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    e.preventDefault();
    const all = [...(e.currentTarget as Element).querySelectorAll("button")];
    const at = all.indexOf(document.activeElement as HTMLButtonElement) + (e.key === "ArrowDown" ? 1 : -1);
    all.at(at % all.length)?.focus();
  }
  function act(f: () => void) {
    desk.value = null;
    f();
  }
  async function traffic(side: string) {
    try {
      const query = await trafficOf(target.kind, target.id, side);
      if (typeof query === "string") problem = query;
      else act(() => go(href("traffic", query)));
    } catch (e) {
      problem = errorText(e);
    }
  }
</script>

<div class="menu value-menu" popover {@attach open} ontoggle={(e) => e.newState === "closed" && desk.value === target && (desk.value = null)} role="menu" tabindex="-1" aria-label={target.name} onkeydown={arrows}>
  <p><b>{target.name}</b>{#if about}<span class="dim">{about.length > 200 ? `${about.slice(0, 200)}…` : about}</span>{/if}</p>
  {#if found}
    <button onclick={() => act(() => (desk.editing = found))}><Pencil />{session.canEdit(sections[found.page]!) ? "Edit" : "View"}</button>
  {/if}
  {#if target.filter}<button onclick={() => act(target.filter!)}><Funnel />Filter this list by it</button>{/if}
  {#each sides as [side, text] (side)}<button onclick={() => traffic(side)}><ArrowLeftRight />{text}</button>{/each}
  {#if named}<button onclick={() => act(() => (desk.finder = { used: named }))}><Crosshair />Where is it used?</button>{/if}
  {#if target.kind === "address" && found && !found.item.members}<button onclick={() => act(() => navigator.clipboard?.writeText(about))}><Copy />Copy the address</button>{/if}
  {#if target.remove}<button onclick={() => act(target.remove!)}><X />Remove from here</button>{/if}
  {#if problem}<p class="error" role="alert">{problem}</p>{/if}
</div>
