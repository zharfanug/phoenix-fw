import type { Kind } from "./sections";
import type { Item } from "./state.svelte";

/** A value someone pressed, and what can be done with it here. */
export interface Target {
  at: DOMRect;
  kind: Kind | "action";
  id: string;
  name: string;
  /** Side of the traffic it is on, for addresses and zones. */
  side?: "source" | "destination" | "from" | "to";
  filter?: () => void;
  remove?: () => void;
}
export interface Dragged {
  kind: Kind | "row";
  id: string;
  name: string;
  /** Positions, for rows. */
  rows?: number[];
}

/** The windows that any page can open, and what is being dragged. */
class Desk {
  value = $state.raw<Target | null>(null);
  editing = $state.raw<{ page: string; item: Item } | null>(null);
  /** Searching everything, or where one thing is used. */
  finder = $state.raw<{ used?: { page: string; item: Item } } | null>(null);
  drag = $state.raw<Dragged | null>(null);

  grab(e: DragEvent, what: Dragged) {
    e.dataTransfer!.effectAllowed = what.kind === "row" ? "move" : "copy";
    // Firefox needs some data.
    e.dataTransfer!.setData("text/plain", what.name);
    // Changing the page at once can end the drag.
    setTimeout(() => (this.drag = what));
  }
}
export const desk = new Desk();
