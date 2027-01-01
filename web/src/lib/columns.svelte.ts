export interface Column {
  key: string;
  label: string;
  /** Not shown until someone asks for it. */
  off?: boolean;
}

/** Which columns of a table are shown. Each browser remembers its own choice. */
export class Columns {
  menu: HTMLElement | undefined;
  readonly #name: () => string;
  readonly #all: () => Column[];
  /** Only what differs from the usual. */
  #chosen: Record<string, boolean> = $state({});

  constructor(name: () => string, all: () => Column[]) {
    this.#name = name;
    this.#all = all;
    try {
      this.#chosen = JSON.parse(localStorage.getItem(`columns.${name()}`) ?? "{}");
    } catch {
      // Something unreadable is as good as no choice.
    }
  }
  get all() {
    return this.#all();
  }
  get changed() {
    return Object.keys(this.#chosen).length > 0;
  }
  shows(key: string) {
    return this.#chosen[key] ?? !this.all.find((c) => c.key === key)?.off;
  }
  toggle(key: string) {
    const now = !this.shows(key);
    if (now === !this.all.find((c) => c.key === key)?.off) delete this.#chosen[key];
    else this.#chosen[key] = now;
    this.#keep();
  }
  reset() {
    this.#chosen = {};
    this.#keep();
  }
  #keep() {
    const name = `columns.${this.#name()}`;
    if (this.changed) localStorage.setItem(name, JSON.stringify(this.#chosen));
    else localStorage.removeItem(name);
  }
  /** Opens the menu next to the button that was pressed, inside the window. */
  open = (e: MouseEvent) => {
    const menu = this.menu!;
    const at = (e.currentTarget as Element).getBoundingClientRect();
    menu.showPopover();
    const below = at.bottom + 4;
    const top = below + menu.offsetHeight > innerHeight ? Math.max(8, at.top - menu.offsetHeight - 4) : below;
    menu.style.top = `${top}px`;
    menu.style.left = `${Math.max(8, Math.min(at.left, innerWidth - menu.offsetWidth - 8))}px`;
  };
}
