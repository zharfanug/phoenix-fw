/** Gives every cell the name of its column, so that a narrow screen can show
 *  each row of a table as a card. See "Cards" in app.css. */
function label(table: HTMLTableElement) {
  const rows = [...(table.tHead?.rows ?? [])];
  if (!rows.length) return;
  const spread = (row: HTMLTableRowElement) => [...row.cells].flatMap((c) => Array<string>(c.colSpan).fill(c.textContent.trim()));
  const names = spread(rows.at(-1)!);
  const over = rows.length > 1 ? spread(rows[0]!) : [];
  table.dataset.stack = "";
  for (const body of table.tBodies)
    for (const row of body.rows) {
      let at = 0;
      for (const cell of row.cells) {
        const name = over[at] ? `${over[at]} ${names[at]!.toLowerCase()}` : names[at];
        const text = cell.colSpan > 1 ? "" : (name ?? "");
        if (cell.dataset.label !== text) cell.dataset.label = text;
        cell.toggleAttribute("data-empty", !cell.textContent.trim() && !cell.querySelector("svg, input, button"));
        at += cell.colSpan;
      }
    }
}

export function stack(node: HTMLElement) {
  const all = () => node.querySelectorAll("table").forEach(label);
  const watch = new MutationObserver(all);
  watch.observe(node, { childList: true, characterData: true, subtree: true });
  all();
  return () => watch.disconnect();
}
