/** The page and what it should show, from the address: `#traffic?source=10.0.0.5`. */
class Route {
  hash = $state(location.hash.slice(1));
  readonly page = $derived(this.hash.split("?")[0]!);
  readonly query = $derived(new URLSearchParams(this.hash.split("?")[1] ?? ""));
}
export const route = new Route();
addEventListener("hashchange", () => (route.hash = location.hash.slice(1)));

/** Leaves out empty values. */
export function href(page: string, query: Record<string, string | number | null | undefined> = {}) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(query)) if (v !== "" && v !== null && v !== undefined) q.set(k, String(v));
  return q.size ? `#${page}?${q}` : `#${page}`;
}
export const go = (to: string) => (location.hash = to);
