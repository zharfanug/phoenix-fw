export type Range = [first: number, last: number];

function number(text: string): number | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text.trim());
  const parts = m?.slice(1).map(Number);
  return parts && parts.every((p) => p < 256) ? parts.reduce((n, p) => n * 256 + p, 0) : null;
}

/** An address, a network or a range. */
export function range(text: string): Range | null {
  const [a = "", b] = text.split("-");
  if (b !== undefined) {
    const [first, last] = [number(a), number(b)];
    return first !== null && last !== null ? [first, last] : null;
  }
  const [ip = "", bits = "32"] = text.split("/");
  const n = number(ip);
  if (n === null || !/^\d+$/.test(bits) || +bits > 32) return null;
  const size = 2 ** (32 - +bits);
  const first = Math.floor(n / size) * size;
  return [first, first + size - 1];
}
export const covers = (outer: Range, inner: Range) => outer[0] <= inner[0] && inner[1] <= outer[1];
