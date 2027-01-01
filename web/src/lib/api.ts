export class ApiError extends Error {
  readonly codeNeeded: boolean;
  constructor(
    readonly status: number,
    body: { error?: string; details?: string[]; code_needed?: boolean },
  ) {
    super([body.error ?? `Request failed (${status})`, ...(body.details ?? [])].join("\n"));
    this.codeNeeded = body.code_needed ?? false;
  }
}

export async function call<T = unknown>(method: string, path: string, body?: unknown, tag?: string): Promise<{ data: T; etag: string }> {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (tag) headers["If-Match"] = tag;
  const r = await fetch("/api/v1/" + path, { method, headers, body: body === undefined ? null : JSON.stringify(body) });
  const data = await r.json().catch(() => ({}));
  // They became required while this page was open.
  if (r.status === 403 && data.codes_required) location.reload();
  if (!r.ok) throw new ApiError(r.status, data);
  return { data, etag: r.headers.get("ETag") ?? "" };
}

export const errorText = (e: unknown) => (e instanceof Error ? e.message : String(e));
export const when = (seconds: number) => new Date(seconds * 1000).toLocaleString();

/** A number of bytes for people. */
export const size = (n: number) => {
  let i = 0;
  for (; n >= 1024 && i < 4; i++) n /= 1024;
  return `${i && n < 10 ? n.toFixed(1) : Math.round(n)} ${["B", "KiB", "MiB", "GiB", "TiB"][i]}`;
};

/** Bits per second for people. */
export const rate = (n: number) => {
  let i = 0;
  for (; n >= 1000 && i < 3; i++) n /= 1000;
  return `${i && n < 10 ? n.toFixed(1).replace(/\.0$/, "") : Math.round(n)} ${["bit/s", "kbit/s", "Mbit/s", "Gbit/s"][i]}`;
};
export function duration(s: number) {
  const [d, h, m] = [Math.floor(s / 86400), Math.floor(s / 3600) % 24, Math.floor(s / 60) % 60];
  return d ? `${d} d ${h} h` : h ? `${h} h ${m} min` : `${m} min`;
}
export const counted = (n: number, one: string, many = one + "s") => `${n.toLocaleString()} ${n === 1 ? one : many}`;
/** Gives the browser a file to save. */
export function save(name: string, type: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  Object.assign(document.createElement("a"), { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

type Usage = { used: number; total: number };
export interface Health {
  alerts: { since: number; text: string }[];
  syslog: { server: string; connected: boolean; error: string | null; dropped: number }[];
  reading: {
    uptime: number;
    processors: number;
    load: number;
    cpu_seconds: number;
    memory: Usage;
    disk: Usage;
    sessions: Usage;
    interfaces: Record<string, Record<"received_bytes" | "sent_bytes" | "received_dropped" | "sent_dropped" | "received_errors" | "sent_errors", number>>;
  };
}
