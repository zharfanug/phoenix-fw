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
