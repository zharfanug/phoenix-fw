import { call } from "./api";

export interface Sum {
  sessions: number;
  blocked: number;
  sent: number;
  received: number;
}
export type Value = Sum & { value: string };
export interface Activity {
  since: number;
  until: number;
  begins: number | null;
  step: number;
  times: Sum[];
  total: Sum;
  top: Record<"rule" | "from" | "to" | "app" | "host" | "source" | "destination" | "service", { different: number; values: Value[] }>;
}
export type Measure = "bytes" | "sessions";
export const measured = (s: Sum, by: Measure) => (by === "bytes" ? s.sent + s.received : s.sessions);
export const readActivity = (query: Record<string, string>) => call<Activity>("GET", `activity?${new URLSearchParams(query)}`).then((r) => r.data);

/** Use of a rule, from before the last restart too. */
export interface Usage {
  hits: number;
  first: number | null;
  last: number | null;
  since: number;
  created: number;
  changed: number;
  author: string;
}
/** Older releases did not remember it, so “never” would be wrong for old rules. */
export const isPartial = (u: Usage) => u.since > u.created + 60;
export const readUsage = () => call<Record<string, Usage>>("GET", "usage").then((r) => r.data);
