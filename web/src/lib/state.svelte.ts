import { ApiError, call } from "./api";

export type Item = Record<string, any>;
export type Config = Record<string, any>;
export type Area = "policy" | "nat" | "objects" | "network" | "device";
export interface Me {
  name: string;
  role: string;
  /** Logs in with a code of an authenticator app. */
  mfa: boolean;
  /** Must set up codes before anything else. */
  codes_required: boolean;
  rights: { superuser: boolean; edit: Area[] };
}
export interface Status {
  running: number;
  undo_at: number | null;
  now: number;
  /** Number of active alerts. */
  alerts: number;
}
export interface Adapter {
  name: string;
  mac: string;
  up: boolean;
  addresses: string[];
}

/** Everything the pages share. The candidate here is a copy of the server's. */
class Session {
  me = $state<Me | null>(null);
  config = $state.raw<Config>({});
  status = $state<Status>({ running: 0, undo_at: null, now: 0, alerts: 0 });
  adapters = $state<Adapter[]>([]);
  /** Difference between the firewall's clock and ours, in seconds. */
  skew = 0;
  #tag = "";

  async start() {
    this.me = (await call<Me>("GET", "me")).data;
    if (!this.me.codes_required) await this.reload();
  }

  async reload() {
    const [config, status, adapters] = await Promise.all([
      call<Config>("GET", "candidate"),
      call<Status>("GET", "status"),
      call<Adapter[]>("GET", "interfaces"),
    ]);
    this.config = config.data;
    this.#tag = config.etag;
    this.status = status.data;
    this.skew = status.data.now - Date.now() / 1000;
    this.adapters = adapters.data;
  }

  /** Changes a copy of the candidate and saves it. */
  async save(change: (c: Config) => void) {
    const next = structuredClone(this.config);
    change(next);
    try {
      this.#tag = (await call("PUT", "candidate", next, this.#tag)).etag;
      this.config = next;
    } catch (e) {
      if (e instanceof ApiError && e.status === 412) await this.reload();
      throw e;
    }
  }

  async logout() {
    await call("POST", "logout", {});
    this.me = null;
  }

  canEdit(s: { area: Area; superuser?: boolean }) {
    return !!this.me && (s.superuser ? this.me.rights.superuser : this.me.rights.edit.includes(s.area));
  }
}

export const session = new Session();
