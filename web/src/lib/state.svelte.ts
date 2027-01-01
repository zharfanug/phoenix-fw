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
  /** Version of the software. */
  release: string;
  /** Number of active alerts. */
  alerts: number;
  /** One of two firewalls. Changes go to the one named here, if any. */
  ha: { active: boolean; hostname: string; changes_belong_to: string | null } | null;
}
export interface Adapter {
  name: string;
  mac: string;
  up: boolean;
  addresses: string[];
}

export interface App {
  id: string;
  name: string;
  category?: string | null;
  domains: string[];
}
/** The applications that rules can name. Protocols have no category. */
export interface Catalog {
  apps: App[];
  categories: string[];
}

/** Everything the pages share. The candidate here is a copy of the server's. */
class Session {
  me = $state<Me | null>(null);
  config = $state.raw<Config>({});
  status = $state<Status>({ running: 0, undo_at: null, now: 0, release: "", alerts: 0, ha: null });
  adapters = $state<Adapter[]>([]);
  /** How many changes wait for a commit. */
  changes = $state(0);
  /** What the release brings, without the applications of the configuration. */
  builtin = $state.raw<Catalog>({ apps: [], categories: [] });
  readonly catalog = $derived<Catalog>({ apps: [...(this.config.applications ?? []), ...this.builtin.apps], categories: this.builtin.categories });
  /** Difference between the firewall's clock and ours, in seconds. */
  skew = 0;
  #tag = "";

  async start() {
    const me = (await call<Me>("GET", "me")).data;
    if (!me.codes_required) {
      this.builtin = (await call<Catalog>("GET", "apps")).data;
      await this.reload();
    }
    // Last: it shows the pages, and their forms copy the configuration once.
    this.me = me;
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
    await this.count();
  }

  async count() {
    this.changes = (await call<unknown[]>("GET", "candidate/diff").catch(() => ({ data: [] }))).data.length;
  }

  async refreshStatus() {
    this.status = (await call<Status>("GET", "status")).data;
  }

  /** Changes a copy of the candidate and saves it. */
  async save(change: (c: Config) => void) {
    const next = structuredClone(this.config);
    change(next);
    try {
      this.#tag = (await call("PUT", "candidate", next, this.#tag)).etag;
      this.config = next;
      this.count();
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
    return !!this.me && !this.status.ha?.changes_belong_to && (s.superuser ? this.me.rights.superuser : this.me.rights.edit.includes(s.area));
  }
}

export const session = new Session();
