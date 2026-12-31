<script lang="ts">
  import { call, errorText } from "../lib/api";
  import { session } from "../lib/state.svelte";

  type Side = { interface: string; zone: string | null };
  type Nat = { rule: string; address: string | null; port: number | null };
  interface Answer {
    action: string;
    reason: "same_zone" | "default" | "management" | "firewall" | { rule: string };
    from: Side;
    to: Side;
    destination_nat: Nat | null;
    source_nat: Nat | null;
  }
  let form = $state({ source: "", destination: "", protocol: "tcp", port: "443", app: "", host: "", candidate: "false" });
  let answer = $state.raw<Answer | null>(null);
  let error = $state("");

  async function test(e: SubmitEvent) {
    e.preventDefault();
    [answer, error] = [null, ""];
    const { port, ...rest } = form;
    const q = new URLSearchParams(rest);
    if (form.protocol !== "icmp") q.set("port", String(port));
    try {
      answer = (await call<Answer>("GET", `policy-test?${q}`)).data;
    } catch (x) {
      error = errorText(x);
    }
  }
  const why = (r: Answer["reason"]) =>
    typeof r === "object"
      ? `Rule “${r.rule}”`
      : {
          same_zone: "Both are in the same zone",
          default: "No rule matches, so the default applies",
          management: "An interface without a zone forwards nothing",
          firewall: "The destination is the firewall itself. “Reachable here” of the interface decides",
        }[r];
  const side = (s: Side) => (s.zone ? `${s.zone} (${s.interface})` : s.interface);
  const nat = (n: Nat | null) => (n ? `${n.address ?? "address of the interface"}${n.port ? `:${n.port}` : ""}, by “${n.rule}”` : "unchanged");
</script>

<div class="bar">
  <h1>Policy test</h1>
  <span class="dim">What would happen to a new session. Nothing is sent.</span>
</div>
<form class="filters" onsubmit={test}>
  <label>Source <input required bind:value={form.source} placeholder="10.0.0.5" /></label>
  <label>Destination <input required bind:value={form.destination} placeholder="192.0.2.1" /></label>
  <label>Protocol <select bind:value={form.protocol}><option>tcp</option><option>udp</option><option>icmp</option></select></label>
  {#if form.protocol !== "icmp"}<label>Port <input type="number" min="1" max="65535" required bind:value={form.port} /></label>{/if}
  <label>Host name <input bind:value={form.host} placeholder="www.example.com" /></label>
  <label>Application
    <select bind:value={form.app}><option value="">by host name</option>{#each session.catalog.apps as a (a.id)}<option value={a.id}>{a.name}</option>{/each}</select>
  </label>
  <label>Rules <select bind:value={form.candidate}><option value="false">Running</option><option value="true">Candidate</option></select></label>
  <button class="primary">Test</button>
</form>
<p class="dim">Use the addresses the client uses, before any NAT. Routes are always the current ones, also for the candidate. Host name or application are only needed when a rule asks for them.</p>
<div role="status">
  {#if error}<p class="error">{error}</p>{/if}
  {#if answer}
    <div class="scroll">
      <table class="facts">
        <tbody>
          <tr><th>Result</th><td class={answer.action}>{answer.action}</td></tr>
          <tr><th>Because</th><td>{why(answer.reason)}</td></tr>
          <tr><th>From</th><td>{side(answer.from)}</td></tr>
          <tr><th>To</th><td>{answer.to.interface === "lo" ? "this firewall" : side(answer.to)}</td></tr>
          <tr><th>New source</th><td>{nat(answer.source_nat)}</td></tr>
          <tr><th>New destination</th><td>{nat(answer.destination_nat)}</td></tr>
        </tbody>
      </table>
    </div>
  {/if}
</div>
