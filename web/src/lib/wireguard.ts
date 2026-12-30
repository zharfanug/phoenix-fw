const base64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));

/** A new key pair. The private key never leaves this browser. */
export async function newKeys(): Promise<{ secret: string; open: string }> {
  try {
    const pair = (await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"])) as CryptoKeyPair;
    const [secret, open] = await Promise.all([crypto.subtle.exportKey("pkcs8", pair.privateKey), crypto.subtle.exportKey("raw", pair.publicKey)]);
    // The key is at the end of the PKCS #8 structure.
    return { secret: base64(new Uint8Array(secret).slice(-32)), open: base64(new Uint8Array(open)) };
  } catch {
    throw new Error("This browser cannot create VPN keys. Use a current version of Firefox, Chrome, Edge or Safari.");
  }
}

export interface Server {
  public_key: string;
  endpoint: string | null;
  mtu: number | null;
  networks: string[];
  dns: string[];
}

export const settings = (s: Server, address: string, secret: string) =>
  [
    "[Interface]",
    `PrivateKey = ${secret}`,
    `Address = ${address}/32`,
    ...(s.dns.length ? [`DNS = ${s.dns.join(", ")}`] : []),
    ...(s.mtu ? [`MTU = ${s.mtu}`] : []),
    "",
    "[Peer]",
    `PublicKey = ${s.public_key}`,
    `Endpoint = ${s.endpoint}`,
    `AllowedIPs = ${s.networks.length ? s.networks.join(", ") : "0.0.0.0/0"}`,
    "PersistentKeepalive = 25",
    "",
  ].join("\n");
