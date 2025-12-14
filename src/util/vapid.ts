type VapidEnv = {
  VAPID_PUBLIC_KEY: string;  // base64url
  VAPID_PRIVATE_KEY: string; // base64url (32 bytes)
};

function b64urlToBytes(b64url: string): Uint8Array {
  const pad = "=".repeat((4 - (b64url.length % 4)) % 4);
  const b64 = (b64url + pad).replace(/-/g, "+").replace(/_/g, "/");
  const raw = atob(b64);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

function bytesToB64url(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function vapidKeysToJwk(env: VapidEnv) {
  const pub = b64urlToBytes(env.VAPID_PUBLIC_KEY);
  const priv = b64urlToBytes(env.VAPID_PRIVATE_KEY);

  // Public key should be 65 bytes: 0x04 + 32-byte X + 32-byte Y
  if (pub.length !== 65 || pub[0] !== 0x04) {
    throw new Error("VAPID_PUBLIC_KEY must be uncompressed P-256 key (65 bytes, starts with 0x04)");
  }
  if (priv.length !== 32) {
    throw new Error("VAPID_PRIVATE_KEY must be 32 bytes (base64url encoded)");
  }

  const x = pub.slice(1, 33);
  const y = pub.slice(33, 65);

  return {
    kty: "EC",
    crv: "P-256",
    x: bytesToB64url(x),
    y: bytesToB64url(y),
    d: bytesToB64url(priv),
    ext: true,
  } as JsonWebKey;
}

// Cache the CryptoKey so we import only once per Worker isolate
let cachedVapidSignKey: CryptoKey | null = null;

export async function getVapidSigningKey(env: VapidEnv): Promise<CryptoKey> {
  if (cachedVapidSignKey) return cachedVapidSignKey;

  const jwk = vapidKeysToJwk(env);
  cachedVapidSignKey = await crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"]
  );
  return cachedVapidSignKey;
}
