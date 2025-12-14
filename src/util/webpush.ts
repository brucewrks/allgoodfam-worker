import { getVapidSigningKey } from "./vapid";

type Env = {
  VAPID_SUBJECT: string;     // e.g. "mailto:bruce@briine.com"
  VAPID_PUBLIC_KEY: string;  // base64url (same one browser uses)
  VAPID_PRIVATE_KEY: string; // base64url (private scalar)
};

function b64urlFromBytes(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function utf8(s: string) {
  return new TextEncoder().encode(s);
}

function getAudienceFromEndpoint(endpoint: string) {
  const url = new URL(endpoint);
  return `${url.protocol}//${url.host}`;
}

function ecdsaSigToJose(sig: Uint8Array, outLen = 64): Uint8Array {
  // If it's already JOSE raw (P-256 => 64 bytes), return as-is
  if (sig.length === outLen) return sig;

  // Otherwise assume DER and convert
  return derToJose(sig, outLen);
}

// Convert subtle.sign DER signature to JOSE (raw R||S)
function derToJose(der: Uint8Array, outLen: number): Uint8Array {
  let offset = 0;

  // SEQUENCE
  if (der[offset++] !== 0x30) throw new Error(`Invalid DER: expected seq (0x30), got 0x${der[0]?.toString(16)}`);
  if (offset >= der.length) throw new Error("Invalid DER: truncated");

  // Read sequence length (short or long form)
  let seqLen = der[offset++];
  if (seqLen & 0x80) {
    const n = seqLen & 0x7f;
    if (n === 0 || n > 2) throw new Error("Invalid DER: unsupported length");
    if (offset + n > der.length) throw new Error("Invalid DER: truncated length");

    seqLen = 0;
    for (let i = 0; i < n; i++) seqLen = (seqLen << 8) | der[offset++];
  }

  // INTEGER r
  if (der[offset++] !== 0x02) throw new Error("Invalid DER: expected int for r");
  const rLen = der[offset++];
  if (offset + rLen > der.length) throw new Error("Invalid DER: r truncated");
  let r = der.slice(offset, offset + rLen);
  offset += rLen;

  // INTEGER s
  if (der[offset++] !== 0x02) throw new Error("Invalid DER: expected int for s");
  const sLen = der[offset++];
  if (offset + sLen > der.length) throw new Error("Invalid DER: s truncated");
  let s = der.slice(offset, offset + sLen);

  // Strip leading 0 if present (sign bit)
  if (r.length > 0 && r[0] === 0x00) r = r.slice(1);
  if (s.length > 0 && s[0] === 0x00) s = s.slice(1);

  const half = outLen / 2;
  const out = new Uint8Array(outLen);

  // Left-pad each to half length
  out.set(r.slice(Math.max(0, r.length - half)), half - Math.min(half, r.length));
  out.set(s.slice(Math.max(0, s.length - half)), outLen - Math.min(half, s.length));

  return out;
}

async function signVapidJwt(env: Env, audience: string): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const header = { typ: "JWT", alg: "ES256" };
  const payload = {
    aud: audience,
    exp: now + 12 * 60 * 60,
    sub: env.VAPID_SUBJECT,
  };

  const enc = (obj: any) => b64urlFromBytes(utf8(JSON.stringify(obj)));
  const toSign = `${enc(header)}.${enc(payload)}`;

  const key = await getVapidSigningKey(env);
  const sigBuf = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, utf8(toSign));
  const sig = new Uint8Array(sigBuf);
  const sigJose = ecdsaSigToJose(sig, 64);

  return `${toSign}.${b64urlFromBytes(sigJose)}`;
}

export async function sendEmptyPush(env: Env, endpoint: string) {
  const aud = getAudienceFromEndpoint(endpoint);
  const jwt = await signVapidJwt(env, aud);

  const res = await fetch(endpoint, {
    method: "POST",
    headers: {
      TTL: "60",
      Urgency: "high",
      Authorization: `vapid t=${jwt}, k=${env.VAPID_PUBLIC_KEY}`,
      "Crypto-Key": `p256ecdsa=${env.VAPID_PUBLIC_KEY}`,
    },
    body: null,
  });

  return res;
}
