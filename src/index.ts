import { Hono } from 'hono';

import { sendEmptyPush } from './util/webpush';

type Env = {
  DB: D1Database;

  // vars
  APP_ORIGIN: string;
  SESSION_TTL_DAYS: string;

  // secrets
  TWILIO_ACCOUNT_SID: string;
  TWILIO_AUTH_TOKEN: string;
  TWILIO_VERIFY_SERVICE_SID: string;

  // push (later)
  VAPID_SUBJECT: string;
  VAPID_PUBLIC_KEY: string;
  VAPID_PRIVATE_KEY: string;
};

type Variables = {
  userId: string;
}

const app = new Hono<{ Bindings: Env; Variables: Variables }>();

/* -------------------------- small utilities -------------------------- */

function json(c: any, status: number, body: unknown) {
  return c.json(body, status);
}

function nowIso() {
  return new Date().toISOString();
}

function b64url(bytes: ArrayBuffer | Uint8Array): string {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = '';
  for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

async function sha256Hex(input: string): Promise<string> {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
  const u8 = new Uint8Array(buf);
  let hex = '';
  for (const b of u8) hex += b.toString(16).padStart(2, '0');
  return hex;
}

function getNyDateString(d = new Date()): string {
  // YYYY-MM-DD in America/New_York
  const parts = new Intl.DateTimeFormat('en-CA', {
    timeZone: 'America/New_York',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  }).formatToParts(d);

  const y = parts.find(p => p.type === 'year')!.value;
  const m = parts.find(p => p.type === 'month')!.value;
  const day = parts.find(p => p.type === 'day')!.value;
  return `${y}-${m}-${day}`;
}

function getNyTimeParts(d = new Date()): { hour: number; minute: number } {
  const parts = new Intl.DateTimeFormat('en-US', {
    timeZone: 'America/New_York',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  }).formatToParts(d);
  const hour = Number(parts.find(p => p.type === 'hour')!.value);
  const minute = Number(parts.find(p => p.type === 'minute')!.value);
  return { hour, minute };
}

function normalizePhone(input: string): string {
  // MVP: require E.164 coming from client
  const s = input.trim();
  if (!s.startsWith('+') || s.length < 10) throw new Error('Phone must be E.164, e.g. +15551234567');
  return s;
}

/* -------------------------- CORS for your app -------------------------- */

app.use('*', async (c, next) => {
  const origin = c.req.header('Origin');
  const allowed = c.env.APP_ORIGIN;

  console.log('origin', origin);

  if (origin /* && origin === allowed */) {
    c.header('Access-Control-Allow-Origin', origin);
    c.header('Vary', 'Origin');
    c.header('Access-Control-Allow-Credentials', 'true');
    c.header('Access-Control-Allow-Headers', 'Content-Type, Authorization');
    c.header('Access-Control-Allow-Methods', 'GET,POST,PUT,PATCH,DELETE,OPTIONS');
  }

  if (c.req.method === 'OPTIONS') return c.text('');
  await next();
});

/* -------------------------- Twilio Verify helpers -------------------------- */

function twilioAuthHeader(accountSid: string, authToken: string) {
  const basic = btoa(`${accountSid}:${authToken}`);
  return `Basic ${basic}`;
}

async function twilioStartVerify(env: Env, phone: string) {
  const url = `https://verify.twilio.com/v2/Services/${env.TWILIO_VERIFY_SERVICE_SID}/Verifications`;
  const body = new URLSearchParams({ To: phone, Channel: 'sms' });

  const res = await fetch(url, {
    method: 'POST',
    headers: {
      Authorization: twilioAuthHeader(env.TWILIO_ACCOUNT_SID, env.TWILIO_AUTH_TOKEN),
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body,
  });

  if (!res.ok) {
    const text = await res.text();
    throw new Error(`Twilio start verify failed: ${res.status} ${text}`);
  }
}

async function twilioCheckVerify(env: Env, phone: string, code: string): Promise<boolean> {
  const url = `https://verify.twilio.com/v2/Services/${env.TWILIO_VERIFY_SERVICE_SID}/VerificationCheck`;
  const body = new URLSearchParams({ To: phone, Code: code });

  const res = await fetch(url, {
    method: 'POST',
    headers: {
      Authorization: twilioAuthHeader(env.TWILIO_ACCOUNT_SID, env.TWILIO_AUTH_TOKEN),
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body,
  });

  if (!res.ok) return false;
  const data = await res.json<any>();
  return data.status === 'approved';
}

/* -------------------------- Sessions + auth middleware -------------------------- */

async function createSession(env: Env, userId: string): Promise<string> {
  const token = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const tokenHash = await sha256Hex(token);
  const createdAt = nowIso();

  const ttlDays = Number(env.SESSION_TTL_DAYS || '30');
  const expires = new Date(Date.now() + ttlDays * 24 * 60 * 60 * 1000).toISOString();

  await env.DB.prepare(
    `INSERT INTO sessions (token_hash, user_id, expires_at, created_at)
     VALUES (?, ?, ?, ?)`
  ).bind(tokenHash, userId, expires, createdAt).run();

  return token;
}

async function requireUser(c: any, next: any) {
  const auth = c.req.header('Authorization') || '';
  const m = auth.match(/^Bearer\s+(.+)$/);
  if (!m) return json(c, 401, { ok: false, error: 'Missing bearer token' });

  const token = m[1];
  const tokenHash = await sha256Hex(token);

  const row = await c.env.DB
    .prepare('SELECT user_id, expires_at FROM sessions WHERE token_hash = ?')
    .bind(tokenHash)
    .first();

  if (!row) return json(c, 401, { ok: false, error: 'Invalid session' });
  if (Date.parse(row.expires_at) < Date.now()) return json(c, 401, { ok: false, error: 'Session expired' });

  c.set('userId', row.user_id);
  await next();
}

/* -------------------------- Auth routes -------------------------- */

app.post('/auth/start', async (c) => {
  try {
    const { phone } = await c.req.json<{ phone: string }>();
    const p = normalizePhone(phone);
    await twilioStartVerify(c.env, p);
    return c.json({ ok: true });
  } catch (e: any) {
    return json(c, 400, { ok: false, error: e.message || 'Failed' });
  }
});

app.post('/auth/verify', async (c) => {
  try {
    const { phone, code, displayName } = await c.req.json<{ phone: string; code: string; displayName?: string }>();
    const p = normalizePhone(phone);
    const ok = await twilioCheckVerify(c.env, p, String(code || '').trim());
    if (!ok) return json(c, 401, { ok: false, error: 'Invalid code' });

    // Upsert user
    const existing = await c.env.DB.prepare(
      `SELECT id, display_name FROM users WHERE phone = ?`
    ).bind(p).first<{ id: string; display_name: string }>();

    const now = nowIso();
    let userId = existing?.id;

    if (!userId) {
      userId = crypto.randomUUID();
      const name = (displayName?.trim() || 'Friend').slice(0, 64);

      await c.env.DB.prepare(
        `INSERT INTO users (id, phone, display_name, created_at) VALUES (?, ?, ?, ?)`
      ).bind(userId, p, name, now).run();
    } else if (displayName && displayName.trim() && displayName.trim() !== existing!.display_name) {
      await c.env.DB.prepare(
        `UPDATE users SET display_name = ? WHERE id = ?`
      ).bind(displayName.trim().slice(0, 64), userId).run();
    }

    const token = await createSession(c.env, userId!);
    return c.json({ ok: true, token, userId });
  } catch (e: any) {
    return json(c, 400, { ok: false, error: e.message || 'Failed' });
  }
});

/* -------------------------- Groups + invites -------------------------- */

app.post('/groups', requireUser, async (c) => {
  const userId = c.get('userId') as string;
  const { name } = await c.req.json<{ name: string }>();
  const groupName = (name || 'My Group').trim().slice(0, 64);

  const groupId = crypto.randomUUID();
  const now = nowIso();

  await c.env.DB.batch([
    c.env.DB.prepare(
      `INSERT INTO groups (id, name, owner_user_id, created_at) VALUES (?, ?, ?, ?)`
    ).bind(groupId, groupName, userId, now),
    c.env.DB.prepare(
      `INSERT INTO group_members (group_id, user_id, role, created_at) VALUES (?, ?, 'owner', ?)`
    ).bind(groupId, userId, now),
  ]);

  return c.json({ ok: true, groupId });
});

app.post('/groups/:id/invite', requireUser, async (c) => {
  const inviterId = c.get('userId') as string;
  const groupId = c.req.param('id');
  const { phone, displayName } = await c.req.json<{ phone: string; displayName?: string }>();
  const p = normalizePhone(phone);

  // Ensure inviter is owner/member (MVP: owner-only invites)
  const roleRow = await c.env.DB.prepare(
    `SELECT role FROM group_members WHERE group_id = ? AND user_id = ?`
  ).bind(groupId, inviterId).first<{ role: string }>();

  if (!roleRow || roleRow.role !== 'owner') return json(c, 403, { ok: false, error: 'Not allowed' });

  const now = nowIso();

  // Upsert invited user
  let invited = await c.env.DB.prepare(
    `SELECT id FROM users WHERE phone = ?`
  ).bind(p).first<{ id: string }>();

  let invitedId = invited?.id;
  if (!invitedId) {
    invitedId = crypto.randomUUID();
    const name = (displayName?.trim() || p).slice(0, 64);
    await c.env.DB.prepare(
      `INSERT INTO users (id, phone, display_name, invited_by_user_id, created_at)
       VALUES (?, ?, ?, ?, ?)`
    ).bind(invitedId, p, name, inviterId, now).run();
  }

  await c.env.DB.prepare(
    `INSERT OR IGNORE INTO group_members (group_id, user_id, role, created_at)
     VALUES (?, ?, 'member', ?)`
  ).bind(groupId, invitedId, now).run();

  return c.json({ ok: true, invitedUserId: invitedId });
});

/* -------------------------- Push subscribe storage -------------------------- */

app.post('/push/subscribe', requireUser, async (c) => {
  const userId = c.get('userId') as string;
  const sub = await c.req.json<{
    endpoint: string;
    keys?: { p256dh?: string; auth?: string };
  }>();

  if (!sub?.endpoint) return json(c, 400, { ok: false, error: 'Missing endpoint' });

  const now = nowIso();
  const id = crypto.randomUUID();

  await c.env.DB.prepare(
    `INSERT INTO push_subscriptions (id, user_id, endpoint, p256dh, auth, user_agent, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(user_id, endpoint) DO UPDATE SET
       p256dh=excluded.p256dh,
       auth=excluded.auth,
       user_agent=excluded.user_agent,
       updated_at=excluded.updated_at`
  )
    .bind(
      id,
      userId,
      sub.endpoint,
      sub.keys?.p256dh ?? null,
      sub.keys?.auth ?? null,
      c.req.header('User-Agent') ?? null,
      now,
      now
    )
    .run();

  return c.json({ ok: true });
});

/* -------------------------- Check-in + push broadcast (stub) -------------------------- */

// For now we just record the checkin. Next step we’ll wire sendEmptyPush + VAPID.
app.post('/groups/:id/checkin', requireUser, async (c) => {
  const userId = c.get('userId') as string;
  const groupId = c.req.param('id');

  // Ensure membership
  const member = await c.env.DB.prepare(
    `SELECT 1 as ok FROM group_members WHERE group_id = ? AND user_id = ?`
  ).bind(groupId, userId).first<{ ok: number }>();
  if (!member) return json(c, 403, { ok: false, error: 'Not a member' });

  const date = getNyDateString();
  const id = crypto.randomUUID();
  const now = nowIso();

  await c.env.DB.prepare(
    `INSERT INTO checkins (id, group_id, user_id, date, created_at)
     VALUES (?, ?, ?, ?, ?)
     ON CONFLICT(group_id, user_id, date) DO NOTHING`
  ).bind(id, groupId, userId, date, now).run();

  // Next step: broadcast push 'DISPLAY_NAME checked in'
  return c.json({ ok: true, date });
});

app.post('/push/test', requireUser, async (c) => {
  const userId = c.get('userId');

  const subs = await c.env.DB.prepare(
    `SELECT id, endpoint FROM push_subscriptions WHERE user_id = ?`
  ).bind(userId).all<{ id: string; endpoint: string }>();

  if (!subs.results.length) {
    return c.json({ ok: false, error: 'No push subscriptions for this user yet' }, 400);
  }

  const results: Array<{ id: string; status: number }> = [];

  for (const s of subs.results) {
    const res = await sendEmptyPush(c.env, s.endpoint);

    // If the subscription is dead, remove it
    if (res.status === 404 || res.status === 410) {
      await c.env.DB.prepare(`DELETE FROM push_subscriptions WHERE id = ?`).bind(s.id).run();
    }

    results.push({ id: s.id, status: res.status });
  }

  return c.json({ ok: true, results });
});

app.get('/health', (c) => c.json({ ok: true }));

export default app;

/* -------------------------- Cron hook (next step) -------------------------- */

export async function scheduled(event: ScheduledEvent, env: Env, ctx: ExecutionContext) {
  // Next step: every 15 min:
  // - if NY time is 20:00-20:14
  // - find groups, compute missing members, insert missed_alerts, broadcast push
  const { hour } = getNyTimeParts(new Date());
  if (hour !== 20) return;
  // We'll fill this in after push send is wired.
}
