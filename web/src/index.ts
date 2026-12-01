// Relay server: a dumb, zero-knowledge mailbox between the browser and the agent.
// It only ever sees an opaque channel id and AES-GCM ciphertext.
import { Hono } from "hono";
import { RedisClient } from "bun";

const REDIS_URL = process.env.REDIS_URL || process.env.KV_URL || "redis://localhost:6379";
const CH_RE = /^[0-9a-f]{32}$/;
// "agent", or a browser tab's own mailbox ("browser" kept for older clients).
const SIDE_RE = /^(agent|browser|b[0-9a-f]{16})$/;
const SIDES = { has: (s: string) => SIDE_RE.test(s) };
const QUEUE_TTL = 120; // seconds an undelivered message lives
const MAX_QUEUE = 2000;
const MAX_RESPONSE_BYTES = 3_500_000; // stay under Vercel's 4.5MB body limit
const WAIT_SECONDS = 25;

let shared: RedisClient | null = null;
const redis = () => (shared ??= new RedisClient(REDIS_URL));

const qkey = (ch: string, side: string) => `lpr:${ch}:to:${side}`;
const onlineKey = (ch: string) => `lpr:${ch}:agent-online`;

const app = new Hono();

// Every request must carry the relay token derived from the pairing secret.
// The channel id is SHA-256(token)[..16], so knowing a channel id (which shows
// up in URLs and logs) is not enough to read, inject, drain or probe it:
// you'd have to invert SHA-256.
const AUTH_RE = /^[A-Za-z0-9_-]{43}$/;
function authorized(token: string | undefined, ch: string): boolean {
  if (!token || !AUTH_RE.test(token)) return false;
  const raw = Buffer.from(token, "base64url");
  if (raw.length !== 32) return false;
  const digest = new Bun.CryptoHasher("sha256").update(raw).digest("hex").slice(0, 32);
  let diff = 0;
  for (let i = 0; i < 32; i++) diff |= digest.charCodeAt(i) ^ ch.charCodeAt(i);
  return diff === 0;
}
const deny = (c: any) => c.json({ error: "unauthorized" }, 401);

app.use("/api/*", async (c, next) => {
  await next();
  c.header("Cache-Control", "no-store");
});

// Push ciphertext messages into the other side's queue.
app.post("/api/send", async (c) => {
  const body = await c.req.json().catch(() => null);
  const ch = body?.ch, to = body?.to, msgs = body?.msgs;
  if (typeof ch !== "string" || !CH_RE.test(ch)) return c.json({ error: "bad channel" }, 400);
  if (!authorized(c.req.header("x-lpr-auth"), ch)) return deny(c);
  if (!SIDES.has(to)) return c.json({ error: "bad side" }, 400);
  if (!Array.isArray(msgs) || msgs.length === 0 || msgs.length > 500 || msgs.some((m) => typeof m !== "string"))
    return c.json({ error: "bad msgs" }, 400);

  const r = redis();
  const key = qkey(ch, to);
  await r.send("RPUSH", [key, ...msgs]);
  await r.send("LTRIM", [key, String(-MAX_QUEUE), "-1"]);
  await r.send("EXPIRE", [key, String(QUEUE_TTL)]);
  return c.json({ ok: true });
});

// Long-poll for messages addressed to `side`.
app.get("/api/recv", async (c) => {
  const ch = c.req.query("ch") ?? "", side = c.req.query("side") ?? "";
  if (!CH_RE.test(ch)) return c.json({ error: "bad channel" }, 400);
  if (!authorized(c.req.header("x-lpr-auth"), ch)) return deny(c);
  if (!SIDES.has(side)) return c.json({ error: "bad side" }, 400);
  const wait = Math.min(Math.max(Number(c.req.query("wait") ?? WAIT_SECONDS) || 0, 0), WAIT_SECONDS);

  const key = qkey(ch, side);
  if (side === "agent") await redis().send("SET", [onlineKey(ch), "1", "EX", String(WAIT_SECONDS + 20)]);

  // Blocking commands need their own connection.
  const blocking = new RedisClient(REDIS_URL);
  const msgs: string[] = [];
  try {
    const first = (await blocking.send("BLPOP", [key, String(wait || 1)])) as [string, string] | null;
    if (first) {
      msgs.push(first[1]);
      let bytes = first[1].length;
      while (bytes < MAX_RESPONSE_BYTES && msgs.length < 200) {
        const next = (await blocking.send("LPOP", [key])) as string | null;
        if (next == null) break;
        msgs.push(next);
        bytes += next.length;
      }
    }
  } finally {
    blocking.close();
  }
  // Client went away while we waited (page reload, closed tab): put the
  // messages back at the head of the queue so the next poll gets them.
  if (msgs.length && c.req.raw.signal.aborted) {
    await redis().send("LPUSH", [key, ...msgs.reverse()]);
    return new Response(null, { status: 499 });
  }
  return c.json({ msgs });
});

app.get("/api/status", async (c) => {
  const ch = c.req.query("ch") ?? "";
  if (!CH_RE.test(ch)) return c.json({ error: "bad channel" }, 400);
  if (!authorized(c.req.header("x-lpr-auth"), ch)) return deny(c);
  const online = (await redis().send("EXISTS", [onlineKey(ch)])) === 1;
  return c.json({ online });
});

// Static files live in public/; the function owns "/", so send it to the page.
// Browsers carry the #k=... fragment across the redirect.
app.get("/", (c) => c.redirect("/index.html", 302));

export default app;
