# Self-hosting localtoprod (without Vercel)

The relay is a small Bun + Hono app plus Redis. Vercel only provides hosting,
HTTPS, the security headers and Upstash Redis. All of that can run on one cheap
Linux server.

```
browser ──HTTPS──▶ Caddy (TLS) ──▶ Bun relay (web/src/index.ts) ──▶ Redis
agent   ──HTTPS──▶      "                    "                     "
        (after pairing, browser ⇄ agent usually go direct over WebRTC)
```

The relay never sees keys or plaintext. Self-hosting changes **where** the
ciphertext passes through, not the security model.

---

## 1. What you need

| Thing | Why | Notes |
|---|---|---|
| Linux server (VPS) | runs the relay | 1 vCPU / 512 MB is plenty |
| A domain, e.g. `relay.example.com` | HTTPS certificate | point an A/AAAA record at the server |
| **HTTPS** | required: the browser's WebCrypto (`crypto.subtle`) only works on secure origins | Caddy gets Let's Encrypt certs automatically |
| Bun **≥ 1.2.9** | runtime; the relay uses Bun's built-in `RedisClient` | `curl -fsSL https://bun.sh/install \| bash` |
| Redis 6+ (or Valkey) | message queues + "agent online" flag | local install is fine, no persistence needed |
| Reverse proxy (Caddy or nginx) | TLS + long-poll friendly timeouts | must allow ≥ 60 s requests |

---

## 2. Code changes in `web/` (Vercel did these for you)

### a) Serve the static files in `public/`
Vercel served `public/` automatically. Add this to `web/src/index.ts`
**after** the `/api/*` routes and before `export default`:

```ts
import { serveStatic } from "hono/bun";

app.use("/*", serveStatic({ root: "./public" }));
```

### b) Security headers (from `vercel.json`)
Either set them in Caddy/nginx (section 3) or add a middleware:

```ts
app.use("*", async (c, next) => {
  await next();
  c.header("Referrer-Policy", "no-referrer");
  c.header("X-Frame-Options", "DENY");
  c.header("Content-Security-Policy",
    "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'");
});
```

### c) Raise Bun's idle timeout (important)
Bun closes idle connections after **10 s** by default. `/api/recv` long-polls
for up to 25 s, so polls would be cut off. Replace `export default app;` with:

```ts
export default {
  port: Number(process.env.PORT ?? 3000),
  fetch: app.fetch,
  idleTimeout: 60, // seconds; must exceed WAIT_SECONDS (25)
};
```

### d) Environment
The relay reads `REDIS_URL` (falls back to `KV_URL`, then `redis://localhost:6379`).

```
REDIS_URL=redis://:YOUR_REDIS_PASSWORD@127.0.0.1:6379
PORT=3000
```

Nice side effect: the "put messages back if the client disconnected" logic in
`/api/recv` actually works on Bun directly (Vercel never passed the abort
signal through).

---

## 3. Deploy

### Redis
```bash
sudo apt install redis-server
# /etc/redis/redis.conf
#   bind 127.0.0.1 ::1          # never expose 6379 to the internet
#   requirepass YOUR_REDIS_PASSWORD
#   maxclients 10000            # each waiting long-poll holds one connection
sudo systemctl restart redis-server
```

### The relay
```bash
cd /opt/localtoprod/web
bun install --production
bun run src/index.ts        # quick test: http://SERVER:3000
```

`/etc/systemd/system/localtoprod-relay.service`:
```ini
[Unit]
Description=localtoprod relay
After=network.target redis-server.service

[Service]
WorkingDirectory=/opt/localtoprod/web
EnvironmentFile=/opt/localtoprod/web/.env
ExecStart=/home/deploy/.bun/bin/bun run src/index.ts
Restart=always
User=deploy
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
```
```bash
sudo systemctl enable --now localtoprod-relay
```

### Caddy (recommended: automatic HTTPS)
`/etc/caddy/Caddyfile`:
```
relay.example.com {
    reverse_proxy 127.0.0.1:3000 {
        transport http {
            read_timeout 75s
        }
    }
    header {
        Referrer-Policy no-referrer
        X-Frame-Options DENY
        Content-Security-Policy "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"
        Strict-Transport-Security "max-age=31536000"
    }
}
```

### …or nginx
```nginx
location / {
    proxy_pass http://127.0.0.1:3000;
    proxy_http_version 1.1;
    proxy_read_timeout 75s;      # long-poll is 25 s; default 60 s is too tight with retries
    proxy_buffering off;
    client_max_body_size 8m;     # file chunks up to ~1 MB base64 + batches
    proxy_set_header Host $host;
}
```

---

## 4. Point the agent at your relay

The agent defaults to `https://localtoprod.vercel.app`.

- **One machine:** run it once with the flag. It's saved in `config.json`, so
  later runs remember it:
  ```
  localtoprod.exe --url https://relay.example.com
  ```
- **For everyone you give the .exe to:** change the default and rebuild:
  ```rust
  // agent/src/main.rs
  const DEFAULT_URL: &str = "https://relay.example.com";
  ```
  ```
  cd agent && cargo build --release
  ```
  Then copy `target/release/localtoprod.exe` to `web/public/download/` and
  update the SHA-256 in `web/public/index.html` and the `.sha256` file:
  `sha256sum web/public/download/localtoprod-windows-x64.exe`.

The pairing link the agent shows will now start with your domain. Old links
from the Vercel relay won't work on the new relay (different server), so open
the new link once in each browser.

---

## 5. Optional

- **Your own STUN/TURN.** The direct link uses Google and Cloudflare STUN
  servers (`STUN` in `web/public/app.js`, `urls` in `agent/src/p2p.rs`). To
  avoid third parties, or to get direct links through strict NATs, run
  [coturn](https://github.com/coturn/coturn) and list it in both places.
  Without TURN everything still works; it just falls back to the relay.
- **More instances.** The relay keeps no state of its own. Run several behind
  the proxy, all pointing at the same Redis.
- **Docker.** `oven/bun` image + `redis:7` in a compose file works the same way.
  Keep Redis on the internal network only.
- **Firewall.** Open only 80/443. Redis (6379) and Bun (3000) stay on localhost.

---

## 6. Check it works

```bash
# 1. Relay up, auth enforced (should print 401)
curl -s -o /dev/null -w "%{http_code}\n" \
  "https://relay.example.com/api/status?ch=00000000000000000000000000000000"

# 2. Page loads
curl -sI https://relay.example.com/index.html | head -1
```

To check that long-polls aren't cut off, watch the agent's activity log: if it
keeps flipping "offline → online"
every ~10 s, the idle timeout (section 2c) or proxy timeout is too short.

Then start the agent with `--url https://relay.example.com`, click
**Open in browser**, and confirm:
- the status turns green,
- the terminal opens,
- the header shows "direct · peer-to-peer" after a few seconds.

---

## What changes vs. Vercel (summary)

| Vercel gave you | Self-hosted replacement |
|---|---|
| HTTPS + domain | Caddy / nginx + Let's Encrypt |
| Static `public/` | `serveStatic` in Hono |
| Headers in `vercel.json` | Caddy `header` block or Hono middleware |
| Function runtime + timeouts | `bun run` under systemd, `idleTimeout: 60` |
| Upstash Redis | local Redis with a password, bound to localhost |
| 4.5 MB body limit | none (proxy limit you set) |
| `localtoprod.vercel.app` | your domain, via `--url` or `DEFAULT_URL` |
