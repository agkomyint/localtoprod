# Scaling localtoprod: many computers, big files, streaming

**Short answer:** yes, controlling many computers from one browser works with
this design. The relay already handles each computer as its own encrypted
channel, so most of the work is in the **browser** (a list of keys and a
multi-machine UI), not the server. The limits that matter are:

1. **Browser connections**: one waiting request per computer.
2. **Relay to Redis connections**: one per waiting request today.
3. **Bandwidth**: only for traffic that can't go peer-to-peer.

This doc shows what exists today, where each limit bites and what to change, in
order. Numbers are estimates from the code, not load tests.

---

## 1. How it works today

```
            ┌────────────── relay (Bun + Redis) ──────────────┐
browser ───▶│ /api/send  /api/recv (25 s long-poll) /api/status │◀─── agent (one computer)
            └──────────────────────────────────────────────────┘
   │                                                                ▲
   └────────── WebRTC data channel (direct, after pairing) ─────────┘
```

| Piece | Today |
|---|---|
| Pairing | 1 link = 1 computer. The browser keeps **one** secret in `localStorage` (`lpr.secret`). |
| Channel | `ch = SHA-256(HKDF(secret, "relay-auth"))[0..16]`. Each computer has its own channel. |
| Terminal | ConPTY on the agent. Output goes out in 16 KB chunks, base64 in JSON (`pty.rs`). |
| Files | Chunked `read`/`write` RPCs. 40 KB × 8 in flight on the direct link, 512 KB × 3 via the relay (`app.js` `chunkPlan`). |
| Download | All chunks are collected **in memory**, then saved as one Blob. |
| Relay limits | 3.5 MB per response, 200 msgs per response, queue of 2000 msgs, kept 120 s. |

---

## 2. Controlling many computers from one browser

### 2.1 What has to change (browser only, no relay change)

1. **Keyring instead of one secret.** Store a list
   `[{ id, name, secret, addedAt }]`. Each entry derives its own `ch`, auth
   token and AES key exactly like today.
2. **One connection object per computer.** Wrap the current globals
   (`dc`, `ptyId`, pending RPCs, mailbox) in a `Machine` class and create one
   per key.
3. **UI:** a sidebar of computers with a status dot each (online, direct,
   offline), and tabs for terminal and files per machine.
4. **Pairing:** opening a `#k=` link **adds** a computer instead of replacing
   the current one.

The agent and the relay stay exactly the same. That's the main benefit of
per-channel E2E keys: the server doesn't know or care that one browser holds 50 keys.

### 2.2 Protect the keyring

One browser holding N keys can control N computers, so it's a high-value target.

- Encrypt the keyring with a **passphrase**: PBKDF2 (600k iterations) or
  Argon2 (WASM), then wrap with AES-GCM. Unlock once per session.
- **Revoke per machine:** "Reset link…" in that agent's window makes its old key
  useless. Remove the entry from the keyring too.
- Optional: **export/import** the keyring as an encrypted file so a second
  browser can use it.

### 2.3 Optional: easier enrolment than pasting N links

Pasting one link per computer is fine for about 10 machines. For more:

- **Enrolment code:** the browser generates a one-time code. On a new computer
  you run `localtoprod --enroll CODE`. Both sides meet on a channel derived from
  the code, the agent sends its secret (encrypted) and the browser adds it to
  the keyring. The relay still sees only ciphertext.
- **Pre-provisioned installs (IT style):** bake an owner public key into the
  build. Agents register with it and the owner approves each new device.

### 2.4 Running a command on many computers (fan-out)

- Run the same `exec` on a selected group, with a concurrency limit (e.g. 10 at
  a time).
- Show a results table: machine · exit code · time · output (expand to see all).
- Stream output per machine as it arrives; it already comes as `kind: "out"`
  messages.
- Long jobs: if the browser closes, the agent keeps running the process. Add a
  "jobs" list per agent so you can reattach.

---

## 3. Where the limits are (and fixes)

### 3.1 Browser: one long-poll per computer

Every online computer needs one waiting `/api/recv` request from the browser.

| Problem | Effect | Fix |
|---|---|---|
| HTTP/1.1 allows **6 connections per host** | Over 6 computers, polls queue behind each other and the UI freezes | Serve over **HTTP/2** (Caddy and Vercel do by default; many streams on one connection) |
| N polls for N computers | 50 computers = 50 open streams | **Multiplexed recv:** `POST /api/recv` with a list of `{ch, token}` and one wait for all of them |
| Polling at all | Latency, overhead | **WebSocket** `/api/ws`: one socket per browser, subscribe to many channels (needs a server that keeps sockets: self-hosted Bun, not Vercel functions) |

**Data channels:** after pairing, each computer also gets its own WebRTC peer
connection. Chrome copes with dozens to a few hundred. For a big fleet, connect
only to the computers you open, and use the relay for status of the rest.

### 3.2 Relay: one Redis connection per waiting request

`/api/recv` creates a new `RedisClient` for each poll (`web/src/index.ts:75`).

| Fleet size (browser + agent per computer) | What happens |
|---|---|
| ~400 | Hits the default 1024 open files, unless `LimitNOFILE` is raised |
| ~5,000 | Hits Redis `maxclients` 10,000 |
| 10,000+ | Needs the fixes below |

Fixes, cheapest first:

1. **Raise limits:** `LimitNOFILE=65535`, Redis `maxclients 50000`.
2. **Don't hold a Redis connection while waiting.** Use one shared Redis
   **pub/sub** subscriber per relay instance. `send` does `RPUSH` + `PUBLISH ch`.
   A waiting `recv` just awaits an in-memory promise woken by the subscriber,
   then `LPOP`s. Then 50,000 waiting requests cost 1 Redis connection, not
   50,000.
3. **Agents stop polling when idle:** once the direct link is open, poll less
   often (e.g. every 60 s) or move agents to a WebSocket too.
4. **More relay instances** behind the proxy. The relay keeps no state, so it
   scales sideways with a shared Redis.
5. **Redis Cluster**: keys are already per channel (`ch`), so they shard
   naturally.

### 3.3 Rough capacity by setup

| Setup | Connected computers (estimate) |
|---|---|
| Vercel + Upstash (today) | Limited by function concurrency and plan limits; every 25 s poll is billed function time |
| 1 VPS, current code, limits raised | ~5,000 |
| 1 VPS, pub/sub waiting (3.2 #2) | ~20,000–50,000 (then memory and CPU) |
| Several VPSs + Redis Cluster + WebSockets | 100,000+ |

Idle cost is tiny: one request per side every 25 s, which is ~0.08 req/s per
computer. **Bandwidth** is the real cost, and only for traffic that can't go
direct (next sections).

---

## 4. File upload and download

### 4.1 What's slow or fragile today

- **base64 in JSON** adds ~33% size and CPU on both ends.
- **Downloads are held in RAM** until done. A 4 GB file on a phone will crash
  the tab.
- **No resume.** If the connection drops at 90%, you start again.
- **No integrity check** of the whole file. Each chunk is authenticated by
  AES-GCM, but nothing checks that every chunk arrived.
- **Via relay**, every byte goes browser → relay → Redis → relay → agent. That's
  your bandwidth bill, and Redis holds up to 3.5 MB per poll in memory.

### 4.2 Improvements, in order

1. **Binary frames on the data channel.** Send `[header JSON | raw bytes]`
   encrypted with AES-GCM instead of base64 text. That's ~25% faster and less CPU.
2. **Backpressure.** Use `dc.bufferedAmount` and `bufferedamountlow` so the
   sender pauses when the channel is full. Then use bigger windows (e.g. 16 MB in
   flight) without dropping frames. Replace the fixed "8 in flight".
3. **Stream downloads to disk:** use `showSaveFilePicker()` (Chrome/Edge) and
   write each chunk as it arrives. Fall back to the in-memory Blob for small
   files and other browsers.
4. **Resume.** Track which chunk numbers are done (in `IndexedDB`). On
   reconnect, request only the missing ones. Uploads: the agent writes to
   `name.part` and renames it when complete.
5. **Integrity.** The agent sends the SHA-256 of the whole file at the end (or
   first, for downloads). The browser hashes as it goes and compares.
6. **Folders.** Zip on the fly on the agent (stream the zip, don't build it on
   disk), or walk the folder and send files one by one with a queue.

### 4.3 Big files when there's no direct link

When WebRTC can't connect (strict NAT or corporate network), files fall back to
the relay. Two better options:

- **TURN server (coturn):** WebRTC still works through your TURN server. Bytes
  stay end-to-end encrypted (DTLS), but you pay the TURN bandwidth.
- **Object storage hop (S3, R2, MinIO):** the sender encrypts the file with a
  fresh key and uploads it to a presigned URL. It then sends `{url, key, sha256}`
  over the normal encrypted channel, and the receiver downloads and decrypts.
  The relay never touches the bytes. Storage is cheap; R2 has no egress fees.
  Delete after download.

### 4.4 Computer to computer

To copy a file from computer A to computer B:

- **Simple:** browser downloads from A and uploads to B (doubles your traffic).
- **Better:** the browser tells A to send directly to B. A and B open their own
  WebRTC link (the browser passes the signalling between them) and the browser
  only shows progress. This needs an "agent ↔ agent" link type and A having B's
  key, granted by the browser for that one transfer.

---

## 5. Streaming

### 5.1 Terminal (today)

PTY output goes out in 16 KB chunks over the data channel (or the relay). This
scales fine. A terminal is a few KB/s even when busy. Possible tweaks:

- Merge small chunks every ~10 ms, so fewer messages are sent for chatty output.
- Cap the scrollback the agent replays on reconnect.

### 5.2 Live command output and logs

- `exec` already streams `out` messages. For **tail -f** style logs across many
  machines, add a `watch` op (file path or command) that streams until it is
  cancelled.
- The browser merges the streams into one view, with each line tagged by its
  machine, and offers filter and pause.
- Rate-limit on the agent (e.g. 256 KB/s per stream) so one noisy log can't
  starve the terminal.

### 5.3 Screen sharing / remote desktop (new feature)

This is a different kind of traffic, so it uses a different pipe:

| Part | How |
|---|---|
| Capture | Windows Desktop Duplication API (DXGI); Linux PipeWire; macOS ScreenCaptureKit |
| Encode | H.264 (hardware via Media Foundation, NVENC or QuickSync) or VP8/VP9 |
| Transport | **WebRTC video track** (not the data channel). The browser plays it in a `<video>` element with built-in jitter buffering and bitrate adaptation. |
| Input | Mouse and keyboard events over the existing data channel → `SendInput` on Windows |
| Fallback | **TURN required.** The HTTP relay can't carry video. |
| Bandwidth | ~1–3 Mbps for 1080p office use, 5–10 Mbps for video or fast motion, per viewer |

Rust building blocks: `webrtc-rs` (already used) supports video tracks, and
`windows-capture` or `scrap` handle capture. Encoding with `openh264` is the
simplest licence-friendly choice.

**Thumbnails for a fleet view:** instead of N live videos, have each agent send
a small JPEG every 5–10 s over the data channel. That's cheap even for 100
computers.

### 5.4 Audio, webcam, etc.

These use the same pattern as screen sharing: a WebRTC media track, TURN as
fallback, and the browser asking for permission. Skip unless needed.

---

## 6. Suggested order of work

| Phase | What | Why first |
|---|---|---|
| 1 | Keyring + `Machine` class + sidebar UI (§2.1, §2.2) | This is your main goal and needs no server change |
| 2 | Serve over HTTP/2 (self-host with Caddy, §3.1) | Over 6 computers the UI stalls without it |
| 3 | Fan-out exec + results table (§2.4) | The main reason to have many computers |
| 4 | Binary frames, backpressure, stream-to-disk, resume (§4.2) | Big files become reliable |
| 5 | Pub/sub waiting in the relay + multiplexed recv or WebSocket (§3.1, §3.2) | Needed past a few thousand computers |
| 6 | TURN server, plus an object storage hop for big files (§4.3) | Strict networks and big transfers |
| 7 | Screen thumbnails, then remote desktop (§5.3) | Biggest new build |

## 7. What stays the same at every scale

- **End-to-end encryption.** Each computer has its own key, the relay sees only
  ciphertext and channel IDs, and adding computers doesn't weaken that.
- **The relay is replaceable.** Its whole state lives in Redis and expires
  within 120 s.
- **A stolen browser keyring = all those computers.** Passphrase-protect it
  (§2.2), and keep "Reset link" one click away on each agent.
