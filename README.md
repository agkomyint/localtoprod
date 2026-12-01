# localtoprod

Control your computer from any browser: a terminal, files, and the live screen
with mouse and keyboard, end-to-end encrypted.

Run a small agent on the computer, open the pairing link in a browser (or scan
the QR code with your phone), and you're in. After pairing, browser and
computer usually talk **directly over WebRTC**. The relay only passes encrypted
bytes it can't read.

## Features

- **Terminal**: a real shell (PowerShell / bash) with full TTY support, colours,
  Ctrl+C, resize, and reattach after a page reload.
- **Files**: browse, upload and download, with parallel chunked transfers.
- **Screen**: live view of the remote desktop with mouse and keyboard control
  (Windows). H.264 video decoded by the browser (WebCodecs), with JPEG tiles as
  a fallback. The stream adapts to the link.
- **Direct peer-to-peer**: WebRTC data channels, with automatic fallback to the
  relay when a direct link isn't possible.
- **End-to-end encrypted**: AES-256-GCM with keys derived from a pairing secret
  that never leaves your devices.
- **Desktop app**: a small window with Start/Stop, a QR code, and an activity log.
- **One-click updates**: the app checks GitHub for new versions and installs them
  with **Update now** (or `localtoprod --update` on a server). Updates are signed
  with an Ed25519 key and the agent refuses anything that doesn't verify.

## How it works

```
browser ──(AES-GCM over HTTPS)──▶ relay (Bun + Hono + Redis) ◀── agent (Rust)
   └──────────────── WebRTC data channel (direct, DTLS) ───────────────┘
```

- The pairing link is `https://<relay>/#k=<secret>`. Browsers never send the
  part after `#` to a server.
- HKDF on the secret gives an **auth token** (the relay only sees a hash of it
  as the channel id) and an **AES-GCM key**. Every message is sealed with a
  direction-bound AAD, so messages can't be replayed in the other direction.
- The WebRTC offer and answer travel through the encrypted relay, so the direct
  link is authenticated by the same secret.

**Security note:** anyone with your pairing link has full control of the
computer. Treat it like a password. Press **Stop** in the agent window to
disconnect everyone.

## Repository layout

| Path | What |
|---|---|
| `agent/` | Rust agent: relay client, WebRTC, PTY, files, screen capture and input, egui window |
| `web/src/index.ts` | Relay: `/api/send`, `/api/recv` (long-poll), `/api/status` |
| `web/public/` | Browser app (vanilla JS + xterm.js), no build step |
| `SELF_HOSTING.md` | Run the relay on your own server instead of Vercel |
| `scripts/sign_release.py` | Signs releases for the built-in updater (key stays offline) |
| `SCALING.md` | Notes on scaling, multi-computer control, file transfer and streaming |

## Quick start

### Use the hosted relay
1. Download `localtoprod-windows-x64.exe` from
   [Releases](https://github.com/agkomyint/localtoprod/releases) and check its
   SHA-256.
2. Run it and click **Open in browser**.

### Build the agent
```bash
cd agent
cargo build --release      # target/release/localtoprod(.exe)
./target/release/localtoprod --url https://your-relay.example.com
```
Requires a recent stable Rust (`rustup update`). Screen sharing is Windows-only for now. The terminal and
files work on Windows, macOS and Linux.

### Publish a release (maintainers)
```bash
python scripts/sign_release.py sign agent/target/release/localtoprod.exe 0.3.0 "notes"
gh release create v0.3.0 localtoprod-windows-x64.exe latest.json   # agent reads releases/latest/download/latest.json
```
The exe asset must be named `localtoprod-windows-x64.exe`. Forks must generate
their own key (`sign_release.py keygen`) and put its public key in `agent/src/update.rs`.

### Run the relay locally
```bash
cd web
bun install
REDIS_URL=redis://localhost:6379 bun run dev
```
See [SELF_HOSTING.md](SELF_HOSTING.md) for a production setup (Caddy/nginx,
systemd, timeouts).

## Roadmap

- ~~H.264 video for the screen~~ (done in v0.2.0)
- Windows service mode (lock screen, UAC prompts)
- Multi-monitor and clipboard sync
- One browser, many computers (keyring + sidebar)
- macOS/Linux screen capture
- TURN support for strict NATs

## License

**Source-available, non-commercial.** This project uses the
[PolyForm Noncommercial License 1.0.0](LICENSE).

- ✅ Free for personal, hobby, learning, research, and non-profit use.
  You can read, modify and share it under the same terms.
- ❌ **Commercial use needs permission.** That covers selling it, offering it as
  a paid or hosted service, bundling it in a commercial product, or using it in
  a for-profit business. It needs a separate commercial license, which may
  include royalties. Open an issue titled **"Commercial license"** to ask.

Third-party code keeps its own license. For example,
[xterm.js](https://github.com/xtermjs/xterm.js) in `web/public/vendor/` is MIT.
