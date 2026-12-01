// Browser side of localtoprod.
//
// Transport: a direct WebRTC data channel to the agent when possible (fast,
// DTLS-encrypted, peer-to-peer), falling back to the Vercel relay. Relay
// payloads are end-to-end encrypted with AES-256-GCM using a key derived
// (HKDF-SHA256) from the pairing secret, which never leaves this browser. The
// WebRTC offer/answer goes over that encrypted relay, which authenticates the
// peer-to-peer link too.

const $ = (id) => document.getElementById(id);
const enc = new TextEncoder();
const dec = new TextDecoder();
const STORE = "lpr.secret";
const DC_MAX = 60000; // largest JSON message sent over the data channel
const STUN = ["stun:stun.l.google.com:19302", "stun:stun.cloudflare.com:3478"];

// ---------- encoding helpers ----------
function bytesToB64(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s); // standard alphabet, padded
}
function b64ToBytes(str) {
  const s = atob(str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4));
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}
const toB64url = (bytes) => bytesToB64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const hex = (bytes) => [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
const randHex = (n) => hex(crypto.getRandomValues(new Uint8Array(n)));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------- crypto ----------
async function deriveSession(secretB64) {
  const ikm = await crypto.subtle.importKey("raw", b64ToBytes(secretB64), "HKDF", false, ["deriveBits"]);
  const salt = enc.encode("localtoprod/v1");
  const bits = (info, len) =>
    crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info: enc.encode(info) }, ikm, len * 8);
  // The relay token proves we hold the secret; the channel id is its hash,
  // so knowing the channel id alone gives no access to it.
  const auth = new Uint8Array(await bits("relay-auth", 32));
  const ch = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", auth)).subarray(0, 16));
  const key = await crypto.subtle.importKey("raw", await bits("aes-key", 32), "AES-GCM", false, ["encrypt", "decrypt"]);
  return { ch, key, headers: { "x-lpr-auth": toB64url(auth) } };
}

async function seal(sess, obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const pt = enc.encode(JSON.stringify({ t: Date.now(), n: randHex(12), ...obj }));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(`${sess.ch}:to-agent`) }, sess.key, pt),
  );
  const out = new Uint8Array(12 + ct.length);
  out.set(iv);
  out.set(ct, 12);
  return toB64url(out);
}

async function open(sess, wire) {
  const raw = b64ToBytes(wire);
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: raw.subarray(0, 12), additionalData: enc.encode(`${sess.ch}:to-browser`) },
    sess.key,
    raw.subarray(12),
  );
  return JSON.parse(dec.decode(pt));
}

// ---------- transport ----------
let sess = null;
let dc = null; // open RTCDataChannel, when direct
let pc = null;
let agentOnline = false;
const mailbox = "b" + randHex(8); // this tab's own relay inbox
const pending = new Map(); // id -> {resolve, reject, timer}
const seen = new Map(); // relay nonce -> time (replay protection)

async function relaySend(obj) {
  const msg = await seal(sess, { ...obj, mb: mailbox });
  const r = await fetch("/api/send", {
    method: "POST",
    headers: { "content-type": "application/json", ...sess.headers },
    body: JSON.stringify({ ch: sess.ch, to: "agent", msgs: [msg] }),
  });
  if (!r.ok) throw new Error(`relay error ${r.status}`);
}

function send(obj, { relay = false } = {}) {
  if (!relay && dc?.readyState === "open") {
    const s = JSON.stringify(obj);
    if (s.length <= DC_MAX) {
      try {
        dc.send(s);
        return Promise.resolve();
      } catch {
        /* fall through to relay */
      }
    }
  }
  return relaySend(obj);
}

function rpc(op, args = {}, { timeout = 60000, relay = false, id = randHex(8) } = {}) {
  return new Promise((resolve, reject) => {
    const timer = timeout
      ? setTimeout(() => {
          pending.delete(id);
          reject(new Error("timed out — is the agent running?"));
        }, timeout)
      : null;
    pending.set(id, { resolve, reject, timer });
    send({ op, id, ...args }, { relay }).catch((e) => {
      clearTimeout(timer);
      pending.delete(id);
      reject(e);
    });
  });
}

function handle(m, trusted) {
  if (!trusted) {
    const now = Date.now();
    if (Math.abs(now - m.t) > 120000 || seen.has(m.n)) return;
    seen.set(m.n, now);
    if (seen.size > 5000) for (const [k, t] of seen) if (now - t > 130000) seen.delete(k);
  }
  if (m.kind === "pty" || m.kind === "pty-exit") return onPty(m);
  const p = pending.get(m.id);
  if (!p) return;
  clearTimeout(p.timer);
  pending.delete(m.id);
  if (m.kind === "err") p.reject(new Error(m.error));
  else p.resolve(m);
}

async function recvLoop(mySess) {
  let backoff = 500;
  while (sess === mySess) {
    try {
      const r = await fetch(`/api/recv?ch=${mySess.ch}&side=${mailbox}&wait=25`, { headers: mySess.headers });
      if (!r.ok) throw new Error(String(r.status));
      const { msgs } = await r.json();
      for (const w of msgs) {
        try {
          handle(await open(mySess, w), false);
        } catch {
          /* failed authentication: ignore */
        }
      }
      backoff = 500;
    } catch {
      await sleep(backoff);
      backoff = Math.min(backoff * 2, 10000);
    }
  }
}

async function statusLoop(mySess) {
  while (sess === mySess) {
    if (dc?.readyState !== "open") {
      try {
        const { online } = await (await fetch(`/api/status?ch=${mySess.ch}`, { headers: mySess.headers })).json();
        if (online && !info) onAgentOnline();
        agentOnline = online;
      } catch {
        agentOnline = false;
      }
      renderStatus();
    }
    await sleep(dc ? 15000 : agentOnline ? 10000 : 4000);
  }
}

function renderStatus() {
  const direct = dc?.readyState === "open";
  $("dot").className = "dot " + (direct ? "on" : agentOnline ? "relay" : "off");
  $("statusText").textContent = direct ? "direct · peer-to-peer" : agentOnline ? "online · via relay" : "agent offline";
}

// ---------- WebRTC direct link ----------
let rtcTimer = null;
let rtcBusy = false;
function scheduleRTC(ms) {
  clearTimeout(rtcTimer);
  rtcTimer = setTimeout(() => connectRTC(sess), ms);
}

function iceGathered(p, ms) {
  return new Promise((resolve) => {
    if (p.iceGatheringState === "complete") return resolve();
    const t = setTimeout(resolve, ms);
    p.addEventListener("icegatheringstatechange", () => {
      if (p.iceGatheringState === "complete") {
        clearTimeout(t);
        resolve();
      }
    });
  });
}

async function connectRTC(mySess) {
  if (rtcBusy || sess !== mySess || !window.RTCPeerConnection) return;
  rtcBusy = true;
  try {
    pc?.close();
    const p = new RTCPeerConnection({ iceServers: [{ urls: STUN }] });
    pc = p;
    const ch = p.createDataChannel("lpr", { ordered: true });
    ch.onopen = () => {
      if (pc !== p) return ch.close();
      dc = ch;
      agentOnline = true;
      renderStatus();
      if (!$("screen").hidden) screenOpen();
    };
    ch.onclose = () => {
      if (dc === ch) {
        dc = null;
        renderStatus();
        scheduleRTC(2000);
      }
    };
    ch.onmessage = (e) => {
      try {
        handle(JSON.parse(e.data), true);
      } catch {}
    };
    p.onconnectionstatechange = () => {
      if (pc === p && p.connectionState === "failed") {
        dc = null;
        renderStatus();
        scheduleRTC(30000);
      }
    };
    await p.setLocalDescription(await p.createOffer());
    await iceGathered(p, 2500);
    const r = await rpc("rtc-offer", { sdp: p.localDescription.sdp }, { relay: true, timeout: 20000 });
    await p.setRemoteDescription({ type: "answer", sdp: r.sdp });
    setTimeout(() => {
      if (pc === p && dc?.readyState !== "open") {
        p.close(); // couldn't punch through this network; stay on relay
        scheduleRTC(60000);
      }
    }, 10000);
  } catch {
    scheduleRTC(20000);
  } finally {
    rtcBusy = false;
  }
}

// ---------- agent lifecycle ----------
let info = null;
let infoBusy = false;
async function onAgentOnline() {
  if (infoBusy) return;
  infoBusy = true;
  try {
    info = await rpc("info", {}, { timeout: 20000 });
    $("host").textContent = `${info.user}@${info.hostname} · ${info.os}`;
    if (!$("path").value) $("path").value = info.home;
    agentOnline = true;
    renderStatus();
    openPty();
    connectRTC(sess);
  } catch {
    info = null;
  } finally {
    infoBusy = false;
  }
}

// ---------- terminal ----------
const term = new Terminal({
  cursorBlink: true,
  fontFamily: '"Cascadia Code", "JetBrains Mono", Menlo, Consolas, monospace',
  fontSize: 14,
  scrollback: 5000,
  allowProposedApi: false,
  theme: { background: "#0c0c0b", foreground: "#e8e8e3", cursor: "#e8e8e3", selectionBackground: "#3a4a6b" },
});
const fit = new FitAddon.FitAddon();
term.loadAddon(fit);

let ptyId = localStorage.getItem("lpr.pty") || randHex(8);
localStorage.setItem("lpr.pty", ptyId);
let ptyState = "closed"; // closed | opening | open | exited
let inBuf = "";
let inTimer = null;

async function openPty() {
  if (ptyState === "opening" || ptyState === "open") return;
  ptyState = "opening";
  try {
    fit.fit();
    const r = await rpc("pty-open", { pty: ptyId, cols: term.cols, rows: term.rows, cwd: "" }, { timeout: 20000 });
    if (!r.reattached) term.reset();
    ptyState = "open";
  } catch (e) {
    ptyState = "closed";
    term.write(`\r\n\x1b[31m${e.message}\x1b[0m\r\n`);
  }
}

function onPty(m) {
  if (m.id !== ptyId) return;
  if (m.kind === "pty") return term.write(b64ToBytes(m.data));
  ptyState = "exited";
  term.write(`\r\n\x1b[90m[session ended (exit ${m.code}) — press Enter for a new one]\x1b[0m\r\n`);
  ptyId = randHex(8);
  localStorage.setItem("lpr.pty", ptyId);
}

function flushInput() {
  inTimer = null;
  if (!inBuf || ptyState !== "open") return;
  const data = inBuf;
  inBuf = "";
  send({ op: "pty-in", pty: ptyId, data }).catch(() => {});
}

function typeInput(d) {
  if (ptyState === "exited" || ptyState === "closed") {
    if (d === "\r" && agentOnline) {
      ptyState = "closed";
      openPty();
    }
    return;
  }
  inBuf += d;
  if (dc?.readyState === "open") flushInput();
  else inTimer ??= setTimeout(flushInput, 25); // batch keystrokes on the slow path
}

term.onData(typeInput);
term.onResize(({ cols, rows }) => {
  if (ptyState === "open") send({ op: "pty-resize", pty: ptyId, cols, rows }).catch(() => {});
});
// Ctrl+C copies when text is selected (otherwise it's an interrupt); Ctrl+Shift+C/V copy/paste.
term.attachCustomKeyEventHandler((e) => {
  if (e.type !== "keydown") return true;
  const k = e.key.toLowerCase();
  if (e.ctrlKey && (e.shiftKey || term.hasSelection()) && k === "c" && term.hasSelection()) {
    navigator.clipboard?.writeText(term.getSelection());
    term.clearSelection();
    return false;
  }
  if (e.ctrlKey && k === "v") return false; // let the browser fire a paste event
  return true;
});

const KEYS = { esc: "\x1b", tab: "\t", "ctrl-c": "\x03", "ctrl-d": "\x04", up: "\x1b[A", down: "\x1b[B", left: "\x1b[D", right: "\x1b[C" };
$("keybar").addEventListener("click", (e) => {
  const k = e.target.closest("button")?.dataset.key;
  if (k) {
    typeInput(KEYS[k]);
    term.focus();
  }
});

let fitTimer = null;
new ResizeObserver(() => {
  clearTimeout(fitTimer);
  fitTimer = setTimeout(() => !$("term").hidden && fit.fit(), 50);
}).observe($("termHost"));

// ---------- files ----------
const fmtSize = (n) =>
  n == null
    ? ""
    : n < 1024
      ? `${n} B`
      : n < 1048576
        ? `${(n / 1024).toFixed(1)} KB`
        : n < 1073741824
          ? `${(n / 1048576).toFixed(1)} MB`
          : `${(n / 1073741824).toFixed(2)} GB`;

// Direct link: small chunks (fit one data-channel message), many in flight.
// Relay: big chunks, fewer requests.
const chunkPlan = () => (dc?.readyState === "open" ? { size: 40 * 1024, par: 8 } : { size: 512 * 1024, par: 3 });

async function listDir(path) {
  const tbody = $("entries");
  try {
    const r = await rpc("ls", { path });
    $("path").value = r.path;
    tbody.textContent = "";
    for (const e of r.entries) {
      const tr = document.createElement("tr");
      const name = document.createElement("td");
      name.textContent = (e.dir ? "📁 " : "📄 ") + e.name;
      name.title = e.dir ? "Open folder" : "Download";
      name.onclick = () => (e.dir ? listDir(join(r.path, e.name)) : download(join(r.path, e.name), e.name, e.size));
      const size = document.createElement("td");
      size.className = "r";
      size.textContent = e.dir ? "" : fmtSize(e.size);
      const mod = document.createElement("td");
      mod.className = "r muted";
      mod.textContent = e.mtime ? new Date(e.mtime).toLocaleString() : "";
      tr.append(name, size, mod);
      tbody.appendChild(tr);
    }
  } catch (e) {
    tbody.textContent = "";
    tbody.insertRow().insertCell().textContent = e.message;
  }
}

function join(dir, name) {
  const sep = dir.includes("\\") || /^[A-Za-z]:/.test(dir) ? "\\" : "/";
  return dir.endsWith(sep) ? dir + name : dir + sep + name;
}

function progress(text) {
  $("transfer").hidden = !text;
  $("transfer").textContent = text || "";
}

// Run `count` jobs with at most `par` in flight.
async function pool(count, par, job) {
  let next = 0;
  await Promise.all(
    Array.from({ length: Math.min(par, count) }, async () => {
      while (next < count) await job(next++);
    }),
  );
}

async function download(path, name, size) {
  const { size: chunk, par } = chunkPlan();
  const n = Math.max(1, Math.ceil(size / chunk));
  const parts = new Array(n);
  let done = 0;
  const t0 = performance.now();
  try {
    await pool(n, par, async (i) => {
      const r = await rpc("read", { path, offset: i * chunk, len: chunk });
      parts[i] = b64ToBytes(r.data);
      done += parts[i].length;
      progress(`Downloading ${name}… ${fmtSize(done)} / ${fmtSize(size)}`);
    });
    const url = URL.createObjectURL(new Blob(parts));
    Object.assign(document.createElement("a"), { href: url, download: name }).click();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
    progress(`Downloaded ${name} (${fmtSize(size)}) in ${((performance.now() - t0) / 1000).toFixed(1)}s`);
    setTimeout(() => progress(""), 4000);
  } catch (e) {
    progress(`Download failed: ${e.message}`);
  }
}

async function upload(file) {
  const path = join($("path").value, file.name);
  const { size: chunk, par } = chunkPlan();
  const n = Math.max(1, Math.ceil(file.size / chunk));
  let done = 0;
  const t0 = performance.now();
  const put = async (i) => {
    const bytes = new Uint8Array(await file.slice(i * chunk, (i + 1) * chunk).arrayBuffer());
    await rpc("write", { path, offset: i * chunk, data: bytesToB64(bytes) });
    done += bytes.length;
    progress(`Uploading ${file.name}… ${fmtSize(done)} / ${fmtSize(file.size)}`);
  };
  try {
    await put(0); // first chunk creates/truncates the file
    await pool(n - 1, par, (i) => put(i + 1));
    progress(`Uploaded ${file.name} (${fmtSize(file.size)}) in ${((performance.now() - t0) / 1000).toFixed(1)}s`);
    setTimeout(() => progress(""), 4000);
  } catch (e) {
    progress(`Upload failed: ${e.message}`);
  }
}

$("upload").addEventListener("change", async (e) => {
  for (const f of e.target.files) await upload(f);
  e.target.value = "";
  listDir($("path").value);
});
$("refresh").onclick = () => listDir($("path").value);
$("path").addEventListener("keydown", (e) => e.key === "Enter" && listDir($("path").value));
$("up").onclick = () => {
  const p = $("path").value.replace(/[\\/]+$/, "");
  const i = Math.max(p.lastIndexOf("\\"), p.lastIndexOf("/"));
  if (i < 0) return;
  const parent = p.slice(0, i);
  listDir(/^[A-Za-z]:$/.test(parent) ? parent + "\\" : parent || "/");
};

document.querySelectorAll(".tabs button").forEach((b) =>
  b.addEventListener("click", () => {
    document.querySelectorAll(".tabs button").forEach((x) => x.classList.toggle("active", x === b));
    $("term").hidden = b.dataset.tab !== "term";
    $("files").hidden = b.dataset.tab !== "files";
    $("screen").hidden = b.dataset.tab !== "screen";
    if (b.dataset.tab === "screen") return screenOpen();
    screenClose(); // stop streaming when the screen isn't visible
    if (b.dataset.tab === "files") listDir($("path").value || info?.home || "");
    else {
      fit.fit();
      term.focus();
    }
  }),
);

// ---------- remote screen ----------
// A second data channel ("screen") on the same peer connection. Video is
// H.264 decoded with WebCodecs (hardware where available); browsers without it
// get JPEG tiles of only the regions that changed. We ack each drawn frame and
// the agent keeps at most 2 in flight, so the frame rate adapts to the link.
const H264_CODEC = "avc1.42E033"; // constrained baseline, level 5.1 (up to 4K)
let h264Ok = null;
async function h264Supported() {
  if (h264Ok === null) {
    try {
      h264Ok = !!(
        window.VideoDecoder &&
        (await VideoDecoder.isConfigSupported({ codec: H264_CODEC, optimizeForLatency: true })).supported
      );
    } catch {
      h264Ok = false;
    }
  }
  return h264Ok;
}
const canvas = $("screenCanvas");
const ctx2d = canvas.getContext("2d");
let scr = null;
const held = new Set(); // keys we pressed on the remote, released on blur

function screenMsg(t) {
  $("screenMsg").textContent = t;
}

function screenOpen() {
  if (scr) return canvas.focus();
  if (!pc || dc?.readyState !== "open") {
    screenMsg("The screen needs a direct peer-to-peer link. Waiting for it…");
    return;
  }
  const ch = pc.createDataChannel("screen", { ordered: true });
  ch.binaryType = "arraybuffer";
  const s = {
    ch, list: [], vparts: [], chain: Promise.resolve(), cur: [-1, -1],
    frames: 0, bytes: 0, t0: performance.now(), codec: "jpeg", dec: null, needKey: true, decFails: 0,
  };
  scr = s;
  screenMsg("Connecting to the screen…");
  ch.onopen = async () => {
    screenMsg("");
    if (await h264Supported()) s.codec = "h264";
    sendCfg();
    canvas.focus();
  };
  ch.onclose = () => {
    if (scr !== s) return;
    scr = null;
    if (!$("screen").hidden) {
      screenMsg("Screen disconnected — reconnecting…");
      setTimeout(() => !$("screen").hidden && screenOpen(), 1500);
    }
  };
  ch.onmessage = (e) => onScreenData(s, e.data);
}

function screenClose() {
  releaseHeld();
  const s = scr;
  scr = null;
  s?.ch.close();
  closeDecoder(s);
  $("screenCursor").hidden = true;
}

function onScreenData(s, data) {
  if (typeof data === "string") {
    try {
      const m = JSON.parse(data);
      if (m.err) screenMsg(m.err);
      if (m.codec === "jpeg") {
        s.codec = "jpeg"; // agent couldn't encode H.264
        closeDecoder(s);
      }
    } catch {}
    return;
  }
  const v = new DataView(data);
  const kind = v.getUint8(0);
  const frame = v.getUint32(1, true);
  s.bytes += data.byteLength;
  if (kind === 1) {
    let o = 5;
    while (o + 12 <= data.byteLength) {
      const x = v.getUint16(o, true), y = v.getUint16(o + 2, true), n = v.getUint32(o + 8, true);
      const blob = new Blob([new Uint8Array(data, o + 12, n)], { type: "image/jpeg" });
      s.list.push({ x, y, p: createImageBitmap(blob).catch(() => null) });
      o += 12 + n;
    }
  } else if (kind === 3) {
    s.vparts.push(new Uint8Array(data, 5));
  } else if (kind === 2) {
    const W = v.getUint16(5, true), H = v.getUint16(7, true);
    const cx = v.getInt16(9, true), cy = v.getInt16(11, true);
    const vkind = data.byteLength > 13 ? v.getUint8(13) : 0; // 1 = H.264 delta, 2 = H.264 key
    if (vkind) return onVideoFrame(s, frame, W, H, cx, cy, vkind === 2);
    if (!s.list.length && s.vparts.length === 0 && s.codec === "h264") {
      // Cursor-only update while streaming video.
      s.cur = [cx, cy];
      placeCursor();
      return frameDone(s, frame, W, H);
    }
    const items = s.list;
    s.list = [];
    // Decode in parallel, draw strictly in frame order.
    s.chain = s.chain.then(async () => {
      const bms = await Promise.all(items.map((i) => i.p));
      if (canvas.width !== W || canvas.height !== H) {
        canvas.width = W;
        canvas.height = H;
      }
      items.forEach((it, k) => {
        if (!bms[k]) return;
        ctx2d.drawImage(bms[k], it.x, it.y);
        bms[k].close();
      });
      s.cur = [cx, cy];
      placeCursor();
      frameDone(s, frame, W, H);
    });
  }
}

// Ack + stats once a frame is on screen.
function frameDone(s, frame, W, H) {
  if (s.ch.readyState === "open") s.ch.send(JSON.stringify({ t: "ack", f: frame }));
  s.frames++;
  const dt = performance.now() - s.t0;
  if (dt > 1000) {
    $("screenInfo").textContent =
      `${W}×${H} · ${s.codec === "h264" ? "H.264" : "JPEG"} · ${Math.round((s.frames * 1000) / dt)} fps · ` +
      `${((s.bytes * 8) / dt / 1000).toFixed(1)} Mbit/s` + (viewOnly() ? " · view only" : " · you have control");
    s.frames = 0;
    s.bytes = 0;
    s.t0 = performance.now();
  }
}

function closeDecoder(s) {
  if (s?.dec && s.dec.state !== "closed") s.dec.close();
  if (s) s.dec = null;
}

function onVideoFrame(s, frame, W, H, cx, cy, key) {
  const parts = s.vparts;
  s.vparts = [];
  s.cur = [cx, cy];
  if (s.codec !== "h264") return frameDone(s, frame, W, H);
  if (!s.dec) {
    const dims = { W, H };
    s.dec = new VideoDecoder({
      output: (f) => {
        const f2 = Number(f.timestamp);
        if (scr === s) ctx2d.drawImage(f, 0, 0);
        f.close();
        if (scr !== s) return;
        placeCursor();
        frameDone(s, f2, dims.W, dims.H);
      },
      error: (e) => {
        console.warn("H.264 decode error", e);
        s.dec = null;
        s.needKey = true;
        if (++s.decFails >= 3) {
          s.codec = "jpeg"; // give up on video, use tiles
          screenMsg("");
        }
        sendCfg();
      },
    });
    s.dec.configure({ codec: H264_CODEC, optimizeForLatency: true });
    s.dims = dims;
  }
  s.dims.W = W;
  s.dims.H = H;
  if (canvas.width !== W || canvas.height !== H) {
    canvas.width = W;
    canvas.height = H;
  }
  if (s.needKey && !key) {
    // Can't decode a delta frame without its keyframe: skip it and ask for one.
    raw({ t: "key" });
    return frameDone(s, frame, W, H);
  }
  s.needKey = false;
  const data = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    data.set(p, o);
    o += p.length;
  }
  try {
    s.dec.decode(new EncodedVideoChunk({ type: key ? "key" : "delta", timestamp: frame, data }));
  } catch (e) {
    console.warn("H.264 decode failed", e);
    closeDecoder(s);
    s.needKey = true;
    raw({ t: "key" });
    frameDone(s, frame, W, H);
  }
}

let pointerInside = false;
function placeCursor() {
  const c = $("screenCursor");
  if (!scr || pointerInside || scr.cur[0] < 0 || !canvas.width) return (c.hidden = true);
  const r = canvas.getBoundingClientRect(), h = $("screenHost").getBoundingClientRect();
  c.style.left = `${r.left - h.left + (scr.cur[0] / canvas.width) * r.width}px`;
  c.style.top = `${r.top - h.top + (scr.cur[1] / canvas.height) * r.height}px`;
  c.hidden = false;
}

const viewOnly = () => $("viewOnly").checked;
function raw(o) {
  if (scr?.ch.readyState === "open") scr.ch.send(JSON.stringify(o));
}
const control = (o) => !viewOnly() && raw(o);
function sendCfg() {
  const h264 = scr?.codec === "h264";
  raw({ t: "cfg", q: Number($("screenQuality").value), fps: h264 ? 30 : 20, codec: h264 ? "h264" : "jpeg" });
}
$("screenQuality").onchange = sendCfg;
$("viewOnly").onchange = () => {
  if (viewOnly()) releaseHeld();
};

function norm(e) {
  const r = canvas.getBoundingClientRect();
  return {
    x: Math.min(1, Math.max(0, (e.clientX - r.left) / r.width)),
    y: Math.min(1, Math.max(0, (e.clientY - r.top) / r.height)),
  };
}

let moveQ = null;
canvas.addEventListener("pointermove", (e) => {
  const first = !moveQ;
  moveQ = norm(e);
  if (first)
    requestAnimationFrame(() => {
      if (moveQ) control({ t: "m", ...moveQ });
      moveQ = null;
    });
});
canvas.addEventListener("pointerenter", () => {
  pointerInside = true;
  placeCursor();
});
canvas.addEventListener("pointerleave", () => {
  pointerInside = false;
  placeCursor();
});
canvas.addEventListener("pointerdown", (e) => {
  e.preventDefault();
  canvas.focus();
  canvas.setPointerCapture(e.pointerId);
  moveQ = null;
  control({ t: "b", b: e.button, d: true, ...norm(e) });
});
canvas.addEventListener("pointerup", (e) => {
  e.preventDefault();
  control({ t: "b", b: e.button, d: false, ...norm(e) });
});
canvas.addEventListener("contextmenu", (e) => e.preventDefault());
canvas.addEventListener(
  "wheel",
  (e) => {
    e.preventDefault();
    const k = e.deltaMode === 1 ? 40 : e.deltaMode === 2 ? 800 : 1.2;
    control({ t: "w", dx: Math.round(e.deltaX * k), dy: Math.round(-e.deltaY * k) });
  },
  { passive: false },
);
function onKey(e) {
  if (!scr || viewOnly()) return;
  e.preventDefault();
  const down = e.type === "keydown";
  if (down) held.add(e.code);
  else held.delete(e.code);
  control({ t: "k", c: e.code, d: down });
}
canvas.addEventListener("keydown", onKey);
canvas.addEventListener("keyup", onKey);
function releaseHeld() {
  for (const c of held) raw({ t: "k", c, d: false });
  held.clear();
}
canvas.addEventListener("blur", releaseHeld);
new ResizeObserver(placeCursor).observe($("screenHost"));

$("screenFull").onclick = async () => {
  try {
    await $("screenHost").requestFullscreen();
    await navigator.keyboard?.lock?.(); // lets Alt+Tab, Win, Esc reach the remote (Chrome/Edge)
  } catch {}
  canvas.focus();
};
document.addEventListener("fullscreenchange", () => {
  if (!document.fullscreenElement) navigator.keyboard?.unlock?.();
  setTimeout(placeCursor, 50);
});

// ---------- pairing ----------
function extractSecret(text) {
  const m = String(text).match(/[#&]?k=([A-Za-z0-9_-]{43})/);
  return m ? m[1] : null;
}

async function start(secret) {
  sess = await deriveSession(secret);
  $("pair").hidden = true;
  $("app").hidden = false;
  $("unpair").hidden = false;
  $("statusText").textContent = "connecting…";
  term.open($("termHost"));
  fit.fit();
  term.focus();
  term.write("\x1b[90mconnecting to your computer…\x1b[0m\r\n");
  recvLoop(sess);
  statusLoop(sess);
}

$("pairForm").addEventListener("submit", (e) => {
  e.preventDefault();
  const s = extractSecret($("pairInput").value);
  if (!s) return alert("That doesn't look like a pairing link.");
  localStorage.setItem(STORE, s);
  start(s);
});

$("unpair").onclick = () => {
  if (!confirm("Forget this computer on this browser?")) return;
  ["lpr.secret", "lpr.pty", "lpr.cwd", "lpr.history"].forEach((k) => localStorage.removeItem(k));
  location.reload();
};

(function boot() {
  const fromHash = extractSecret(location.hash);
  if (fromHash) {
    localStorage.setItem(STORE, fromHash);
    window.history.replaceState(null, "", location.pathname); // drop the secret from the address bar
  }
  const secret = fromHash || localStorage.getItem(STORE);
  if (secret) start(secret);
  else $("pair").hidden = false;
})();
