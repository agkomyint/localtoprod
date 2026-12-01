//! localtoprod agent: connects *outbound* to the relay, so no port forwarding is
//! needed. Every message is end-to-end encrypted with AES-256-GCM using a key
//! derived from a pairing secret that only this machine and your browser know.

// Double-clicking the .exe opens the window without a console behind it.
// `--headless` (for servers / terminals) re-attaches to the parent console.
#![cfg_attr(windows, windows_subsystem = "windows")]

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD, URL_SAFE_NO_PAD};
use base64::engine::DecodePaddingMode;
use base64::Engine;
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::mpsc;

/// Log a line to stdout and to the window's activity list.
macro_rules! log { ($($t:tt)*) => { crate::ui::push(format!($($t)*)) } }

mod p2p;
mod pty;
mod screen;
mod ui;
mod update;

const DEFAULT_URL: &str = "https://localtoprod.vercel.app";
const MAX_CHUNK: usize = 1024 * 1024;
const MAX_BATCH_BYTES: usize = 3_000_000;
const CLOCK_SKEW_MS: i64 = 120_000;
/// Accepts base64 with or without `=` padding.
const B64_LENIENT: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

// ---------------- config ----------------

#[derive(Serialize, Deserialize, Clone)]
struct Config {
    url: String,
    secret: String,
}

fn config_path() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("localtoprod")
        .join("config.json")
}

fn new_secret() -> String {
    let mut s = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut s);
    URL_SAFE_NO_PAD.encode(s)
}

fn load_config() -> Result<Config> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("usage: localtoprod [--url https://your-app.vercel.app] [--new-secret] [--headless] [--update]");
        std::process::exit(0);
    }
    let url_arg = args.iter().position(|a| a == "--url").and_then(|i| args.get(i + 1)).cloned();
    let rotate = args.iter().any(|a| a == "--new-secret");

    let path = config_path();
    let mut cfg = std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<Config>(&s).ok())
        .unwrap_or_else(|| Config { url: DEFAULT_URL.into(), secret: new_secret() });
    if let Some(u) = url_arg {
        cfg.url = u;
    }
    if rotate {
        cfg.secret = new_secret();
    }
    cfg.url = cfg.url.trim_end_matches('/').to_string();
    std::fs::create_dir_all(path.parent().unwrap())?;
    std::fs::write(&path, serde_json::to_string_pretty(&cfg)?)?;
    Ok(cfg)
}

// ---------------- crypto ----------------

struct Session {
    ch: String,
    /// Proves to the relay that we hold the pairing secret (channel = SHA-256(auth)[..16]).
    auth: String,
    cipher: Aes256Gcm,
}

impl Session {
    fn new(secret_b64: &str) -> Result<Self> {
        let secret = URL_SAFE_NO_PAD.decode(secret_b64).context("bad secret in config")?;
        let hk = Hkdf::<Sha256>::new(Some(b"localtoprod/v1"), &secret);
        let mut auth = [0u8; 32];
        let mut key = [0u8; 32];
        hk.expand(b"relay-auth", &mut auth).map_err(|_| anyhow!("hkdf"))?;
        hk.expand(b"aes-key", &mut key).map_err(|_| anyhow!("hkdf"))?;
        let ch = <Sha256 as sha2::Digest>::digest(auth);
        Ok(Self {
            ch: ch[..16].iter().map(|b| format!("{b:02x}")).collect(),
            auth: URL_SAFE_NO_PAD.encode(auth),
            cipher: Aes256Gcm::new_from_slice(&key)?,
        })
    }

    fn seal(&self, mut msg: Value) -> Result<String> {
        let mut nonce_id = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_id);
        msg["t"] = json!(now_ms());
        msg["n"] = json!(URL_SAFE_NO_PAD.encode(nonce_id));
        let pt = serde_json::to_vec(&msg)?;
        let mut iv = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut iv);
        let aad = format!("{}:to-browser", self.ch);
        let ct = self
            .cipher
            .encrypt(Nonce::from_slice(&iv), Payload { msg: &pt, aad: aad.as_bytes() })
            .map_err(|_| anyhow!("encrypt failed"))?;
        let mut out = iv.to_vec();
        out.extend(ct);
        Ok(URL_SAFE_NO_PAD.encode(out))
    }

    fn open(&self, wire: &str) -> Result<Value> {
        let raw = URL_SAFE_NO_PAD.decode(wire)?;
        if raw.len() < 28 {
            bail!("short message");
        }
        let aad = format!("{}:to-agent", self.ch);
        let pt = self
            .cipher
            .decrypt(Nonce::from_slice(&raw[..12]), Payload { msg: &raw[12..], aad: aad.as_bytes() })
            .map_err(|_| anyhow!("decrypt failed"))?;
        Ok(serde_json::from_slice(&pt)?)
    }
}

fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64
}

// ---------------- outbound sender ----------------

pub type Tx = mpsc::UnboundedSender<Value>;
type Procs = Arc<Mutex<HashMap<String, u32>>>;

#[derive(Clone)]
pub struct State {
    tx: Tx,
    procs: Procs,
    ptys: pty::Ptys,
    dc: p2p::DcSlot,
    /// Relay mailbox of the browser tab that spoke to us last.
    mailbox: Arc<Mutex<String>>,
    routes: Routes,
    rtc_gen: Arc<std::sync::atomic::AtomicU64>,
}

/// Request id -> relay mailbox, for requests that arrived through the relay.
/// Their replies go back the same way, even if another tab has a direct link.
pub type Routes = Arc<Mutex<HashMap<String, String>>>;

/// Decide how one outgoing message travels. Returns `None` if it went over the
/// direct link, or `Some((mailbox, msg))` if it must go through the relay.
async fn route(m: Value, dc: &p2p::DcSlot, routes: &Routes, mailbox: &Mutex<String>) -> Option<(String, Value)> {
    let id = str_arg(&m, "id");
    let fin = matches!(str_arg(&m, "kind"), "ok" | "err");
    let relay_to = {
        let mut r = routes.lock().unwrap();
        if fin { r.remove(id) } else { r.get(id).cloned() }
    };
    if let Some(mb) = relay_to {
        return Some((mb, m));
    }
    if let Ok(text) = serde_json::to_string(&m) {
        if text.len() <= p2p::DC_MAX {
            let ch = dc.lock().await.clone();
            if let Some(ch) = ch {
                if ch.send_text(&text).await.is_ok() {
                    return None;
                }
            }
        }
    }
    Some((mailbox.lock().unwrap().clone(), m))
}

async fn sender(
    http: reqwest::Client,
    url: String,
    sess: Arc<Session>,
    st: State,
    mut rx: mpsc::UnboundedReceiver<Value>,
) {
    let (dc, routes, mailbox) = (st.dc.clone(), st.routes.clone(), st.mailbox.clone());
    while let Some(first) = rx.recv().await {
        let mut batch = vec![];
        batch.extend(route(first, &dc, &routes, &mailbox).await);
        while let Ok(m) = rx.try_recv() {
            batch.extend(route(m, &dc, &routes, &mailbox).await);
        }
        if batch.is_empty() {
            continue;
        }
        // Relay path: coalesce whatever arrives in the next few ms into one request.
        let deadline = tokio::time::Instant::now() + Duration::from_millis(30);
        while let Ok(Some(m)) = tokio::time::timeout_at(deadline, rx.recv()).await {
            batch.extend(route(m, &dc, &routes, &mailbox).await);
            if batch.len() >= 200 {
                break;
            }
        }
        // Group by destination mailbox, keeping order within each.
        let mut groups: Vec<(String, Vec<String>)> = vec![];
        for (mb, m) in batch {
            let Ok(w) = sess.seal(m) else { continue };
            match groups.iter_mut().find(|(g, _)| *g == mb) {
                Some((_, v)) => v.push(w),
                None => groups.push((mb, vec![w])),
            }
        }
        for (to, mut sealed) in groups {
            while !sealed.is_empty() {
                let mut size = 0;
                let n = sealed
                    .iter()
                    .take_while(|s| {
                        size += s.len();
                        size < MAX_BATCH_BYTES
                    })
                    .count()
                    .max(1);
                let part: Vec<String> = sealed.drain(..n).collect();
                let body = json!({ "ch": sess.ch, "to": to, "msgs": part });
                for attempt in 0..4 {
                    match http.post(format!("{url}/api/send")).header("x-lpr-auth", &sess.auth).json(&body).send().await {
                        Ok(r) if r.status().is_success() => break,
                        Ok(r) => log!("relay send error: {}", r.status()),
                        Err(e) => log!("relay send error: {e}"),
                    }
                    tokio::time::sleep(Duration::from_millis(300 * (attempt + 1))).await;
                }
            }
        }
    }
}

// ---------------- handlers ----------------

fn home() -> PathBuf {
    dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"))
}

fn resolve(base: &str, p: &str) -> PathBuf {
    let base = if base.is_empty() { home() } else { PathBuf::from(base) };
    let p = p.trim();
    if p.is_empty() || p == "~" {
        return home();
    }
    if let Some(rest) = p.strip_prefix("~/").or_else(|| p.strip_prefix("~\\")) {
        return home().join(rest);
    }
    base.join(p)
}

fn str_arg<'a>(m: &'a Value, k: &str) -> &'a str {
    m.get(k).and_then(Value::as_str).unwrap_or("")
}

/// Route one incoming message. Terminal input/resize is applied inline so
/// keystrokes keep their order; everything else runs concurrently.
pub fn dispatch(m: Value, st: &State) {
    match m["op"].as_str() {
        Some("pty-in") => drop(pty::input(&m, &st.ptys)),
        Some("pty-resize") => drop(pty::resize(&m, &st.ptys)),
        _ => drop(tokio::spawn(handle(m, st.clone()))),
    }
}

pub async fn handle(m: Value, st: State) {
    let id = str_arg(&m, "id").to_string();
    let op = str_arg(&m, "op").to_string();
    let (tx, procs) = (&st.tx, &st.procs);
    let res = match op.as_str() {
        "info" => Ok(info()),
        "cd" => op_cd(&m),
        "ls" => op_ls(&m).await,
        "read" => op_read(&m).await,
        "write" => op_write(&m).await,
        "exec" => op_exec(&m, &id, tx, procs).await,
        "kill" => op_kill(&m, procs),
        "rtc-offer" => p2p::answer(&m, &st).await,
        "pty-open" => pty::open(&m, tx, &st.ptys, &home()),
        "pty-close" => pty::close(&m, &st.ptys),
        // Fire-and-forget: no reply, keeps keystroke traffic minimal.
        "pty-in" => return drop(pty::input(&m, &st.ptys)),
        "pty-resize" => return drop(pty::resize(&m, &st.ptys)),
        _ => Err(anyhow!("unknown op {op}")),
    };
    let reply = match res {
        Ok(mut v) => {
            v["id"] = json!(id);
            v["kind"] = json!("ok");
            v
        }
        Err(e) => json!({ "id": id, "kind": "err", "error": format!("{e:#}") }),
    };
    let _ = tx.send(reply);
}

fn shell_name() -> &'static str {
    if cfg!(windows) { "powershell" } else { "sh" }
}

fn info() -> Value {
    json!({
        "hostname": hostname::get().map(|h| h.to_string_lossy().into_owned()).unwrap_or_default(),
        "os": format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
        "user": std::env::var("USERNAME").or_else(|_| std::env::var("USER")).unwrap_or_default(),
        "home": home().to_string_lossy(),
        "shell": shell_name(),
    })
}

fn op_cd(m: &Value) -> Result<Value> {
    let p = resolve(str_arg(m, "cwd"), str_arg(m, "path"));
    let p = dunce::canonicalize(&p).with_context(|| format!("cd: {}", p.display()))?;
    if !p.is_dir() {
        bail!("cd: not a directory: {}", p.display());
    }
    Ok(json!({ "cwd": p.to_string_lossy() }))
}

async fn op_ls(m: &Value) -> Result<Value> {
    let p = resolve("", str_arg(m, "path"));
    let p = dunce::canonicalize(&p).with_context(|| format!("{}", p.display()))?;
    let mut rd = tokio::fs::read_dir(&p).await.with_context(|| format!("{}", p.display()))?;
    let mut entries = vec![];
    while let Some(e) = rd.next_entry().await? {
        let meta = match tokio::fs::metadata(e.path()).await {
            Ok(m) => m,
            Err(_) => match e.metadata().await {
                Ok(m) => m,
                Err(_) => continue,
            },
        };
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as u64);
        entries.push(json!({
            "name": e.file_name().to_string_lossy(),
            "dir": meta.is_dir(),
            "size": meta.len(),
            "mtime": mtime,
        }));
    }
    entries.sort_by_key(|e| (!e["dir"].as_bool().unwrap_or(false), e["name"].as_str().unwrap_or("").to_lowercase()));
    Ok(json!({ "path": p.to_string_lossy(), "entries": entries }))
}

async fn op_read(m: &Value) -> Result<Value> {
    let path = PathBuf::from(str_arg(m, "path"));
    let offset = m["offset"].as_u64().unwrap_or(0);
    let len = (m["len"].as_u64().unwrap_or(MAX_CHUNK as u64) as usize).min(MAX_CHUNK);
    let mut f = tokio::fs::File::open(&path).await.with_context(|| format!("{}", path.display()))?;
    let size = f.metadata().await?.len();
    f.seek(std::io::SeekFrom::Start(offset)).await?;
    let mut buf = vec![0u8; len];
    let mut n = 0;
    while n < len {
        let r = f.read(&mut buf[n..]).await?;
        if r == 0 {
            break;
        }
        n += r;
    }
    buf.truncate(n);
    Ok(json!({ "data": STANDARD.encode(&buf), "size": size, "eof": offset + n as u64 >= size }))
}

async fn op_write(m: &Value) -> Result<Value> {
    let path = PathBuf::from(str_arg(m, "path"));
    let offset = m["offset"].as_u64().unwrap_or(0);
    let data = B64_LENIENT.decode(str_arg(m, "data")).context("bad upload data")?;
    let mut f = tokio::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(offset == 0)
        .open(&path)
        .await
        .with_context(|| format!("{}", path.display()))?;
    f.seek(std::io::SeekFrom::Start(offset)).await?;
    f.write_all(&data).await?;
    f.flush().await?;
    if offset == 0 {
        log!("  wrote {}", path.display());
    }
    Ok(json!({ "written": data.len() }))
}

async fn op_exec(m: &Value, id: &str, tx: &Tx, procs: &Procs) -> Result<Value> {
    let cmd_str = str_arg(m, "cmd");
    let cwd = resolve("", str_arg(m, "cwd"));
    log!("  $ {cmd_str}    ({})", cwd.display());

    #[cfg(windows)]
    let mut cmd = {
        // The user's command travels in an env var and runs as a script block:
        // no quoting issues, and error messages only quote the user's command.
        let mut c = tokio::process::Command::new("powershell.exe");
        c.env("LPR_CMD", cmd_str).args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $ProgressPreference='SilentlyContinue'; \
             . ([ScriptBlock]::Create($env:LPR_CMD)); if ($null -ne $LASTEXITCODE) { exit $LASTEXITCODE }",
        ]);
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        c
    };
    #[cfg(not(windows))]
    let mut cmd = {
        let mut c = tokio::process::Command::new("sh");
        c.args(["-c", cmd_str]);
        c.process_group(0);
        c
    };

    cmd.current_dir(&cwd)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd.spawn().context("failed to start shell")?;
    if let Some(pid) = child.id() {
        procs.lock().unwrap().insert(id.to_string(), pid);
    }

    let pump = |mut r: Box<dyn tokio::io::AsyncRead + Unpin + Send>, stream: &'static str| {
        let tx = tx.clone();
        let id = id.to_string();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 16 * 1024];
            let mut carry: Vec<u8> = vec![];
            loop {
                let n = match r.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                carry.extend_from_slice(&buf[..n]);
                // Don't split a UTF-8 sequence across messages.
                let valid = match std::str::from_utf8(&carry) {
                    Ok(_) => carry.len(),
                    Err(e) if e.error_len().is_none() => e.valid_up_to(),
                    Err(_) => carry.len(),
                };
                let text = String::from_utf8_lossy(&carry[..valid]).into_owned();
                carry.drain(..valid);
                if !text.is_empty() {
                    let _ = tx.send(json!({ "id": id, "kind": "out", "stream": stream, "data": text }));
                }
            }
            if !carry.is_empty() {
                let _ = tx.send(json!({ "id": id, "kind": "out", "stream": stream,
                    "data": String::from_utf8_lossy(&carry) }));
            }
        })
    };
    let a = pump(Box::new(child.stdout.take().unwrap()), "stdout");
    let b = pump(Box::new(child.stderr.take().unwrap()), "stderr");
    let status = child.wait().await;
    let _ = a.await;
    let _ = b.await;
    procs.lock().unwrap().remove(id);
    Ok(json!({ "code": status.ok().and_then(|s| s.code()) }))
}

fn op_kill(m: &Value, procs: &Procs) -> Result<Value> {
    let target = str_arg(m, "target");
    let pid = procs.lock().unwrap().get(target).copied().ok_or_else(|| anyhow!("no such process"))?;
    kill_tree(pid);
    log!("  killed pid {pid}");
    Ok(json!({}))
}

fn kill_tree(pid: u32) {
    #[cfg(windows)]
    {
        let mut tk = std::process::Command::new("taskkill");
        std::os::windows::process::CommandExt::creation_flags(&mut tk, 0x0800_0000); // CREATE_NO_WINDOW
        let _ = tk
            .args(["/T", "/F", "/PID", &pid.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    #[cfg(not(windows))]
    let _ = std::process::Command::new("kill").args(["-KILL", "--", &format!("-{pid}")]).status();
}

// ---------------- start / stop (window buttons) ----------------

struct Control {
    rt: tokio::runtime::Handle,
    cfg: Config,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}
static CONTROL: std::sync::OnceLock<Control> = std::sync::OnceLock::new();

/// Run a future on the agent's runtime (for UI buttons).
pub fn spawn_bg<F: std::future::Future<Output = ()> + Send + 'static>(f: F) {
    if let Some(c) = CONTROL.get() {
        c.rt.spawn(f);
    }
}
/// The running agent's state, so Stop can end its sessions.
static CURRENT: Mutex<Option<State>> = Mutex::new(None);

/// Aborts a background task when the owning future is dropped (e.g. on Stop).
struct AbortOnDrop(tokio::task::JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub fn agent_running() -> bool {
    CONTROL.get().is_some_and(|c| c.task.lock().unwrap().as_ref().is_some_and(|h| !h.is_finished()))
}

pub fn agent_start() {
    let Some(c) = CONTROL.get() else { return };
    let mut t = c.task.lock().unwrap();
    if t.as_ref().is_some_and(|h| !h.is_finished()) {
        return;
    }
    ui::SHARED.relay.store(ui::RELAY_CONNECTING, Ordering::Relaxed);
    let cfg = c.cfg.clone();
    *t = Some(c.rt.spawn(async move {
        if let Err(e) = run_agent(cfg).await {
            log!("agent stopped: {e:#}");
            ui::SHARED.relay.store(ui::RELAY_STOPPED, Ordering::Relaxed);
        }
    }));
}

/// Turn remote access off: stop listening, drop the direct link, end every
/// terminal session and running command.
pub fn agent_stop() {
    let Some(c) = CONTROL.get() else { return };
    if let Some(h) = c.task.lock().unwrap().take() {
        h.abort();
    }
    if let Some(st) = CURRENT.lock().unwrap().take() {
        st.rtc_gen.fetch_add(1, Ordering::SeqCst); // closes the peer connection
        if let Ok(mut dc) = st.dc.try_lock() {
            *dc = None;
        }
        pty::kill_all(&st.ptys);
        let pids: Vec<u32> = st.procs.lock().unwrap().drain().map(|(_, p)| p).collect();
        std::thread::spawn(move || pids.into_iter().for_each(kill_tree));
    }
    ui::SHARED.relay.store(ui::RELAY_STOPPED, Ordering::Relaxed);
    ui::SHARED.direct.store(false, Ordering::Relaxed);
    log!("■ remote access stopped");
}

// ---------------- main loop ----------------

/// Write a fresh secret (revoking every old link) and relaunch.
pub fn reset_secret_and_restart() {
    let path = config_path();
    if let Some(mut cfg) = std::fs::read_to_string(&path).ok().and_then(|s| serde_json::from_str::<Config>(&s).ok()) {
        cfg.secret = new_secret();
        if let Ok(j) = serde_json::to_string_pretty(&cfg) {
            let _ = std::fs::write(&path, j);
        }
    }
    let args: Vec<String> = std::env::args().skip(1).filter(|a| a != "--new-secret").collect();
    if let Ok(exe) = std::env::current_exe() {
        let _ = std::process::Command::new(exe).args(args).spawn();
    }
    std::process::exit(0);
}

fn main() -> Result<()> {
    screen::dpi_aware();
    // If whatever launched us set "ignore Ctrl+C" (some launchers do), every
    // shell we start inherits it and Ctrl+C in the web terminal does nothing.
    // Restore normal Ctrl+C handling; it is inherited by child processes.
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn SetConsoleCtrlHandler(handler: *const std::ffi::c_void, add: i32) -> i32;
        }
        unsafe { SetConsoleCtrlHandler(std::ptr::null(), 0) };
    }
    let wants_update = std::env::args().any(|a| a == "--update");
    let headless = wants_update || std::env::args().any(|a| a == "--headless")
        || (cfg!(target_os = "linux") && std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none());
    #[cfg(windows)]
    if headless || std::env::args().any(|a| a == "-h" || a == "--help") {
        #[link(name = "kernel32")]
        extern "system" {
            fn AttachConsole(pid: u32) -> i32;
        }
        unsafe { AttachConsole(u32::MAX) }; // ATTACH_PARENT_PROCESS
    }
    if wants_update {
        return tokio::runtime::Runtime::new()?.block_on(update::cli());
    }
    let cfg = load_config()?;
    let rt = tokio::runtime::Runtime::new()?;
    rt.spawn(update::background());
    if headless {
        return rt.block_on(run_agent(cfg));
    }
    let link = format!("{}/#k={}", cfg.url, cfg.secret);
    let url = cfg.url.clone();
    let _ = CONTROL.set(Control { rt: rt.handle().clone(), cfg, task: Mutex::new(None) });
    agent_start();
    ui::run(link, url).map_err(|e| anyhow!("window error: {e}"))?;
    std::process::exit(0); // window closed: stop everything
}

async fn run_agent(cfg: Config) -> Result<()> {
    let sess = Arc::new(Session::new(&cfg.secret)?);

    // Terminal banner (headless mode). The window shows the link itself and keeps it out of the activity log.
    println!("localtoprod agent");
    println!("  relay   : {}", cfg.url);
    println!("  config  : {}
", config_path().display());
    println!("  Open this link to control this computer (keep it secret!):
");
    println!("  {}/#k={}
", cfg.url, cfg.secret);
    println!("  Anyone with the link has full shell access while this is running.");
    println!("  Run with --new-secret to revoke old links. Press Ctrl+C to stop.
");
    log!("agent started");

    let http = reqwest::Client::builder()
        .user_agent("localtoprod-agent/0.1")
        .connect_timeout(Duration::from_secs(10))
        .build()?;

    let (tx, rx) = mpsc::unbounded_channel();
    let st = State { tx, procs: Arc::default(), ptys: Arc::default(), dc: Arc::default(), mailbox: Arc::new(Mutex::new("browser".into())), routes: Arc::default(), rtc_gen: Arc::default() };
    let _sender = AbortOnDrop(tokio::spawn(sender(http.clone(), cfg.url.clone(), sess.clone(), st.clone(), rx)));
    *CURRENT.lock().unwrap() = Some(st.clone());
    let mut seen: HashMap<String, i64> = HashMap::new();
    let mut online = false;
    let mut backoff = 1u64;

    loop {
        let res = http
            .get(format!("{}/api/recv", cfg.url))
            .header("x-lpr-auth", &sess.auth)
            // First poll returns quickly so we can report "connected" right away.
            .query(&[("ch", sess.ch.as_str()), ("side", "agent"), ("wait", if online { "25" } else { "1" })])
            .timeout(Duration::from_secs(45))
            .send()
            .await;
        let msgs: Vec<String> = match res {
            Ok(r) if r.status().is_success() => match r.json::<Value>().await {
                Ok(v) => serde_json::from_value(v["msgs"].clone()).unwrap_or_default(),
                Err(e) => {
                    log!("bad relay response: {e}");
                    vec![]
                }
            },
            Ok(r) => {
                log!("relay error: {} (retrying in {backoff}s)", r.status());
                online = false;
                ui::SHARED.relay.store(ui::RELAY_OFFLINE, Ordering::Relaxed);
                ui::repaint();
                tokio::time::sleep(Duration::from_secs(backoff)).await;
                backoff = (backoff * 2).min(30);
                continue;
            }
            Err(e) => {
                log!("relay unreachable: {e} (retrying in {backoff}s)");
                online = false;
                ui::SHARED.relay.store(ui::RELAY_OFFLINE, Ordering::Relaxed);
                ui::repaint();
                tokio::time::sleep(Duration::from_secs(backoff)).await;
                backoff = (backoff * 2).min(30);
                continue;
            }
        };
        if !online {
            log!("● connected to relay, waiting for commands");
            online = true;
            ui::SHARED.relay.store(ui::RELAY_ONLINE, Ordering::Relaxed);
            ui::repaint();
        }
        backoff = 1;

        let now = now_ms();
        seen.retain(|_, t| now - *t < CLOCK_SKEW_MS + 10_000);
        for w in msgs {
            let Ok(m) = sess.open(&w) else {
                log!("dropped a message that failed authentication");
                continue;
            };
            // Replay protection: fresh timestamp + unseen nonce.
            let t = m["t"].as_i64().unwrap_or(0);
            let n = str_arg(&m, "n").to_string();
            if (now - t).abs() > CLOCK_SKEW_MS || n.is_empty() || seen.contains_key(&n) {
                log!("dropped a stale or replayed message");
                continue;
            }
            seen.insert(n, t);
            ui::SHARED.last_browser.store(now, Ordering::Relaxed);
            // The mailbox name is inside the authenticated ciphertext, so only the paired browser can set it.
            if let Some(b) = m["mb"].as_str().filter(|b| b.len() == 17 && b.starts_with('b')) {
                *st.mailbox.lock().unwrap() = b.to_string();
                let id = str_arg(&m, "id");
                if !id.is_empty() && !matches!(str_arg(&m, "op"), "pty-in" | "pty-resize") {
                    let mut r = st.routes.lock().unwrap();
                    if r.len() > 10_000 { r.clear(); } // runaway guard
                    r.insert(id.to_string(), b.to_string());
                }
            }
            dispatch(m, &st);
        }
    }
}

