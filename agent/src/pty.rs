//! Interactive terminal sessions (ConPTY on Windows, openpty on Linux/macOS).
//! One live session at a time; a browser reload re-attaches to it and gets the
//! recent scrollback replayed.

use crate::Tx;
use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use portable_pty::{native_pty_system, ChildKiller, CommandBuilder, MasterPty, PtySize};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const SCROLLBACK: usize = 128 * 1024;
const OUT_CHUNK: usize = 16 * 1024;

pub struct Pty {
    writer: Mutex<Box<dyn Write + Send>>,
    master: Mutex<Box<dyn MasterPty + Send>>,
    killer: Mutex<Box<dyn ChildKiller + Send + Sync>>,
    scroll: Mutex<VecDeque<u8>>,
}

pub type Ptys = Arc<Mutex<HashMap<String, Arc<Pty>>>>;

fn size(cols: u16, rows: u16) -> PtySize {
    PtySize { cols: cols.clamp(2, 1000), rows: rows.clamp(2, 1000), pixel_width: 0, pixel_height: 0 }
}

fn shell() -> CommandBuilder {
    if cfg!(windows) {
        let exe = if which("pwsh.exe") { "pwsh.exe" } else { "powershell.exe" };
        let mut c = CommandBuilder::new(exe);
        c.arg("-NoLogo");
        c
    } else {
        let sh = std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".into());
        let mut c = CommandBuilder::new(sh);
        c.arg("-l");
        c
    }
}

fn which(exe: &str) -> bool {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d.join(exe).is_file()))
        .unwrap_or(false)
}

fn send_bytes(tx: &Tx, id: &str, bytes: &[u8]) {
    for chunk in bytes.chunks(OUT_CHUNK) {
        let _ = tx.send(json!({ "id": id, "kind": "pty", "data": STANDARD.encode(chunk) }));
    }
}

pub fn open(m: &Value, tx: &Tx, ptys: &Ptys, home: &Path) -> Result<Value> {
    let id = m["pty"].as_str().unwrap_or("").to_string();
    let cols = m["cols"].as_u64().unwrap_or(80) as u16;
    let rows = m["rows"].as_u64().unwrap_or(24) as u16;

    // Re-attach after a reload: replay scrollback and fit the new window.
    if let Some(p) = ptys.lock().unwrap().get(&id).cloned() {
        let buf: Vec<u8> = p.scroll.lock().unwrap().iter().copied().collect();
        send_bytes(tx, &id, &buf);
        let _ = p.master.lock().unwrap().resize(size(cols, rows));
        return Ok(json!({ "reattached": true }));
    }

    // Single session: close any other one first.
    for (_, old) in ptys.lock().unwrap().drain() {
        let _ = old.killer.lock().unwrap().kill();
    }

    let pair = native_pty_system().openpty(size(cols, rows)).context("openpty failed")?;
    let mut cmd = shell();
    let cwd = m["cwd"].as_str().filter(|s| !s.is_empty()).map(Into::into).unwrap_or(home.to_path_buf());
    cmd.cwd(cwd);
    cmd.env("TERM", "xterm-256color");
    cmd.env("COLORTERM", "truecolor");
    let mut child = pair.slave.spawn_command(cmd).context("failed to start shell")?;
    drop(pair.slave);

    let mut reader = pair.master.try_clone_reader()?;
    let pty = Arc::new(Pty {
        writer: Mutex::new(pair.master.take_writer()?),
        killer: Mutex::new(child.clone_killer()),
        master: Mutex::new(pair.master),
        scroll: Mutex::new(VecDeque::with_capacity(SCROLLBACK)),
    });
    ptys.lock().unwrap().insert(id.clone(), pty.clone());
    log!("  ▶ terminal session opened ({cols}x{rows})");

    // Output pump (blocking reads → OS thread).
    {
        let (tx, id, pty) = (tx.clone(), id.clone(), pty.clone());
        std::thread::spawn(move || {
            let mut buf = vec![0u8; OUT_CHUNK];
            loop {
                let n = match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                {
                    let mut s = pty.scroll.lock().unwrap();
                    s.extend(&buf[..n]);
                    let excess = s.len().saturating_sub(SCROLLBACK);
                    s.drain(..excess);
                }
                send_bytes(&tx, &id, &buf[..n]);
            }
        });
    }
    // Exit watcher.
    {
        let (tx, ptys) = (tx.clone(), ptys.clone());
        std::thread::spawn(move || {
            let code = child.wait().map(|s| s.exit_code()).unwrap_or(1);
            std::thread::sleep(Duration::from_millis(150)); // let trailing output flush
            let mut map = ptys.lock().unwrap();
            if map.get(&id).is_some_and(|p| Arc::ptr_eq(p, &pty)) {
                map.remove(&id);
            }
            drop(map);
            let _ = tx.send(json!({ "id": id, "kind": "pty-exit", "code": code }));
            log!("  ■ terminal session ended (exit {code})");
        });
    }
    Ok(json!({ "reattached": false }))
}

fn get(m: &Value, ptys: &Ptys) -> Result<Arc<Pty>> {
    let id = m["pty"].as_str().unwrap_or("");
    ptys.lock().unwrap().get(id).cloned().ok_or_else(|| anyhow!("no such terminal"))
}

pub fn input(m: &Value, ptys: &Ptys) -> Result<()> {
    let p = get(m, ptys)?;
    let mut w = p.writer.lock().unwrap();
    w.write_all(m["data"].as_str().unwrap_or("").as_bytes())?;
    w.flush()?;
    Ok(())
}

pub fn resize(m: &Value, ptys: &Ptys) -> Result<()> {
    let p = get(m, ptys)?;
    let cols = m["cols"].as_u64().unwrap_or(80) as u16;
    let rows = m["rows"].as_u64().unwrap_or(24) as u16;
    p.master.lock().unwrap().resize(size(cols, rows))?;
    Ok(())
}

/// End every terminal session (used by Stop).
pub fn kill_all(ptys: &Ptys) {
    for (_, p) in ptys.lock().unwrap().drain() {
        let _ = p.killer.lock().unwrap().kill();
    }
}

pub fn close(m: &Value, ptys: &Ptys) -> Result<Value> {
    let p = get(m, ptys)?;
    let _ = p.killer.lock().unwrap().kill();
    Ok(json!({}))
}
