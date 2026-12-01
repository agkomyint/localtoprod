//! Built-in updater. Checks GitHub for a signed `latest.json`, and on request
//! downloads the new build, verifies it, swaps the exe and restarts.
//!
//! Trust: the manifest is signed with an Ed25519 key that only the maintainer
//! holds (scripts/sign_release.py). The signature covers the version and the
//! file's SHA-256, so a compromised GitHub account, CDN or network can't push a
//! build this agent will run, and can't roll it back to an older version.

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::sync::Mutex;
use std::time::Duration;

/// Public half of the release signing key.
const PUBLIC_KEY: &str = "GScxkNhf6HlUUc+wpzXWAihEJppJEvKbzdKCnCJUrtE=";
const MANIFEST_URL: &str = "https://github.com/agkomyint/localtoprod/releases/latest/download/latest.json";
pub const CURRENT: &str = env!("CARGO_PKG_VERSION");
#[cfg(windows)]
const PLATFORM: &str = "windows-x64";
#[cfg(not(windows))]
const PLATFORM: &str = "unsupported";

#[derive(Deserialize, Clone)]
pub struct Manifest {
    pub version: String,
    platform: String,
    url: String,
    sha256: String,
    size: u64,
    #[serde(default)]
    pub notes: String,
    sig: String,
}

#[derive(Clone)]
pub enum State {
    Idle,
    Checking,
    UpToDate,
    Available(Manifest),
    Downloading { version: String, done: u64, total: u64 },
    Failed(String),
}

pub static STATE: Mutex<State> = Mutex::new(State::Idle);

fn set(s: State) {
    *STATE.lock().unwrap() = s;
    crate::ui::repaint();
}

pub fn state() -> State {
    STATE.lock().unwrap().clone()
}

fn parse(v: &str) -> Vec<u64> {
    v.trim_start_matches('v').split(['.', '-']).take(3).map(|p| p.parse().unwrap_or(0)).collect()
}

fn newer(a: &str, b: &str) -> bool {
    parse(a) > parse(b)
}

fn verify(m: &Manifest) -> Result<()> {
    if m.platform != PLATFORM {
        bail!("update is for {}, this is {PLATFORM}", m.platform);
    }
    if m.sha256.len() != 64 || !m.sha256.bytes().all(|c| c.is_ascii_hexdigit()) {
        bail!("bad hash in update manifest");
    }
    if !(m.url.starts_with("https://") || m.url.starts_with("http://127.0.0.1:")) {
        bail!("update URL isn't https");
    }
    let key = base64::engine::general_purpose::STANDARD.decode(PUBLIC_KEY)?;
    let sig = base64::engine::general_purpose::STANDARD.decode(&m.sig).context("bad signature encoding")?;
    let msg = format!("localtoprod-update-v1\n{}\n{}\n{}", m.platform, m.version, m.sha256.to_ascii_lowercase());
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key)
        .verify(msg.as_bytes(), &sig)
        .map_err(|_| anyhow!("update signature is invalid. Not installing it"))
}

fn client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .user_agent(concat!("localtoprod-agent/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(15))
        .build()?)
}

/// Check once. Quiet about network errors when `quiet` (background checks).
pub async fn check(quiet: bool) {
    if matches!(state(), State::Downloading { .. }) {
        return;
    }
    if !quiet {
        set(State::Checking);
    }
    let r: Result<Option<Manifest>> = async {
        // Override for testing only; whatever it serves must still be signed.
        let url = std::env::var("LOCALTOPROD_UPDATE_MANIFEST").unwrap_or_else(|_| MANIFEST_URL.into());
        let resp = client()?.get(url).timeout(Duration::from_secs(30)).send().await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None); // no signed release published yet
        }
        let m: Manifest = resp.error_for_status()?.json().await.context("bad update manifest")?;
        verify(&m)?;
        Ok(newer(&m.version, CURRENT).then_some(m))
    }
    .await;
    match r {
        Ok(Some(m)) => {
            crate::ui::push(format!("update available: v{} (you have v{CURRENT})", m.version));
            set(State::Available(m));
        }
        Ok(None) => {
            if !quiet || matches!(state(), State::Checking) {
                set(State::UpToDate);
            }
        }
        Err(e) if quiet => eprintln!("update check failed: {e:#}"),
        Err(e) => set(State::Failed(format!("Couldn't check for updates: {e:#}"))),
    }
}

/// Background: check shortly after start, then every 6 hours.
pub async fn background() {
    cleanup_old();
    tokio::time::sleep(Duration::from_secs(5)).await;
    loop {
        check(true).await;
        tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
    }
}

/// Remove the previous exe left behind by an update (it was still running then).
pub fn cleanup_old() {
    if let Ok(exe) = std::env::current_exe() {
        let _ = std::fs::remove_file(exe.with_extension("old"));
    }
}

/// `localtoprod --update`: check and install from the command line, no restart.
pub async fn cli() -> Result<()> {
    println!("localtoprod v{CURRENT}: checking for updates…");
    check(false).await;
    match state() {
        State::Available(m) => {
            println!("installing v{}…", m.version);
            install_inner(&m, false).await?;
            println!("updated to v{}. Start localtoprod again to use it.", m.version);
        }
        State::Failed(e) => bail!("{e}"),
        _ => println!("already up to date."),
    }
    Ok(())
}

/// Download, verify, swap and restart. Only returns on failure.
pub async fn install(m: Manifest) {
    if let Err(e) = install_inner(&m, true).await {
        crate::ui::push(format!("update failed: {e:#}"));
        set(State::Failed(format!("Update failed: {e:#}")));
    }
}

async fn install_inner(m: &Manifest, restart: bool) -> Result<()> {
    verify(m)?;
    let exe = dunce::canonicalize(std::env::current_exe()?)?;
    let new_path = exe.with_extension("new");
    let old_path = exe.with_extension("old");
    crate::ui::push(format!("downloading v{}…", m.version));
    set(State::Downloading { version: m.version.clone(), done: 0, total: m.size });

    let mut resp = client()?.get(&m.url).timeout(Duration::from_secs(600)).send().await?.error_for_status()?;
    let mut buf = Vec::with_capacity(m.size as usize);
    let mut hasher = Sha256::new();
    while let Some(chunk) = resp.chunk().await? {
        hasher.update(&chunk);
        buf.extend_from_slice(&chunk);
        if buf.len() as u64 > m.size + 1024 * 1024 {
            bail!("download is larger than expected");
        }
        set(State::Downloading { version: m.version.clone(), done: buf.len() as u64, total: m.size });
    }
    let got = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect::<String>();
    if !got.eq_ignore_ascii_case(&m.sha256) {
        bail!("downloaded file doesn't match the signed hash. Not installing it");
    }

    std::fs::write(&new_path, &buf)
        .with_context(|| format!("can't write next to {} (no permission? move the app to a folder you own)", exe.display()))?;
    let _ = std::fs::remove_file(&old_path);
    // Windows can't overwrite a running exe, but it can rename it.
    std::fs::rename(&exe, &old_path).context("can't replace the running app")?;
    if let Err(e) = std::fs::rename(&new_path, &exe) {
        let _ = std::fs::rename(&old_path, &exe); // put the old one back
        return Err(e).context("can't move the new version into place");
    }
    if !restart {
        return Ok(());
    }
    crate::ui::push(format!("updated to v{}, restarting…", m.version));
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = std::process::Command::new(&exe).args(args).spawn() {
        let _ = std::fs::rename(&exe, &new_path);
        let _ = std::fs::rename(&old_path, &exe);
        return Err(e).context("couldn't start the new version");
    }
    std::process::exit(0);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn versions() {
        assert!(newer("0.3.0", "0.2.0"));
        assert!(newer("0.10.0", "0.9.9"));
        assert!(newer("1.0.0", "0.99.0"));
        assert!(!newer("0.2.0", "0.2.0"));
        assert!(!newer("0.1.9", "0.2.0"));
    }
}
