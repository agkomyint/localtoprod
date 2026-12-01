//! Remote screen: live view + mouse/keyboard control over a dedicated WebRTC
//! data channel labelled "screen" (DTLS-encrypted, authenticated through the
//! E2E relay handshake like the main channel).
//!
//! Video: the primary monitor is split into 128px tiles; only tiles whose
//! pixels changed since the last frame are JPEG-encoded and sent, so a still
//! desktop costs ~nothing. The browser acks each frame after drawing it and we
//! keep at most 2 frames in flight, so the frame rate adapts to the link.
//!
//! Wire format (binary, agent -> browser, each message <= 60 KB):
//!   [1][frame u32] then repeated { x u16, y u16, w u16, h u16, len u32, jpeg }
//!   [2][frame u32][width u16][height u16][cursor x i16][cursor y i16]
//! Browser -> agent: JSON text, see `on_text`.

use serde_json::Value;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use webrtc::data_channel::{DataChannel, DataChannelEvent};

const TILE: usize = 128;
const MSG_MAX: usize = 60_000;
const MAX_IN_FLIGHT: u32 = 2;

/// Number of browsers currently watching (shown in the agent window).
pub static VIEWERS: AtomicU32 = AtomicU32::new(0);

struct Ctl {
    alive: AtomicBool,
    acked: AtomicU32,
    keyframe: AtomicBool,
    quality: AtomicU8,
    fps: AtomicU8,
    /// CODEC_JPEG (tiles) or CODEC_H264 (browser decodes with WebCodecs).
    codec: AtomicU8,
}

const CODEC_JPEG: u8 = 0;
const CODEC_H264: u8 = 1;

pub async fn serve(dc: Arc<dyn DataChannel>) {
    let ctl = Arc::new(Ctl {
        alive: AtomicBool::new(true),
        acked: AtomicU32::new(0),
        keyframe: AtomicBool::new(true),
        quality: AtomicU8::new(70),
        fps: AtomicU8::new(20),
        codec: AtomicU8::new(CODEC_JPEG),
    });
    let mut input = Input::default();
    let mut capture: Option<std::thread::JoinHandle<()>> = None;

    while let Some(ev) = dc.poll().await {
        match ev {
            DataChannelEvent::OnOpen => {
                if !cfg!(windows) {
                    let _ = dc.send_text(r#"{"err":"Screen sharing is only supported on Windows for now."}"#).await;
                    continue;
                }
                VIEWERS.fetch_add(1, Ordering::SeqCst);
                crate::ui::repaint();
                log!("▣ screen viewing started");
                let (dc2, ctl2, rt) = (dc.clone(), ctl.clone(), tokio::runtime::Handle::current());
                capture = Some(std::thread::spawn(move || capture_loop(dc2, ctl2, rt)));
            }
            DataChannelEvent::OnMessage(msg) => {
                if let Ok(m) = serde_json::from_slice::<Value>(&msg.data) {
                    on_text(&m, &ctl, &mut input);
                }
            }
            DataChannelEvent::OnClose => break,
            _ => {}
        }
    }
    ctl.alive.store(false, Ordering::SeqCst);
    input.release_all();
    if let Some(h) = capture {
        let _ = tokio::task::spawn_blocking(move || h.join()).await;
        VIEWERS.fetch_sub(1, Ordering::SeqCst);
        crate::ui::repaint();
        log!("□ screen viewing ended");
    }
}

/// Browser -> agent messages:
///   {"t":"ack","f":n} {"t":"key"} (send everything) {"t":"cfg","q":1-95,"fps":1-30}
///   {"t":"m","x":0..1,"y":0..1}          pointer move
///   {"t":"b","b":0|1|2,"d":bool,"x","y"} button (left, middle, right)
///   {"t":"w","dx":n,"dy":n}              wheel, 120 = one notch
///   {"t":"k","c":"KeyA","d":bool}        key by physical position (KeyboardEvent.code)
fn on_text(m: &Value, ctl: &Ctl, input: &mut Input) {
    let f = |k: &str| m[k].as_f64().unwrap_or(0.0);
    match m["t"].as_str().unwrap_or("") {
        "ack" => ctl.acked.store(m["f"].as_u64().unwrap_or(0) as u32, Ordering::SeqCst),
        "key" => ctl.keyframe.store(true, Ordering::SeqCst),
        "cfg" => {
            if let Some(q) = m["q"].as_u64() {
                ctl.quality.store(q.clamp(10, 95) as u8, Ordering::SeqCst);
            }
            if let Some(r) = m["fps"].as_u64() {
                ctl.fps.store(r.clamp(1, 60) as u8, Ordering::SeqCst);
            }
            if let Some(c) = m["codec"].as_str() {
                ctl.codec.store(if c == "h264" { CODEC_H264 } else { CODEC_JPEG }, Ordering::SeqCst);
            }
            ctl.keyframe.store(true, Ordering::SeqCst);
        }
        "m" => input.mouse_move(f("x"), f("y")),
        "b" => input.button(m["b"].as_u64().unwrap_or(0) as u8, m["d"].as_bool().unwrap_or(false), f("x"), f("y")),
        "w" => input.wheel(f("dx") as i32, f("dy") as i32),
        "k" => input.key(m["c"].as_str().unwrap_or(""), m["d"].as_bool().unwrap_or(false)),
        _ => {}
    }
}

// ---------------- capture + encode ----------------

fn capture_loop(dc: Arc<dyn DataChannel>, ctl: Arc<Ctl>, rt: tokio::runtime::Handle) {
    let mut grab = match win::Grabber::new() {
        Ok(g) => g,
        Err(e) => {
            log!("screen capture unavailable: {e}");
            let _ = rt.block_on(dc.send_text(&format!(r#"{{"err":"screen capture failed: {e}"}}"#)));
            return;
        }
    };
    let mut prev: Vec<u8> = vec![];
    let mut prev_cursor = (i16::MIN, i16::MIN);
    let mut frame: u32 = 0;
    let mut last = Instant::now() - Duration::from_secs(1);
    let mut waiting_since = Instant::now();
    let mut h264: Option<H264> = None;

    while ctl.alive.load(Ordering::SeqCst) {
        // Flow control: wait for the browser to draw what we sent.
        if frame.wrapping_sub(ctl.acked.load(Ordering::SeqCst)) >= MAX_IN_FLIGHT {
            if waiting_since.elapsed() > Duration::from_secs(4) {
                ctl.acked.store(frame, Ordering::SeqCst); // lost acks: resync
                ctl.keyframe.store(true, Ordering::SeqCst);
            }
            std::thread::sleep(Duration::from_millis(4));
            continue;
        }
        let interval = Duration::from_millis(1000 / ctl.fps.load(Ordering::SeqCst).max(1) as u64);
        let since = last.elapsed();
        if since < interval {
            std::thread::sleep(interval - since);
        }
        last = Instant::now();

        let (w, h) = match grab.capture() {
            Ok(s) => s,
            Err(_) => {
                // Lock screen / UAC secure desktop can't be captured by a user process.
                std::thread::sleep(Duration::from_millis(500));
                continue;
            }
        };
        let px = grab.pixels();
        let force = ctl.keyframe.swap(false, Ordering::SeqCst) || prev.len() != px.len();
        let cursor = win::cursor_pos(grab.origin());
        let q = ctl.quality.load(Ordering::SeqCst);
        let use_h264 = ctl.codec.load(Ordering::SeqCst) == CODEC_H264 && h264.as_ref().map_or(true, |e| e.ok);

        let mut msgs = vec![];
        let next = frame.wrapping_add(1);
        // Frame-end flag: 0 = JPEG tiles, 1 = H.264 delta, 2 = H.264 keyframe.
        let mut kind = 0u8;
        if use_h264 {
            let changed = force || px != &prev[..];
            if !changed && cursor == prev_cursor {
                continue;
            }
            if changed {
                let enc = h264.get_or_insert_with(|| H264::new(q));
                if enc.quality != q {
                    *enc = H264::new(q);
                }
                match enc.encode(px, w, h, force) {
                    Some((data, key)) => {
                        kind = if key { 2 } else { 1 };
                        for part in data.chunks(MSG_MAX - 5) {
                            let mut m = start(3, next);
                            m.extend_from_slice(part);
                            msgs.push(m);
                        }
                    }
                    None if !enc.ok => {
                        // Encoder unusable: tell the browser and fall back to tiles.
                        let _ = rt.block_on(dc.send_text(r#"{"codec":"jpeg"}"#));
                        ctl.codec.store(CODEC_JPEG, Ordering::SeqCst);
                        ctl.keyframe.store(true, Ordering::SeqCst);
                        continue;
                    }
                    None => {} // encoder skipped this frame; still send the cursor
                }
                prev.clear();
                prev.extend_from_slice(px);
            }
        } else {
            h264 = None;
            let dirty = dirty_tiles(px, if force { None } else { Some(&prev) }, w, h);
            if dirty.is_empty() && cursor == prev_cursor {
                continue;
            }
            prev.clear();
            prev.extend_from_slice(px);
            let tiles = encode_tiles(&prev, w, &dirty, q);
            let mut cur = start(1, next);
            for (r, jpg) in &tiles {
                if cur.len() + 12 + jpg.len() > MSG_MAX && cur.len() > 5 {
                    msgs.push(std::mem::replace(&mut cur, start(1, next)));
                }
                for v in [r.x, r.y, r.w, r.h] {
                    cur.extend_from_slice(&(v as u16).to_le_bytes());
                }
                cur.extend_from_slice(&(jpg.len() as u32).to_le_bytes());
                cur.extend_from_slice(jpg);
            }
            if cur.len() > 5 {
                msgs.push(cur);
            }
        }
        prev_cursor = cursor;
        frame = next;
        let mut end = start(2, frame);
        end.extend_from_slice(&(w as u16).to_le_bytes());
        end.extend_from_slice(&(h as u16).to_le_bytes());
        end.extend_from_slice(&cursor.0.to_le_bytes());
        end.extend_from_slice(&cursor.1.to_le_bytes());
        end.push(kind);
        msgs.push(end);

        let ok = rt.block_on(async {
            for m in msgs {
                if dc.send(bytes::BytesMut::from(&m[..])).await.is_err() {
                    return false;
                }
            }
            true
        });
        if !ok {
            break;
        }
        waiting_since = Instant::now();
    }
}

/// Software H.264 (OpenH264, screen-content mode). Annex-B output, constrained
/// baseline, no B-frames, so every input frame decodes immediately.
struct H264 {
    enc: Option<openh264::encoder::Encoder>,
    yuv: Option<openh264::formats::YUVBuffer>,
    crop: Vec<u8>,
    quality: u8,
    ok: bool,
}

impl H264 {
    fn new(quality: u8) -> Self {
        use openh264::encoder::*;
        // Quality 40/70/90 -> roughly 2 / 6 / 10 Mbit/s at 1080p.
        let bps = (quality as u32).pow(2) * 1_200;
        let cfg = EncoderConfig::new()
            .usage_type(UsageType::ScreenContentRealTime)
            .rate_control_mode(RateControlMode::Bitrate)
            .bitrate(BitRate::from_bps(bps))
            .max_frame_rate(FrameRate::from_hz(30.0))
            .skip_frames(false)
            .complexity(Complexity::Low)
            .num_threads(std::thread::available_parallelism().map(|n| n.get() as u16).unwrap_or(4).min(4))
            .intra_frame_period(IntraFramePeriod::from_num_frames(0));
        let enc = Encoder::with_api_config(openh264::OpenH264API::from_source(), cfg)
            .map_err(|e| log!("H.264 encoder unavailable: {e}"))
            .ok();
        let ok = enc.is_some();
        Self { enc, yuv: None, crop: vec![], quality, ok }
    }

    /// Returns (annex-b bytes, is_keyframe), or None if nothing was produced.
    fn encode(&mut self, px: &[u8], w: usize, h: usize, key: bool) -> Option<(Vec<u8>, bool)> {
        use openh264::encoder::FrameType;
        use openh264::formats::{BgraSliceU8, YUVBuffer};
        let enc = self.enc.as_mut()?;
        // 4:2:0 needs even dimensions; drop the odd last column/row if any.
        let (ew, eh) = (w & !1, h & !1);
        if ew < 16 || eh < 16 {
            return None;
        }
        let src: &[u8] = if ew == w && eh == h {
            px
        } else {
            self.crop.clear();
            for y in 0..eh {
                self.crop.extend_from_slice(&px[y * w * 4..y * w * 4 + ew * 4]);
            }
            &self.crop
        };
        let bgra = BgraSliceU8::new(src, (ew, eh));
        match &mut self.yuv {
            Some(y) if openh264::formats::YUVSource::dimensions(y) == (ew, eh) => y.read_bgra8(bgra),
            slot => *slot = Some(YUVBuffer::from_bgra8_source(bgra)),
        }
        if key {
            enc.force_intra_frame();
        }
        match enc.encode(self.yuv.as_ref()?) {
            Ok(bs) => {
                let t = bs.frame_type();
                let data = bs.to_vec();
                if data.is_empty() || matches!(t, FrameType::Skip | FrameType::Invalid) {
                    return None;
                }
                Some((data, matches!(t, FrameType::IDR | FrameType::I)))
            }
            Err(e) => {
                log!("H.264 encode failed: {e}");
                self.ok = false;
                None
            }
        }
    }
}

fn start(kind: u8, frame: u32) -> Vec<u8> {
    let mut v = Vec::with_capacity(MSG_MAX);
    v.push(kind);
    v.extend_from_slice(&frame.to_le_bytes());
    v
}

#[derive(Clone, Copy)]
struct Rect {
    x: usize,
    y: usize,
    w: usize,
    h: usize,
}

fn dirty_tiles(px: &[u8], prev: Option<&[u8]>, w: usize, h: usize) -> Vec<Rect> {
    let stride = w * 4;
    let mut out = vec![];
    for ty in (0..h).step_by(TILE) {
        for tx in (0..w).step_by(TILE) {
            let r = Rect { x: tx, y: ty, w: TILE.min(w - tx), h: TILE.min(h - ty) };
            let changed = match prev {
                None => true,
                Some(p) => (r.y..r.y + r.h).any(|y| {
                    let a = y * stride + r.x * 4;
                    px[a..a + r.w * 4] != p[a..a + r.w * 4]
                }),
            };
            if changed {
                out.push(r);
            }
        }
    }
    out
}

/// JPEG-encode tiles on all cores. Each result fits in one message.
fn encode_tiles(px: &[u8], w: usize, tiles: &[Rect], quality: u8) -> Vec<(Rect, Vec<u8>)> {
    let workers = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).clamp(1, 8);
    let per = tiles.len().div_ceil(workers).max(1);
    std::thread::scope(|s| {
        let jobs: Vec<_> = tiles
            .chunks(per)
            .map(|part| s.spawn(move || part.iter().map(|r| (*r, encode_one(px, w, *r, quality))).collect::<Vec<_>>()))
            .collect();
        jobs.into_iter().flat_map(|j| j.join().unwrap_or_default()).collect()
    })
}

fn encode_one(px: &[u8], w: usize, r: Rect, quality: u8) -> Vec<u8> {
    let stride = w * 4;
    let mut buf = Vec::with_capacity(r.w * r.h * 4);
    for y in r.y..r.y + r.h {
        let a = y * stride + r.x * 4;
        buf.extend_from_slice(&px[a..a + r.w * 4]);
    }
    let mut q = quality;
    loop {
        let mut out = vec![];
        let enc = jpeg_encoder::Encoder::new(&mut out, q);
        if enc.encode(&buf, r.w as u16, r.h as u16, jpeg_encoder::ColorType::Bgra).is_ok()
            && (out.len() + 32 < MSG_MAX || q <= 15)
        {
            return out;
        }
        q = q.saturating_sub(20).max(15);
    }
}

// ---------------- input ----------------

#[derive(Default)]
struct Input {
    keys: std::collections::HashSet<String>,
    buttons: [bool; 3],
}

impl Input {
    fn mouse_move(&mut self, x: f64, y: f64) {
        win::mouse(x, y, 0, 0);
    }
    fn button(&mut self, b: u8, down: bool, x: f64, y: f64) {
        let Some(slot) = self.buttons.get_mut(b as usize) else { return };
        *slot = down;
        win::mouse(x, y, win::button_flag(b, down), 0);
    }
    fn wheel(&mut self, dx: i32, dy: i32) {
        if dy != 0 {
            win::wheel(dy.clamp(-1200, 1200), false);
        }
        if dx != 0 {
            win::wheel(dx.clamp(-1200, 1200), true);
        }
    }
    fn key(&mut self, code: &str, down: bool) {
        if down {
            self.keys.insert(code.to_string());
        } else {
            self.keys.remove(code);
        }
        win::key(code, down);
    }
    /// Never leave Ctrl/Shift/mouse buttons stuck down when the viewer leaves.
    fn release_all(&mut self) {
        for k in std::mem::take(&mut self.keys) {
            win::key(&k, false);
        }
        for b in 0..3u8 {
            if std::mem::take(&mut self.buttons[b as usize]) {
                win::mouse_rel_button(b);
            }
        }
    }
}

// ---------------- Windows: GDI capture + SendInput ----------------

#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    type H = *mut c_void;

    #[repr(C)]
    struct BitmapInfoHeader {
        size: u32,
        width: i32,
        height: i32,
        planes: u16,
        bit_count: u16,
        compression: u32,
        size_image: u32,
        x_ppm: i32,
        y_ppm: i32,
        clr_used: u32,
        clr_important: u32,
    }
    #[repr(C)]
    struct BitmapInfo {
        header: BitmapInfoHeader,
        colors: [u32; 1],
    }
    #[repr(C)]
    #[derive(Default)]
    struct Point {
        x: i32,
        y: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MouseInput {
        dx: i32,
        dy: i32,
        data: u32,
        flags: u32,
        time: u32,
        extra: usize,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct KeybdInput {
        vk: u16,
        scan: u16,
        flags: u32,
        time: u32,
        extra: usize,
    }
    #[repr(C)]
    union InputUnion {
        mi: MouseInput,
        ki: KeybdInput,
    }
    #[repr(C)]
    struct Input {
        kind: u32,
        u: InputUnion,
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetDC(hwnd: H) -> H;
        fn ReleaseDC(hwnd: H, dc: H) -> i32;
        fn GetSystemMetrics(i: i32) -> i32;
        fn GetCursorPos(p: *mut Point) -> i32;
        fn SendInput(n: u32, inputs: *const Input, size: i32) -> u32;
    }
    #[link(name = "gdi32")]
    extern "system" {
        fn CreateCompatibleDC(dc: H) -> H;
        fn DeleteDC(dc: H) -> i32;
        fn CreateDIBSection(dc: H, bmi: *const BitmapInfo, usage: u32, bits: *mut *mut c_void, sec: H, off: u32) -> H;
        fn SelectObject(dc: H, obj: H) -> H;
        fn DeleteObject(obj: H) -> i32;
        fn BitBlt(dst: H, x: i32, y: i32, w: i32, h: i32, src: H, sx: i32, sy: i32, rop: u32) -> i32;
    }

    const SRCCOPY: u32 = 0x00CC_0020;
    const CAPTUREBLT: u32 = 0x4000_0000;

    /// Primary-monitor grabber. GDI BitBlt: works everywhere, ~10-20 ms per
    /// 1080p frame. (DXGI Desktop Duplication is the faster upgrade path.)
    pub struct Grabber {
        screen: H,
        mem: H,
        bmp: H,
        bits: *mut u8,
        w: usize,
        h: usize,
    }
    unsafe impl Send for Grabber {}

    impl Grabber {
        pub fn new() -> Result<Self, String> {
            let screen = unsafe { GetDC(std::ptr::null_mut()) };
            if screen.is_null() {
                return Err("GetDC failed".into());
            }
            let mem = unsafe { CreateCompatibleDC(screen) };
            Ok(Self { screen, mem, bmp: std::ptr::null_mut(), bits: std::ptr::null_mut(), w: 0, h: 0 })
        }

        fn ensure(&mut self, w: usize, h: usize) -> Result<(), String> {
            if w == self.w && h == self.h && !self.bmp.is_null() {
                return Ok(());
            }
            unsafe {
                if !self.bmp.is_null() {
                    DeleteObject(self.bmp);
                }
                let bmi = BitmapInfo {
                    header: BitmapInfoHeader {
                        size: std::mem::size_of::<BitmapInfoHeader>() as u32,
                        width: w as i32,
                        height: -(h as i32), // top-down rows
                        planes: 1,
                        bit_count: 32,
                        compression: 0,
                        size_image: 0,
                        x_ppm: 0,
                        y_ppm: 0,
                        clr_used: 0,
                        clr_important: 0,
                    },
                    colors: [0],
                };
                let mut bits: *mut c_void = std::ptr::null_mut();
                self.bmp = CreateDIBSection(self.mem, &bmi, 0, &mut bits, std::ptr::null_mut(), 0);
                if self.bmp.is_null() || bits.is_null() {
                    return Err("CreateDIBSection failed".into());
                }
                SelectObject(self.mem, self.bmp);
                self.bits = bits as *mut u8;
            }
            self.w = w;
            self.h = h;
            Ok(())
        }

        /// Grab the primary monitor; returns its size in pixels.
        pub fn capture(&mut self) -> Result<(usize, usize), String> {
            let w = unsafe { GetSystemMetrics(0) }.max(1) as usize; // SM_CXSCREEN
            let h = unsafe { GetSystemMetrics(1) }.max(1) as usize; // SM_CYSCREEN
            self.ensure(w, h)?;
            let ok = unsafe { BitBlt(self.mem, 0, 0, w as i32, h as i32, self.screen, 0, 0, SRCCOPY | CAPTUREBLT) };
            if ok == 0 {
                return Err("BitBlt failed (secure desktop?)".into());
            }
            Ok((w, h))
        }

        pub fn pixels(&self) -> &[u8] {
            unsafe { std::slice::from_raw_parts(self.bits, self.w * self.h * 4) }
        }

        pub fn origin(&self) -> (i32, i32) {
            (0, 0)
        }
    }

    impl Drop for Grabber {
        fn drop(&mut self) {
            unsafe {
                if !self.bmp.is_null() {
                    DeleteObject(self.bmp);
                }
                DeleteDC(self.mem);
                ReleaseDC(std::ptr::null_mut(), self.screen);
            }
        }
    }

    pub fn cursor_pos(origin: (i32, i32)) -> (i16, i16) {
        let mut p = Point::default();
        if unsafe { GetCursorPos(&mut p) } == 0 {
            return (-1, -1);
        }
        ((p.x - origin.0).clamp(-32768, 32767) as i16, (p.y - origin.1).clamp(-32768, 32767) as i16)
    }

    fn send(inputs: &[Input]) {
        unsafe { SendInput(inputs.len() as u32, inputs.as_ptr(), std::mem::size_of::<Input>() as i32) };
    }

    fn mouse_input(dx: i32, dy: i32, data: u32, flags: u32) -> Input {
        Input { kind: 0, u: InputUnion { mi: MouseInput { dx, dy, data, flags, time: 0, extra: 0 } } }
    }

    const MOVE: u32 = 0x0001;
    const ABSOLUTE: u32 = 0x8000;

    pub fn button_flag(b: u8, down: bool) -> u32 {
        match (b, down) {
            (0, true) => 0x0002,
            (0, false) => 0x0004,
            (2, true) => 0x0008,
            (2, false) => 0x0010,
            (1, true) => 0x0020,
            (1, false) => 0x0040,
            _ => 0,
        }
    }

    /// Absolute move on the primary monitor (x, y in 0..1), plus optional button flags.
    pub fn mouse(x: f64, y: f64, extra: u32, data: u32) {
        let ax = (x.clamp(0.0, 1.0) * 65535.0).round() as i32;
        let ay = (y.clamp(0.0, 1.0) * 65535.0).round() as i32;
        send(&[mouse_input(ax, ay, data, MOVE | ABSOLUTE | extra)]);
    }

    pub fn mouse_rel_button(b: u8) {
        send(&[mouse_input(0, 0, 0, button_flag(b, false))]);
    }

    pub fn wheel(delta: i32, horizontal: bool) {
        send(&[mouse_input(0, 0, delta as u32, if horizontal { 0x1000 } else { 0x0800 })]);
    }

    /// Press/release by physical key position, so the remote keyboard layout applies.
    pub fn key(code: &str, down: bool) {
        let Some((scan, ext)) = scancode(code) else { return };
        let mut flags = 0x0008; // KEYEVENTF_SCANCODE
        if ext {
            flags |= 0x0001;
        }
        if !down {
            flags |= 0x0002;
        }
        send(&[Input { kind: 1, u: InputUnion { ki: KeybdInput { vk: 0, scan, flags, time: 0, extra: 0 } } }]);
    }

    /// KeyboardEvent.code -> (set-1 scancode, extended).
    fn scancode(code: &str) -> Option<(u16, bool)> {
        const LETTERS: &[u8] = b"QWERTYUIOPASDFGHJKLZXCVBNM";
        const LETTER_SC: [u16; 26] = [
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1E, 0x1F, 0x20, 0x21, 0x22, 0x23, 0x24,
            0x25, 0x26, 0x2C, 0x2D, 0x2E, 0x2F, 0x30, 0x31, 0x32,
        ];
        if let Some(l) = code.strip_prefix("Key") {
            let c = *l.as_bytes().first()?;
            return LETTERS.iter().position(|&x| x == c).map(|i| (LETTER_SC[i], false));
        }
        if let Some(d) = code.strip_prefix("Digit") {
            let n: u16 = d.parse().ok()?;
            return Some((if n == 0 { 0x0B } else { 0x01 + n }, false));
        }
        if let Some(f) = code.strip_prefix('F') {
            if let Ok(n) = f.parse::<u16>() {
                return match n {
                    1..=10 => Some((0x3A + n, false)),
                    11 => Some((0x57, false)),
                    12 => Some((0x58, false)),
                    _ => None,
                };
            }
        }
        Some(match code {
            "Escape" => (0x01, false),
            "Minus" => (0x0C, false),
            "Equal" => (0x0D, false),
            "Backspace" => (0x0E, false),
            "Tab" => (0x0F, false),
            "BracketLeft" => (0x1A, false),
            "BracketRight" => (0x1B, false),
            "Enter" => (0x1C, false),
            "ControlLeft" => (0x1D, false),
            "Semicolon" => (0x27, false),
            "Quote" => (0x28, false),
            "Backquote" => (0x29, false),
            "ShiftLeft" => (0x2A, false),
            "Backslash" => (0x2B, false),
            "Comma" => (0x33, false),
            "Period" => (0x34, false),
            "Slash" => (0x35, false),
            "ShiftRight" => (0x36, false),
            "NumpadMultiply" => (0x37, false),
            "AltLeft" => (0x38, false),
            "Space" => (0x39, false),
            "CapsLock" => (0x3A, false),
            "NumLock" => (0x45, true),
            "ScrollLock" => (0x46, false),
            "Numpad7" => (0x47, false),
            "Numpad8" => (0x48, false),
            "Numpad9" => (0x49, false),
            "NumpadSubtract" => (0x4A, false),
            "Numpad4" => (0x4B, false),
            "Numpad5" => (0x4C, false),
            "Numpad6" => (0x4D, false),
            "NumpadAdd" => (0x4E, false),
            "Numpad1" => (0x4F, false),
            "Numpad2" => (0x50, false),
            "Numpad3" => (0x51, false),
            "Numpad0" => (0x52, false),
            "NumpadDecimal" => (0x53, false),
            "IntlBackslash" => (0x56, false),
            "NumpadEnter" => (0x1C, true),
            "ControlRight" => (0x1D, true),
            "NumpadDivide" => (0x35, true),
            "PrintScreen" => (0x37, true),
            "AltRight" => (0x38, true),
            "Home" => (0x47, true),
            "ArrowUp" => (0x48, true),
            "PageUp" => (0x49, true),
            "ArrowLeft" => (0x4B, true),
            "ArrowRight" => (0x4D, true),
            "End" => (0x4F, true),
            "ArrowDown" => (0x50, true),
            "PageDown" => (0x51, true),
            "Insert" => (0x52, true),
            "Delete" => (0x53, true),
            "MetaLeft" => (0x5B, true),
            "MetaRight" => (0x5C, true),
            "ContextMenu" => (0x5D, true),
            _ => return None,
        })
    }

    /// Capture real pixels on high-DPI screens instead of a scaled-down copy.
    pub fn dpi_aware() {
        #[link(name = "user32")]
        extern "system" {
            fn SetProcessDpiAwarenessContext(ctx: isize) -> i32;
        }
        unsafe { SetProcessDpiAwarenessContext(-4) }; // PER_MONITOR_AWARE_V2
    }
}

#[cfg(not(windows))]
mod win {
    pub struct Grabber;
    impl Grabber {
        pub fn new() -> Result<Self, String> {
            Err("not supported on this OS yet".into())
        }
        pub fn capture(&mut self) -> Result<(usize, usize), String> {
            Err("unsupported".into())
        }
        pub fn pixels(&self) -> &[u8] {
            &[]
        }
        pub fn origin(&self) -> (i32, i32) {
            (0, 0)
        }
    }
    pub fn cursor_pos(_: (i32, i32)) -> (i16, i16) {
        (-1, -1)
    }
    pub fn button_flag(_: u8, _: bool) -> u32 {
        0
    }
    pub fn mouse(_: f64, _: f64, _: u32, _: u32) {}
    pub fn mouse_rel_button(_: u8) {}
    pub fn wheel(_: i32, _: bool) {}
    pub fn key(_: &str, _: bool) {}
    pub fn dpi_aware() {}
}

pub use win::dpi_aware;
