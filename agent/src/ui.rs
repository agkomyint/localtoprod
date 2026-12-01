//! Small desktop window for people who'd rather not use a terminal: shows
//! whether the agent is online, lets you open/copy/scan the pairing link,
//! reset it, and see recent activity. Closing the window stops the agent.

use eframe::egui::{self, Color32, CornerRadius, RichText, Stroke, Vec2};
use std::collections::VecDeque;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, Ordering};
use std::sync::{LazyLock, Mutex};

pub const RELAY_CONNECTING: u8 = 0;
pub const RELAY_ONLINE: u8 = 1;
pub const RELAY_OFFLINE: u8 = 2;
pub const RELAY_STOPPED: u8 = 3;

pub struct Shared {
    log: Mutex<VecDeque<String>>,
    pub relay: AtomicU8,
    pub direct: AtomicBool,
    /// Last time (ms) an authenticated message arrived from a browser.
    pub last_browser: AtomicI64,
    ctx: Mutex<Option<egui::Context>>,
}

pub static SHARED: LazyLock<Shared> = LazyLock::new(|| Shared {
    log: Mutex::new(VecDeque::new()),
    relay: AtomicU8::new(RELAY_CONNECTING),
    direct: AtomicBool::new(false),
    last_browser: AtomicI64::new(0),
    ctx: Mutex::new(None),
});

/// Print a line (terminal mode) and keep it for the window's activity list.
pub fn push(line: String) {
    let _ = writeln!(std::io::stdout(), "{line}");
    let ts = chrono_like_now();
    {
        let mut l = SHARED.log.lock().unwrap();
        l.push_back(format!("{ts}  {}", line.trim()));
        while l.len() > 300 {
            l.pop_front();
        }
    }
    repaint();
}

pub fn repaint() {
    if let Some(c) = SHARED.ctx.lock().unwrap().as_ref() {
        c.request_repaint();
    }
}

fn chrono_like_now() -> String {
    // Local wall-clock HH:MM:SS without pulling in a date crate.
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let off = local_offset_secs();
    let s = (secs as i64 + off).rem_euclid(86_400);
    format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

#[cfg(windows)]
fn local_offset_secs() -> i64 {
    #[repr(C)]
    struct Tzi {
        bias: i32,
        _rest: [u8; 168],
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetTimeZoneInformation(tzi: *mut Tzi) -> u32;
    }
    let mut t = Tzi { bias: 0, _rest: [0; 168] };
    let r = unsafe { GetTimeZoneInformation(&mut t) };
    // Bias in minutes, UTC = local + bias. Daylight bias ignored (close enough for a log).
    let _ = r;
    -(t.bias as i64) * 60
}
#[cfg(not(windows))]
fn local_offset_secs() -> i64 {
    0
}

pub struct App {
    link: String,
    host: String,
    relay_url: String,
    show_secret: bool,
    confirm_reset: bool,
    copied_at: f64,
    qr: Vec<bool>,
    qr_w: usize,
}

impl App {
    pub fn new(link: String, relay_url: String) -> Self {
        let (qr, qr_w) = match qrcode::QrCode::new(link.as_bytes()) {
            Ok(c) => (c.to_colors().into_iter().map(|c| c == qrcode::Color::Dark).collect(), c.width()),
            Err(_) => (vec![], 0),
        };
        let host = hostname::get().map(|h| h.to_string_lossy().into_owned()).unwrap_or_default();
        Self { link, host, relay_url, show_secret: false, confirm_reset: false, copied_at: -10.0, qr, qr_w }
    }

    fn draw_qr(&self, ui: &mut egui::Ui, size: f32) {
        let quiet = 3;
        let n = self.qr_w + quiet * 2;
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
        let p = ui.painter_at(rect);
        p.rect_filled(rect, CornerRadius::same(6), Color32::WHITE);
        let cell = size / n as f32;
        for y in 0..self.qr_w {
            for x in 0..self.qr_w {
                if self.qr[y * self.qr_w + x] {
                    let min = rect.min + Vec2::new((x + quiet) as f32 * cell, (y + quiet) as f32 * cell);
                    p.rect_filled(egui::Rect::from_min_size(min, Vec2::splat(cell + 0.5)), 0.0, Color32::BLACK);
                }
            }
        }
    }
}

const GREEN: Color32 = Color32::from_rgb(52, 199, 89);
const AMBER: Color32 = Color32::from_rgb(255, 176, 32);
const RED: Color32 = Color32::from_rgb(255, 95, 87);
const MUTED: Color32 = Color32::from_rgb(140, 146, 158);

fn card(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new()
        .fill(ui.visuals().faint_bg_color)
        .stroke(Stroke::new(1.0, ui.visuals().widgets.noninteractive.bg_stroke.color))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::same(14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        });
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        // Keep relative times ("2s ago") fresh even when nothing happens.
        ctx.request_repaint_after(std::time::Duration::from_secs(1));
        let now_ms = crate::now_ms();
        let relay = SHARED.relay.load(Ordering::Relaxed);
        let direct = SHARED.direct.load(Ordering::Relaxed);
        let browser_recent = now_ms - SHARED.last_browser.load(Ordering::Relaxed) < 60_000;

        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                // Keep a readable column even if the window is huge.
                let w = ui.available_width().min(560.0);
                let pad = (ui.available_width() - w) / 2.0;
                ui.horizontal(|ui| { ui.add_space(pad); ui.vertical(|ui| { ui.set_width(w); self.body(ui, relay, direct, browser_recent); }); });
            });
        });
    }
}

impl App {
    fn body(&mut self, ui: &mut egui::Ui, relay: u8, direct: bool, browser_recent: bool) {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("localtoprod").size(20.0).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(RichText::new(&self.host).color(MUTED));
                    });
                });
                ui.add_space(10.0);
                self.update_card(ui);

                // ---- status ----
                let (color, title, sub) = match relay {
                    RELAY_ONLINE if direct => (GREEN, "Browser connected", "Direct peer-to-peer link. Remote access is active."),
                    RELAY_ONLINE if browser_recent => (GREEN, "Browser connected", "Connected through the encrypted relay."),
                    RELAY_ONLINE => (GREEN, "Ready", "Waiting for your browser. Open the link below to connect."),
                    RELAY_STOPPED => (MUTED, "Stopped", "Remote access is off. Nobody can connect until you press Start."),
                    RELAY_OFFLINE => (RED, "Offline", "Can't reach the relay. Check your internet; retrying automatically."),
                    _ => (AMBER, "Connecting…", "Reaching the relay."),
                };
                let viewers = crate::screen::VIEWERS.load(std::sync::atomic::Ordering::SeqCst);
                let (title, sub) = if viewers > 0 && relay == RELAY_ONLINE {
                    ("Screen is being viewed", "Someone with your pairing link can see and control this screen. Press Stop to end it.")
                } else {
                    (title, sub)
                };
                card(ui, |ui| {
                    ui.horizontal(|ui| {
                        let (r, _) = ui.allocate_exact_size(Vec2::splat(14.0), egui::Sense::hover());
                        ui.painter().circle_filled(r.center(), 6.0, color);
                        ui.label(RichText::new(title).size(17.0).strong());
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let size = Vec2::new(86.0, 30.0);
                            if crate::agent_running() {
                                let b = egui::Button::new(RichText::new("Stop").size(14.0).strong().color(Color32::WHITE))
                                    .fill(Color32::from_rgb(200, 60, 55))
                                    .min_size(size);
                                if ui.add(b).on_hover_text("Turn remote access off and end all sessions").clicked() {
                                    crate::agent_stop();
                                }
                            } else {
                                let b = egui::Button::new(RichText::new("Start").size(14.0).strong().color(Color32::WHITE))
                                    .fill(Color32::from_rgb(40, 150, 70))
                                    .min_size(size);
                                if ui.add(b).on_hover_text("Turn remote access on").clicked() {
                                    crate::agent_start();
                                }
                            }
                        });
                    });
                    ui.label(RichText::new(sub).color(MUTED));
                });
                ui.add_space(10.0);

                // ---- connect ----
                card(ui, |ui| {
                    ui.label(RichText::new("Connect a browser").size(15.0).strong());
                    ui.add_space(4.0);
                    ui.label("Open your private link in any browser: on this computer, your phone, or another PC.");
                    ui.add_space(8.0);
                    ui.horizontal_wrapped(|ui| {
                        let big = |t: &str| egui::Button::new(RichText::new(t).size(14.0)).min_size(Vec2::new(0.0, 30.0));
                        if ui.add(big("Open in browser")).clicked() {
                            if let Err(e) = open::that(&self.link) {
                                push(format!("couldn't open a browser: {e}"));
                            }
                        }
                        let copied = ui.input(|i| i.time) - self.copied_at < 2.0;
                        if ui.add(big(if copied { "Copied!" } else { "Copy link" })).clicked() {
                            ui.ctx().copy_text(self.link.clone());
                            self.copied_at = ui.input(|i| i.time);
                        }
                        let t = if self.show_secret { "Hide QR code" } else { "Show QR code" };
                        if ui.add(big(t)).clicked() {
                            self.show_secret = !self.show_secret;
                        }
                    });
                    if self.show_secret {
                        ui.add_space(10.0);
                        ui.vertical_centered(|ui| {
                            if self.qr_w > 0 {
                                self.draw_qr(ui, 220.0);
                            }
                            ui.add_space(6.0);
                            ui.label(RichText::new("Scan with your phone's camera").color(MUTED));
                            ui.add(egui::Label::new(RichText::new(&self.link).monospace().size(11.0).color(MUTED)).wrap());
                        });
                    }
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new("Keep it private: anyone with this link can control this computer. Don't share it with anyone else.")
                            .color(AMBER)
                            .size(12.5),
                    );
                });
                ui.add_space(10.0);

                // ---- activity ----
                card(ui, |ui| {
                    egui::CollapsingHeader::new(RichText::new("Activity").size(15.0).strong()).default_open(true).show(ui, |ui| {
                        let log = SHARED.log.lock().unwrap();
                        egui::ScrollArea::vertical().max_height(150.0).stick_to_bottom(true).auto_shrink([false, true]).show(ui, |ui| {
                            if log.is_empty() {
                                ui.label(RichText::new("Nothing yet.").color(MUTED));
                            }
                            for l in log.iter() {
                                ui.label(RichText::new(l).monospace().size(11.5));
                            }
                        });
                    });
                });
                ui.add_space(10.0);

                // ---- footer ----
                ui.horizontal_wrapped(|ui| {
                    if !self.confirm_reset {
                        if ui.button("Reset link…").on_hover_text("Make a new link. All browsers using the old one are disconnected.").clicked() {
                            self.confirm_reset = true;
                        }
                    } else {
                        ui.label(RichText::new("Disconnect every browser and make a new link?").color(RED));
                        if ui.button(RichText::new("Yes, reset").color(RED)).clicked() {
                            crate::reset_secret_and_restart();
                        }
                        if ui.button("Cancel").clicked() {
                            self.confirm_reset = false;
                        }
                    }
                });
                ui.add_space(4.0);
                ui.label(
                    RichText::new(format!("Closing this window stops remote access.  ·  relay: {}", self.relay_url))
                        .color(MUTED)
                        .size(11.5),
                );
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("v{}", crate::update::CURRENT)).color(MUTED).size(11.5));
                    use crate::update::State;
                    match crate::update::state() {
                        State::Checking => {
                            ui.label(RichText::new("checking for updates…").color(MUTED).size(11.5));
                        }
                        State::UpToDate => {
                            ui.label(RichText::new("· up to date").color(MUTED).size(11.5));
                        }
                        State::Idle | State::Failed(_) => {
                            if ui.small_button("Check for updates").clicked() {
                                crate::spawn_bg(crate::update::check(false));
                            }
                        }
                        _ => {}
                    }
                });
    }

    /// Banner shown when an update is available, downloading, or failed.
    fn update_card(&mut self, ui: &mut egui::Ui) {
        use crate::update::State;
        let st = crate::update::state();
        if !matches!(st, State::Available(_) | State::Downloading { .. } | State::Failed(_)) {
            return;
        }
        card(ui, |ui| match st {
            State::Available(m) => {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("Update available: v{}", m.version)).size(15.0).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let b = egui::Button::new(RichText::new("Update now").size(14.0).strong().color(Color32::WHITE))
                            .fill(Color32::from_rgb(45, 110, 220))
                            .min_size(Vec2::new(110.0, 30.0));
                        if ui.add(b).on_hover_text("Download, verify and restart. Open sessions reconnect afterwards.").clicked() {
                            crate::spawn_bg(crate::update::install(m.clone()));
                        }
                    });
                });
                if !m.notes.is_empty() {
                    ui.label(RichText::new(&m.notes).color(MUTED));
                }
                ui.label(
                    RichText::new(format!("You have v{}. The app restarts and browsers reconnect by themselves.", crate::update::CURRENT))
                        .color(MUTED)
                        .size(12.0),
                );
            }
            State::Downloading { version, done, total } => {
                ui.label(RichText::new(format!("Updating to v{version}…")).size(15.0).strong());
                ui.add_space(4.0);
                let f = if total > 0 { done as f32 / total as f32 } else { 0.0 };
                ui.add(egui::ProgressBar::new(f.min(1.0)).text(format!("{:.1} / {:.1} MB", done as f64 / 1048576.0, total as f64 / 1048576.0)));
            }
            State::Failed(e) => {
                ui.label(RichText::new(e).color(RED));
                ui.horizontal(|ui| {
                    if ui.button("Try again").clicked() {
                        crate::spawn_bg(crate::update::check(false));
                    }
                    if ui.button("Download manually").clicked() {
                        let _ = open::that("https://github.com/agkomyint/localtoprod/releases/latest");
                    }
                });
            }
            _ => {}
        });
        ui.add_space(10.0);
    }
}

pub fn run(link: String, relay_url: String) -> eframe::Result {
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("localtoprod")
            .with_inner_size([460.0, 640.0])
            .with_min_inner_size([380.0, 420.0]),
        ..Default::default()
    };
    eframe::run_native(
        "localtoprod",
        opts,
        Box::new(move |cc| {
            cc.egui_ctx.set_visuals(egui::Visuals::dark());
            *SHARED.ctx.lock().unwrap() = Some(cc.egui_ctx.clone());
            Ok(Box::new(App::new(link, relay_url)))
        }),
    )
}
