use iced::futures::{SinkExt, Stream};
use iced::keyboard::{self, key};
use iced::stream;
use iced::theme::Palette;
use iced::widget::{
    button, checkbox, column, container, row, scrollable, stack, svg, text, text_input, Space,
};
use iced::{
    event, window, Alignment, Background, Border, Color, Element, Event, Font, Length, Size,
    Subscription, Task, Theme,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

mod animated_bg;
mod history;
mod quarantine;
mod scanner;
mod settings;
mod striped_progress;

use animated_bg::AnimatedBg;
use history::{History, ScanRecord};
use quarantine::{Quarantine, QuarantineEntry};
use scanner::{DefinitionInfo, ScanEvent, ScanResult, Severity};
use settings::Settings;
use striped_progress::StripedProgress;

/// Shield-with-radar logo, embedded so we don't worry about runtime paths.
const LOGO_SVG: &[u8] = include_bytes!("../assets/logo.svg");

/// PNG version, used as the OS window/taskbar icon.
const ICON_PNG: &[u8] = include_bytes!("../assets/icon.png");

fn load_window_icon() -> Option<window::Icon> {
    let img = image::load_from_memory(ICON_PNG).ok()?.to_rgba8();
    let (w, h) = img.dimensions();
    window::icon::from_rgba(img.into_raw(), w, h).ok()
}

// ============================================================================
// COLOR PALETTE
// ============================================================================
const BLACK: Color = Color { r: 0.04, g: 0.01, b: 0.01, a: 1.0 };
const NEAR_BLACK: Color = Color { r: 0.07, g: 0.02, b: 0.02, a: 1.0 };
// All "panel" colors get an alpha so the animated background shows through.
const SIDEBAR_BG: Color = Color { r: 0.08, g: 0.02, b: 0.04, a: 0.92 };
const NAV_ACTIVE_BG: Color = Color { r: 0.16, g: 0.03, b: 0.04, a: 0.95 };
const NAV_HOVER_BG: Color = Color { r: 0.10, g: 0.02, b: 0.03, a: 0.95 };
const CARD_BG: Color = Color { r: 0.08, g: 0.02, b: 0.02, a: 0.90 };
const CARD_BG_HOVER: Color = Color { r: 0.16, g: 0.03, b: 0.04, a: 0.95 };
const HERO_BG: Color = Color { r: 0.29, g: 0.04, b: 0.06, a: 0.92 };
const HERO_BG_ALERT: Color = Color { r: 0.45, g: 0.06, b: 0.08, a: 0.94 };
const RED: Color = Color { r: 0.90, g: 0.11, b: 0.14, a: 1.0 };
const RED_BRIGHT: Color = Color { r: 1.00, g: 0.19, b: 0.22, a: 1.0 };
const RED_DARK: Color = Color { r: 0.35, g: 0.04, b: 0.06, a: 1.0 };
const RED_BORDER: Color = Color { r: 0.72, g: 0.10, b: 0.13, a: 1.0 };
const PROGRESS_BG: Color = Color { r: 0.10, g: 0.02, b: 0.02, a: 1.0 };
const THREAT_BG: Color = Color { r: 0.14, g: 0.02, b: 0.02, a: 1.0 };
const HERO_LABEL: Color = Color { r: 1.0, g: 0.55, b: 0.58, a: 1.0 };
const HERO_SUB: Color = Color { r: 0.85, g: 0.65, b: 0.65, a: 1.0 };
const WHITE: Color = Color { r: 0.96, g: 0.96, b: 0.96, a: 1.0 };
const DIM: Color = Color { r: 0.55, g: 0.40, b: 0.42, a: 1.0 };
const VERY_DIM: Color = Color { r: 0.35, g: 0.25, b: 0.28, a: 1.0 };
const GREEN_OK: Color = Color { r: 0.20, g: 0.85, b: 0.35, a: 1.0 };
// Severity tier colors. Low = dim red, Medium = amber/yellow, High = bright red.
const SEV_LOW: Color = Color { r: 0.55, g: 0.30, b: 0.35, a: 1.0 };
const SEV_MEDIUM: Color = Color { r: 0.95, g: 0.65, b: 0.10, a: 1.0 };
const SEV_HIGH: Color = Color { r: 1.00, g: 0.20, b: 0.24, a: 1.0 };
const SEV_LOW_BG: Color = Color { r: 0.10, g: 0.04, b: 0.05, a: 1.0 };
const SEV_MEDIUM_BG: Color = Color { r: 0.16, g: 0.10, b: 0.02, a: 1.0 };
const SEV_HIGH_BG: Color = Color { r: 0.18, g: 0.03, b: 0.04, a: 1.0 };

// ============================================================================
// NAV / STATUS
// ============================================================================
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Nav {
    #[default]
    Dashboard,
    Scan,
    Quarantine,
    History,
    Update,
    Settings,
}

#[derive(Debug, Clone, Default)]
enum ScanStatus {
    #[default]
    Idle,
    Indexing { discovered: usize },
    Scanning { current: usize, total: usize, current_file: PathBuf },
    Completed { cancelled: bool },
}

// ============================================================================
// WORKER COMMS
// ============================================================================

/// Commands sent from UI -> worker.
#[derive(Debug, Clone)]
enum Command {
    Scan {
        path: PathBuf,
        cancel: Arc<AtomicBool>,
        settings: Settings,
    },
}

/// Events emitted by the worker subscription.
#[derive(Debug, Clone)]
enum WorkerEvent {
    /// Sent once on startup; gives the UI a way to send commands back.
    Ready(mpsc::Sender<Command>),
    Scan(ScanEvent),
}

// ============================================================================
// ============================================================================
// FONTS
// ============================================================================

// Embedded font data — DejaVu Sans / Sans Mono, Bitstream-licensed.
const FONT_SANS: &[u8] = include_bytes!("../assets/fonts/DejaVuSans.ttf");
const FONT_SANS_BOLD: &[u8] = include_bytes!("../assets/fonts/DejaVuSans-Bold.ttf");
const FONT_MONO: &[u8] = include_bytes!("../assets/fonts/DejaVuSansMono.ttf");
const FONT_MONO_BOLD: &[u8] = include_bytes!("../assets/fonts/DejaVuSansMono-Bold.ttf");
// Elsone — futuristic display font for headings only. You provide this file:
//   1. download from https://befonts.com/elsone-font.html (free for personal use)
//   2. drop the .ttf into assets/fonts/Elsone-Regular.ttf
const FONT_DISPLAY: &[u8] = include_bytes!("../assets/fonts/elsone-regular.otf");

// Named font handles. The `name` here must match the font's family name
// inside the .ttf file — both DejaVu fonts use these family names.
const SANS: Font = Font::with_name("DejaVu Sans");
const MONO: Font = Font::with_name("DejaVu Sans Mono");
/// Display font for big headings — futuristic/cyberpunk feel.
const DISPLAY: Font = Font::with_name("Elsone");

const SANS_BOLD: Font = Font {
    family: iced::font::Family::Name("DejaVu Sans"),
    weight: iced::font::Weight::Bold,
    stretch: iced::font::Stretch::Normal,
    style: iced::font::Style::Normal,
};

// ============================================================================
// MAIN
// ============================================================================
fn main() -> iced::Result {
    iced::application("Rust Virus Scanner", App::update, App::view)
        .theme(App::theme)
        .subscription(App::subscription)
        .font(FONT_SANS)
        .font(FONT_SANS_BOLD)
        .font(FONT_MONO)
        .font(FONT_MONO_BOLD)
        .font(FONT_DISPLAY)
        .default_font(SANS)
        .window(window::Settings {
            size: Size::new(1000.0, 700.0),
            min_size: Some(Size::new(720.0, 540.0)),
            icon: load_window_icon(),
            ..Default::default()
        })
        .run()
}

struct App {
    nav: Nav,
    target_path: String,
    status: ScanStatus,
    cancel_flag: Arc<AtomicBool>,
    cmd_tx: Option<mpsc::Sender<Command>>,
    threats: Vec<ScanResult>,
    files_scanned: usize,
    tick: u32,
    animated_bg: AnimatedBg,
    /// When the current/most recent scan started (RFC3339 UTC string).
    scan_started_at: Option<String>,
    /// Wall-clock instant when the current/most recent scan started.
    scan_started_instant: Option<std::time::Instant>,
    /// Duration of the last completed scan, in seconds.
    scan_duration_secs: Option<f32>,
    /// Most recent record from the database — drives the dashboard "last scan" row.
    last_scan: Option<ScanRecord>,
    /// Recent scan history for the History view (refreshed after each scan).
    recent_scans: Vec<ScanRecord>,
    /// Cached list of quarantined entries for the Quarantine view.
    q_entries: Vec<QuarantineEntry>,
    /// If Some, a confirmation modal asks the user to confirm permanent deletion.
    pending_delete: Option<String>,
    /// User preferences.
    settings: Settings,
    /// Definition file metadata for the Update view.
    def_info: DefinitionInfo,
    /// Active toast notifications. Auto-dismiss after `expires_tick`.
    toasts: Vec<Toast>,
    /// Staging buffer for the "Add exclude pattern" input.
    exclude_input: String,
    /// True when files are being dragged over the window — drives the overlay.
    drag_hover: bool,
    /// If Some, shows the detail modal for the threat at this index in `threats`.
    threat_detail: Option<usize>,
    /// Optional handles for persistence. None if the OS data dir is unwritable.
    quarantine: Option<Quarantine>,
    history: Option<History>,
}

#[derive(Debug, Clone)]
struct Toast {
    message: String,
    kind: ToastKind,
    /// Tick value after which this toast disappears.
    expires_tick: u32,
}

#[derive(Debug, Clone, Copy)]
enum ToastKind {
    Success,
    Alert,
    Info,
}

impl Default for App {
    fn default() -> Self {
        let history = History::open().ok();
        let last_scan = history.as_ref().and_then(|h| h.most_recent().ok().flatten());
        let recent_scans = history
            .as_ref()
            .and_then(|h| h.recent(50).ok())
            .unwrap_or_default();
        let quarantine = Quarantine::new().ok();
        let q_entries = quarantine
            .as_ref()
            .map(|q| q.list())
            .unwrap_or_default();
        let settings = Settings::load();
        let def_info = scanner::load_definition_info();

        Self {
            nav: Nav::default(),
            target_path: String::new(),
            status: ScanStatus::default(),
            cancel_flag: Arc::new(AtomicBool::new(false)),
            cmd_tx: None,
            threats: Vec::new(),
            files_scanned: 0,
            tick: 0,
            animated_bg: AnimatedBg::new(),
            scan_started_at: None,
            scan_started_instant: None,
            scan_duration_secs: None,
            last_scan,
            recent_scans,
            q_entries,
            pending_delete: None,
            settings,
            def_info,
            toasts: Vec::new(),
            exclude_input: String::new(),
            drag_hover: false,
            threat_detail: None,
            quarantine,
            history,
        }
    }
}

#[derive(Debug, Clone)]
enum Message {
    NavTo(Nav),
    PathChanged(String),
    PickFolder,
    FolderPicked(Option<PathBuf>),
    QuickScan,
    FullScan,
    StartScan,
    CancelScan,
    Tick,
    AnimationTick,
    Worker(WorkerEvent),
    QuarantineThreat(usize),
    RestoreEntry(String),
    RequestDelete(String),
    ConfirmDelete,
    CancelDelete,
    // Settings
    ToggleAnimatedBg(bool),
    ToggleConfirmDelete(bool),
    ToggleConfirmQuarantine(bool),
    ToggleToasts(bool),
    MaxHashChanged(String),
    MaxYaraChanged(String),
    ExcludeChanged(String),
    AddExclude,
    RemoveExclude(usize),
    // Update
    ReloadDefinitions,
    // Rescan
    RescanTarget(String),
    // Drag and drop
    FileDropped(PathBuf),
    DragHoverEnter,
    DragHoverLeave,
    // Threat detail modal
    OpenThreatDetail(usize),
    CloseThreatDetail,
    CopyToClipboard(String),
    // Toasts
    DismissToast(usize),
    EscPressed,
    // Generic no-op (used by sinks like keyboard handlers when nothing applies)
    None,
}

impl App {
    fn theme(&self) -> Theme {
        Theme::custom(
            "Crimson".to_string(),
            Palette {
                background: BLACK,
                text: WHITE,
                primary: RED,
                success: GREEN_OK,
                danger: RED,
            },
        )
    }

    fn subscription(&self) -> Subscription<Message> {
        let worker = Subscription::run(scanner_worker_subscription);
        // Background animation runs continuously at ~20fps. Cheap, but skip
        // entirely when the user has disabled the animated bg.
        let animation = if self.settings.animated_bg {
            iced::time::every(Duration::from_millis(50)).map(|_| Message::AnimationTick)
        } else {
            Subscription::none()
        };
        let scan_tick = if self.is_scanning() {
            iced::time::every(Duration::from_millis(80)).map(|_| Message::Tick)
        } else {
            Subscription::none()
        };

        // Keyboard shortcuts: Esc, Ctrl+1..6, Ctrl+R.
        let keys = keyboard::on_key_press(|key, modifiers| {
            use key::{Key, Named};
            match (key.as_ref(), modifiers) {
                (Key::Named(Named::Escape), _) => Some(Message::EscPressed),
                (Key::Character("1"), m) if m.command() => Some(Message::NavTo(Nav::Dashboard)),
                (Key::Character("2"), m) if m.command() => Some(Message::NavTo(Nav::Scan)),
                (Key::Character("3"), m) if m.command() => Some(Message::NavTo(Nav::Quarantine)),
                (Key::Character("4"), m) if m.command() => Some(Message::NavTo(Nav::History)),
                (Key::Character("5"), m) if m.command() => Some(Message::NavTo(Nav::Update)),
                (Key::Character("6"), m) if m.command() => Some(Message::NavTo(Nav::Settings)),
                (Key::Character("r"), m) if m.command() => Some(Message::StartScan),
                _ => None,
            }
        });

        // Window-level events for drag-and-drop.
        let drops = event::listen_with(|ev, _status, _window| match ev {
            Event::Window(window::Event::FileDropped(path)) => Some(Message::FileDropped(path)),
            Event::Window(window::Event::FileHovered(_)) => Some(Message::DragHoverEnter),
            Event::Window(window::Event::FilesHoveredLeft) => Some(Message::DragHoverLeave),
            _ => None,
        });

        // Auto-dismiss expired toasts.
        let toast_ticker = if !self.toasts.is_empty() {
            iced::time::every(Duration::from_millis(200)).map(|_| Message::Tick)
        } else {
            Subscription::none()
        };

        Subscription::batch([worker, animation, scan_tick, keys, drops, toast_ticker])
    }

    fn is_scanning(&self) -> bool {
        matches!(
            self.status,
            ScanStatus::Indexing { .. } | ScanStatus::Scanning { .. }
        )
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Tick => {
                self.tick = self.tick.wrapping_add(1);
            }
            Message::AnimationTick => {
                self.animated_bg.tick();
            }
            Message::NavTo(n) => {
                self.nav = n;
            }
            Message::PathChanged(p) => {
                self.target_path = p;
            }
            Message::PickFolder => {
                return Task::perform(
                    async {
                        rfd::AsyncFileDialog::new()
                            .pick_folder()
                            .await
                            .map(|h| h.path().to_path_buf())
                    },
                    Message::FolderPicked,
                );
            }
            Message::FolderPicked(Some(path)) => {
                self.target_path = path.to_string_lossy().into_owned();
                self.nav = Nav::Scan;
            }
            Message::FolderPicked(None) => {}
            Message::QuickScan => {
                if self.is_scanning() {
                    return Task::none();
                }
                if let Some(p) = downloads_dir() {
                    self.target_path = p.to_string_lossy().into_owned();
                    self.nav = Nav::Scan;
                    self.kick_off_scan();
                }
            }
            Message::FullScan => {
                if self.is_scanning() {
                    return Task::none();
                }
                if let Some(p) = home_dir() {
                    self.target_path = p.to_string_lossy().into_owned();
                    self.nav = Nav::Scan;
                    self.kick_off_scan();
                }
            }
            Message::StartScan => {
                self.kick_off_scan();
            }
            Message::CancelScan => {
                self.cancel_flag.store(true, Ordering::Relaxed);
            }
            Message::Worker(WorkerEvent::Ready(tx)) => {
                self.cmd_tx = Some(tx);
            }
            Message::Worker(WorkerEvent::Scan(ev)) => self.handle_scan_event(ev),
            Message::QuarantineThreat(idx) => {
                if idx >= self.threats.len() {
                    return Task::none();
                }
                if let Some(q) = self.quarantine.as_ref() {
                    let t = &self.threats[idx];
                    if let Ok(entry) = q.isolate(&t.path, &t.signature_name, &t.sha256) {
                        self.q_entries.insert(0, entry);
                        self.threats.remove(idx);
                        // Close the detail modal if it was looking at this threat.
                        self.threat_detail = None;
                    }
                }
            }
            Message::RestoreEntry(id) => {
                if let Some(q) = self.quarantine.as_ref() {
                    let _ = q.restore(&id);
                    self.q_entries = q.list();
                }
            }
            Message::RequestDelete(id) => {
                if self.settings.confirm_delete {
                    self.pending_delete = Some(id);
                } else if let Some(q) = self.quarantine.as_ref() {
                    let _ = q.delete(&id);
                    self.q_entries = q.list();
                }
            }
            Message::CancelDelete => {
                self.pending_delete = None;
            }
            Message::ConfirmDelete => {
                if let (Some(q), Some(id)) = (self.quarantine.as_ref(), self.pending_delete.take())
                {
                    let _ = q.delete(&id);
                    self.q_entries = q.list();
                }
            }
            // -------- Settings toggles + numeric inputs --------
            Message::ToggleAnimatedBg(v) => {
                self.settings.animated_bg = v;
                let _ = self.settings.save();
            }
            Message::ToggleConfirmDelete(v) => {
                self.settings.confirm_delete = v;
                let _ = self.settings.save();
            }
            Message::ToggleConfirmQuarantine(v) => {
                self.settings.confirm_quarantine = v;
                let _ = self.settings.save();
            }
            Message::ToggleToasts(v) => {
                self.settings.toast_notifications = v;
                let _ = self.settings.save();
            }
            Message::MaxHashChanged(s) => {
                if let Ok(n) = s.parse::<u64>() {
                    self.settings.max_hash_mb = n.max(1);
                    let _ = self.settings.save();
                }
            }
            Message::MaxYaraChanged(s) => {
                if let Ok(n) = s.parse::<u64>() {
                    self.settings.max_yara_mb = n.max(1);
                    let _ = self.settings.save();
                }
            }
            Message::ExcludeChanged(s) => {
                self.exclude_input = s;
            }
            Message::AddExclude => {
                let trimmed = self.exclude_input.trim().to_string();
                if !trimmed.is_empty()
                    && !self.settings.exclude_patterns.contains(&trimmed)
                {
                    self.settings.exclude_patterns.push(trimmed);
                    let _ = self.settings.save();
                }
                self.exclude_input.clear();
            }
            Message::RemoveExclude(idx) => {
                if idx < self.settings.exclude_patterns.len() {
                    self.settings.exclude_patterns.remove(idx);
                    let _ = self.settings.save();
                }
            }
            // -------- Update view --------
            Message::ReloadDefinitions => {
                self.def_info = scanner::load_definition_info();
                self.toasts.push(Toast {
                    message: format!(
                        "Definitions reloaded · {} signatures · YARA {}",
                        self.def_info.signatures_count,
                        if self.def_info.yara_loaded { "loaded" } else { "missing" }
                    ),
                    kind: ToastKind::Info,
                    expires_tick: self.tick + 30,
                });
            }
            // -------- Rescan from history --------
            Message::RescanTarget(path) => {
                self.target_path = path;
                self.nav = Nav::Scan;
                self.kick_off_scan();
            }
            // -------- Drag and drop --------
            Message::FileDropped(path) => {
                self.drag_hover = false;
                if path.exists() {
                    self.target_path = path.to_string_lossy().into_owned();
                    self.nav = Nav::Scan;
                    self.toasts.push(Toast {
                        message: format!("Target set: {}", self.target_path),
                        kind: ToastKind::Info,
                        expires_tick: self.tick + 25,
                    });
                }
            }
            Message::DragHoverEnter => {
                self.drag_hover = true;
            }
            Message::DragHoverLeave => {
                self.drag_hover = false;
            }
            // -------- Threat detail modal --------
            Message::OpenThreatDetail(idx) => {
                if idx < self.threats.len() {
                    self.threat_detail = Some(idx);
                }
            }
            Message::CloseThreatDetail => {
                self.threat_detail = None;
            }
            Message::CopyToClipboard(s) => {
                self.toasts.push(Toast {
                    message: format!("Copied: {}", truncate_for_toast(&s, 50)),
                    kind: ToastKind::Info,
                    expires_tick: self.tick + 25,
                });
                return iced::clipboard::write(s);
            }
            // -------- Toasts --------
            Message::DismissToast(idx) => {
                if idx < self.toasts.len() {
                    self.toasts.remove(idx);
                }
            }
            // -------- Keyboard escape --------
            Message::EscPressed => {
                if self.pending_delete.is_some() {
                    self.pending_delete = None;
                } else if self.threat_detail.is_some() {
                    self.threat_detail = None;
                } else if self.is_scanning() {
                    self.cancel_flag.store(true, Ordering::Relaxed);
                }
            }
            Message::None => {}
        }
        // Garbage-collect expired toasts every update.
        self.toasts.retain(|t| t.expires_tick > self.tick);
        Task::none()
    }

    fn kick_off_scan(&mut self) {
        if self.target_path.trim().is_empty() || self.is_scanning() {
            return;
        }
        let Some(tx) = self.cmd_tx.clone() else {
            return; // worker not ready yet
        };

        // Reset state for a fresh scan.
        self.cancel_flag = Arc::new(AtomicBool::new(false));
        self.threats.clear();
        self.files_scanned = 0;
        self.tick = 0;
        self.status = ScanStatus::Indexing { discovered: 0 };
        self.scan_started_at = Some(chrono::Utc::now().to_rfc3339());
        self.scan_started_instant = Some(std::time::Instant::now());
        self.scan_duration_secs = None;

        let path = PathBuf::from(&self.target_path);
        let cancel = self.cancel_flag.clone();

        // Fire-and-forget the command. If the buffer is full (extremely unlikely)
        // we just drop the click.
        let _ = tx.try_send(Command::Scan {
            path,
            cancel,
            settings: self.settings.clone(),
        });
    }

    fn handle_scan_event(&mut self, event: ScanEvent) {
        match event {
            ScanEvent::Indexing { discovered } => {
                self.status = ScanStatus::Indexing { discovered };
            }
            ScanEvent::Progress {
                current,
                total,
                current_file,
            } => {
                self.files_scanned = current;
                self.status = ScanStatus::Scanning {
                    current,
                    total,
                    current_file,
                };
            }
            ScanEvent::Threat(t) => {
                self.threats.push(t);
            }
            ScanEvent::Finished {
                files_scanned,
                cancelled,
            } => {
                self.files_scanned = files_scanned;
                self.status = ScanStatus::Completed { cancelled };

                // Compute duration.
                if let Some(started) = self.scan_started_instant.take() {
                    self.scan_duration_secs = Some(started.elapsed().as_secs_f32());
                }

                // Persist this scan to history.
                if let (Some(history), Some(started_at)) =
                    (self.history.as_ref(), self.scan_started_at.as_ref())
                {
                    let finished_at = chrono::Utc::now().to_rfc3339();
                    let _ = history.record_scan(
                        started_at,
                        &finished_at,
                        &self.target_path,
                        files_scanned,
                        self.threats.len(),
                        cancelled,
                    );
                    // Refresh the cached "last scan" pointer + recent list.
                    if let Ok(Some(rec)) = history.most_recent() {
                        self.last_scan = Some(rec);
                    }
                    if let Ok(list) = history.recent(50) {
                        self.recent_scans = list;
                    }
                }
                self.scan_started_at = None;

                // Toast notification on completion.
                if self.settings.toast_notifications {
                    let (kind, msg) = if cancelled {
                        (
                            ToastKind::Info,
                            format!("Scan cancelled · {} files scanned", files_scanned),
                        )
                    } else if self.threats.is_empty() {
                        (
                            ToastKind::Success,
                            format!("Scan complete · {} files · no threats", files_scanned),
                        )
                    } else {
                        (
                            ToastKind::Alert,
                            format!(
                                "Scan complete · {} threat(s) found in {} files",
                                self.threats.len(),
                                files_scanned
                            ),
                        )
                    };
                    self.toasts.push(Toast {
                        message: msg,
                        kind,
                        expires_tick: self.tick + 60, // ~5s at 80ms ticks
                    });
                }
            }
        }
    }

    fn view(&self) -> Element<'_, Message> {
        let main: Element<Message> = match self.nav {
            Nav::Dashboard => dashboard_view(self),
            Nav::Scan => scan_view(self),
            Nav::Quarantine => quarantine_view(self),
            Nav::History => history_view(self),
            Nav::Update => update_view(self),
            Nav::Settings => settings_view(self),
        };

        // Foreground UI — transparent outer container so the canvas underneath shows through.
        let layout = container(row![sidebar(self), main])
            .style(|_| container::Style {
                background: None,
                text_color: Some(WHITE),
                ..Default::default()
            })
            .width(Length::Fill)
            .height(Length::Fill);

        // Decide which background layer to use.
        let bg: Element<Message> = if self.settings.animated_bg {
            self.animated_bg.view()
        } else {
            // Solid fill matching BLACK so the rest of the UI looks normal.
            container(Space::with_height(Length::Fill))
                .width(Length::Fill)
                .height(Length::Fill)
                .style(|_| container::Style {
                    background: Some(Background::Color(BLACK)),
                    ..Default::default()
                })
                .into()
        };

        let mut layers: Vec<Element<Message>> = vec![bg, layout.into()];

        // Toasts go above the layout but below any modal.
        if !self.toasts.is_empty() {
            layers.push(toast_overlay(&self.toasts));
        }

        // Drag-hover overlay — sits above toasts but below any modal.
        if self.drag_hover {
            layers.push(drag_hover_overlay());
        }

        // Modal overlays.
        if let Some(id) = &self.pending_delete {
            let entry = self.q_entries.iter().find(|e| &e.id == id);
            layers.push(confirm_delete_modal(entry, id.clone()));
        } else if let Some(idx) = self.threat_detail {
            if let Some(threat) = self.threats.get(idx) {
                layers.push(threat_detail_modal(threat, idx));
            }
        }

        stack(layers).into()
    }
}

// ============================================================================
// WORKER SUBSCRIPTION
// ============================================================================

/// Long-lived subscription that runs a worker loop. The first event sent back
/// to the UI is `Ready(sender)` so the UI can issue commands.
fn scanner_worker_subscription() -> impl Stream<Item = Message> {
    stream::channel(64, |mut output| async move {
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<Command>(8);

        // Hand the command sender back to the UI.
        let _ = output.send(Message::Worker(WorkerEvent::Ready(cmd_tx))).await;

        // Process commands one at a time.
        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                Command::Scan { path, cancel, settings } => {
                    // Per-scan event channel between the blocking scanner and us.
                    let (ev_tx, mut ev_rx) = mpsc::channel::<ScanEvent>(128);

                    // Run the scan on a blocking thread; it sends events as it goes.
                    let scan_handle = tokio::task::spawn_blocking(move || {
                        scanner::scan_with_events(&path, cancel, ev_tx, settings);
                    });

                    // Forward events to the UI until the scanner closes the channel.
                    while let Some(ev) = ev_rx.recv().await {
                        let _ = output.send(Message::Worker(WorkerEvent::Scan(ev))).await;
                    }

                    let _ = scan_handle.await;
                }
            }
        }
    })
}

// ============================================================================
// VIEWS
// ============================================================================

fn sidebar(app: &App) -> Element<'_, Message> {
    let active = app.nav;
    let logo_widget = svg(svg::Handle::from_memory(LOGO_SVG))
        .width(Length::Fixed(24.0))
        .height(Length::Fixed(24.0));

    let logo = container(
        row![
            logo_widget,
            text("RVSCAN").size(13).font(MONO).color(WHITE),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    )
    .padding(14);

    let footer = container(
        column![
            text("DEFINITIONS").size(10).font(MONO).color(VERY_DIM),
            text("v1.0.42").size(11).font(MONO).color(RED_BRIGHT),
        ]
        .spacing(2),
    )
    .padding(13)
    .width(Length::Fill);

    // Compute badges.
    let q_count = app.q_entries.len();
    let q_badge = if q_count > 0 {
        Some((q_count.to_string(), SEV_HIGH))
    } else {
        None
    };
    let defs_missing = !app.def_info.yara_loaded || app.def_info.signatures_count == 0;
    let update_badge = if defs_missing {
        Some(("!".to_string(), SEV_MEDIUM))
    } else {
        None
    };

    container(column![
        Space::with_height(8),
        logo,
        Space::with_height(12),
        sidebar_item("DASHBOARD", "◰", Nav::Dashboard, active, None),
        sidebar_item("SCAN", "»", Nav::Scan, active, None),
        sidebar_item("QUARANTINE", "▣", Nav::Quarantine, active, q_badge),
        sidebar_item("HISTORY", "≡", Nav::History, active, None),
        sidebar_item("UPDATE", "↺", Nav::Update, active, update_badge),
        sidebar_item("SETTINGS", "◈", Nav::Settings, active, None),
        Space::with_height(Length::Fill),
        footer,
    ])
    .width(Length::Fixed(160.0))
    .height(Length::Fill)
    .style(|_| container::Style {
        background: Some(Background::Color(SIDEBAR_BG)),
        ..Default::default()
    })
    .into()
}

fn sidebar_item(
    label: &'static str,
    icon: &'static str,
    target: Nav,
    active: Nav,
    badge: Option<(String, Color)>,
) -> Element<'static, Message> {
    let is_active = target == active;
    let row_content: Element<Message> = if let Some((badge_text, badge_color)) = badge {
        row![
            text(icon).font(MONO).size(13),
            text(label).font(MONO).size(12).width(Length::Fill),
            container(
                text(badge_text)
                    .font(MONO)
                    .size(10)
                    .color(BLACK),
            )
            .padding(iced::Padding {
                top: 2.0,
                right: 6.0,
                bottom: 2.0,
                left: 6.0,
            })
            .style(move |_| container::Style {
                background: Some(Background::Color(badge_color)),
                border: Border {
                    color: badge_color,
                    width: 0.0,
                    radius: 8.0.into(),
                },
                ..Default::default()
            }),
        ]
        .spacing(10)
        .align_y(Alignment::Center)
        .into()
    } else {
        row![
            text(icon).font(MONO).size(13),
            text(label).font(MONO).size(12),
        ]
        .spacing(10)
        .into()
    };
    button(row_content)
        .on_press(Message::NavTo(target))
        .padding(13)
        .width(Length::Fill)
        .style(move |_, status| sidebar_button_style(is_active, status))
        .into()
}

fn hero_banner(app: &App) -> Element<'_, Message> {
    let (label, title, sub, alert) = match (&app.status, app.threats.is_empty()) {
        (ScanStatus::Idle, _) => {
            let (title, sub, alert) = match &app.last_scan {
                Some(rec) if rec.threats_found > 0 => (
                    "THREATS DETECTED",
                    format!(
                        "last scan: {} · {} threat(s) in {} files",
                        history::relative_time(&rec.finished_at),
                        rec.threats_found,
                        rec.files_scanned,
                    ),
                    true,
                ),
                Some(rec) => (
                    "SYSTEM PROTECTED",
                    format!(
                        "last scan: {} · {} files · 0 threats",
                        history::relative_time(&rec.finished_at),
                        rec.files_scanned,
                    ),
                    false,
                ),
                None => (
                    "SYSTEM PROTECTED",
                    "no scans yet — pick an action below to begin".to_string(),
                    false,
                ),
            };
            ("// STATUS", title, sub, alert)
        }
        (ScanStatus::Indexing { discovered }, _) => (
            "// STATUS",
            "INDEXING FILES",
            format!("discovered {} files...", discovered),
            false,
        ),
        (ScanStatus::Scanning { current, total, .. }, threats_empty) => (
            if threats_empty { "// STATUS" } else { "// ALERT" },
            "SCAN IN PROGRESS",
            format!(
                "{} / {} files · {} threat(s) so far",
                current,
                total,
                app.threats.len()
            ),
            !threats_empty,
        ),
        (ScanStatus::Completed { cancelled: true }, _) => (
            "// STATUS",
            "SCAN CANCELLED",
            format!(
                "stopped after {} files · {} threat(s)",
                app.files_scanned,
                app.threats.len()
            ),
            !app.threats.is_empty(),
        ),
        (ScanStatus::Completed { cancelled: false }, true) => (
            "// STATUS",
            "ALL CLEAR",
            format!("scanned {} files · 0 threats", app.files_scanned),
            false,
        ),
        (ScanStatus::Completed { cancelled: false }, false) => (
            "// ALERT",
            "THREATS DETECTED",
            format!(
                "{} threat(s) in {} files",
                app.threats.len(),
                app.files_scanned
            ),
            true,
        ),
    };

    let bg = if alert { HERO_BG_ALERT } else { HERO_BG };
    let _ = label; // label intentionally unused — title speaks for itself

    container(
        column![
            text(title).size(26).color(WHITE).font(DISPLAY).width(Length::Fill),
            text(sub).size(12).font(MONO).color(HERO_SUB).width(Length::Fill),
        ]
        .spacing(2)
        .width(Length::Fill),
    )
    .padding(iced::Padding {
        top: 14.0,
        right: 22.0,
        bottom: 14.0,
        left: 22.0,
    })
    .width(Length::Fill)
    .style(move |_| container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: RED_BORDER,
            width: 1.0,
            radius: 6.0.into(),
        },
        text_color: Some(WHITE),
        ..Default::default()
    })
    .into()
}

fn dashboard_view(app: &App) -> Element<'_, Message> {
    let cards = column![
        row![
            action_card("»", "QUICK SCAN", Message::QuickScan),
            action_card("◉", "FULL SCAN", Message::FullScan),
            action_card("◆", "CUSTOM SCAN", Message::PickFolder),
        ]
        .spacing(10),
        row![
            action_card("▣", "QUARANTINE", Message::NavTo(Nav::Quarantine)),
            action_card("↺", "UPDATE", Message::NavTo(Nav::Update)),
            action_card("◈", "SETTINGS", Message::NavTo(Nav::Settings)),
        ]
        .spacing(10),
    ]
    .spacing(10);

    container(
        scroll_wrap(
            column![hero_banner(app), cards]
                .spacing(14)
                .width(Length::Fill)
                .padding(iced::Padding {
                    top: 0.0,
                    right: 14.0, // breathing room for content vs scrollbar
                    bottom: 0.0,
                    left: 0.0,
                }),
        ),
    )
    .padding(iced::Padding {
        top: 18.0,
        right: 0.0, // scrollbar flush to right edge
        bottom: 18.0,
        left: 18.0,
    })
    .width(Length::Fill)
    .height(Length::Fill)
    .style(|_| container::Style {
        background: Some(Background::Color(Color::TRANSPARENT)),
        ..Default::default()
    })
    .into()
}

fn action_card(
    icon: impl Into<String>,
    title: impl Into<String>,
    on_press: Message,
) -> Element<'static, Message> {
    button(
        column![
            text(icon.into()).size(54).color(RED_BRIGHT).font(MONO),
            Space::with_height(12),
            text(title.into()).size(15).font(DISPLAY).color(WHITE),
        ]
        .spacing(2)
        .align_x(Alignment::Center),
    )
    .on_press(on_press)
    .padding(22)
    .width(Length::Fill)
    .height(Length::Fixed(170.0))
    .style(card_button_style)
    .into()
}

fn scan_view(app: &App) -> Element<'_, Message> {
    // Path input — folder icon + input + Browse, all visually grouped in a
    // single bordered container so it reads as one widget rather than three.
    let input_group = container(
        row![
            text("▣").size(15).font(MONO).color(RED_BRIGHT),
            text_input("target path…", &app.target_path)
                .on_input(Message::PathChanged)
                .on_submit(Message::StartScan)
                .padding(0)
                .font(MONO)
                .style(transparent_input_style),
            button(text("BROWSE").font(MONO).size(11))
                .on_press(Message::PickFolder)
                .padding(iced::Padding {
                    top: 6.0,
                    right: 12.0,
                    bottom: 6.0,
                    left: 12.0,
                })
                .style(red_button_style),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    )
    .padding(iced::Padding {
        top: 6.0,
        right: 6.0,
        bottom: 6.0,
        left: 12.0,
    })
    .width(Length::Fill)
    .style(|_| container::Style {
        background: Some(Background::Color(BLACK)),
        border: Border {
            color: RED_BORDER,
            width: 1.0,
            radius: 4.0.into(),
        },
        text_color: Some(WHITE),
        ..Default::default()
    });
    let path_row: Element<Message> = input_group.into();

    // Big action button: SCAN when idle, CANCEL when scanning.
    let action_button: Element<Message> = if app.is_scanning() {
        button(text("✕ CANCEL").font(MONO).size(15))
            .on_press(Message::CancelScan)
            .padding(13)
            .style(cancel_button_style)
            .into()
    } else {
        button(text("▶ START SCAN").font(MONO).size(15))
            .on_press(Message::StartScan)
            .padding(13)
            .style(red_button_style)
            .into()
    };

    // Live progress section.
    // Stripe phase advances every tick — gives the moving "barber-pole" effect.
    let stripe_phase = (app.tick as f32 * 0.05).fract();

    let progress_section: Element<Message> = match &app.status {
        ScanStatus::Indexing { discovered } => column![
            row![
                text(format!("INDEXING: {} files discovered...", discovered))
                    .font(MONO)
                    .size(13)
                    .color(WHITE)
                    .width(Length::Fill),
                button(text("✕ CANCEL").font(MONO).size(11))
                    .on_press(Message::CancelScan)
                    .padding(8)
                    .style(red_button_style),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            // Indeterminate-feeling bar that oscillates.
            StripedProgress::new(
                ((app.tick as f32 * 0.06).sin() + 1.0) / 2.0 * 0.9 + 0.1,
                stripe_phase,
            )
            .view(14.0),
        ]
        .spacing(6)
        .into(),
        ScanStatus::Scanning {
            current,
            total,
            current_file,
        } => {
            let ratio = if *total > 0 {
                *current as f32 / *total as f32
            } else {
                0.0
            };
            let pct = (ratio * 100.0).round() as u32;
            let threat_count = app.threats.len();
            // Counter color: red when threats found, dim otherwise.
            let counter_color = if threat_count > 0 { RED_BRIGHT } else { DIM };

            // Left side: progress text + bar + current file.
            let progress_block = column![
                text(format!(
                    "SCANNING: {} / {} ({}%)",
                    current, total, pct
                ))
                .font(MONO)
                .size(13)
                .color(WHITE),
                StripedProgress::new(ratio, stripe_phase).view(14.0),
                text(format!("> {}", truncate_path(current_file, 80)))
                    .font(MONO)
                    .size(11)
                    .color(DIM),
            ]
            .spacing(6)
            .width(Length::Fill);

            // Right side: big threat counter tile.
            let counter_tile = container(
                column![
                    text("THREATS").size(10).font(MONO).color(DIM),
                    text(threat_count.to_string())
                        .size(40)
                        .font(SANS_BOLD)
                        .color(counter_color),
                ]
                .spacing(2)
                .align_x(Alignment::Center),
            )
            .padding(14)
            .width(Length::Fixed(110.0))
            .style(move |_| container::Style {
                background: Some(Background::Color(BLACK)),
                border: Border {
                    color: counter_color,
                    width: 1.5,
                    radius: 4.0.into(),
                },
                ..Default::default()
            });

            row![progress_block, counter_tile]
                .spacing(12)
                .align_y(Alignment::Center)
                .into()
        }
        ScanStatus::Completed { cancelled } => {
            scan_summary_card(app, *cancelled).into()
        }
        ScanStatus::Idle => text("> awaiting scan target...")
            .font(MONO)
            .color(DIM)
            .into(),
    };

    // Threat list — appears live as threats are detected.
    let results: Element<Message> = if app.threats.is_empty() {
        Space::with_height(Length::Fill).into()
    } else {
        let items =
            app.threats
                .iter()
                .enumerate()
                .fold(column![].spacing(8), |col, (i, threat)| {
                    let truncated_hash: String = threat.sha256.chars().take(48).collect();
                    let sev = threat.severity;
                    col.push(
                        container(
                            column![
                                row![
                                    text("⚠").size(18).color(severity_color(sev)),
                                    text(format!(
                                        "THREAT #{:03}: {}",
                                        i + 1,
                                        threat.signature_name
                                    ))
                                    .font(MONO)
                                    .size(14)
                                    .color(WHITE)
                                    .width(Length::Fill),
                                    container(
                                        text(severity_label(sev))
                                            .font(MONO)
                                            .size(10)
                                            .color(BLACK),
                                    )
                                    .padding(iced::Padding {
                                        top: 3.0,
                                        right: 8.0,
                                        bottom: 3.0,
                                        left: 8.0,
                                    })
                                    .style(move |_| container::Style {
                                        background: Some(Background::Color(severity_color(sev))),
                                        border: Border {
                                            color: severity_color(sev),
                                            width: 0.0,
                                            radius: 3.0.into(),
                                        },
                                        ..Default::default()
                                    }),
                                ]
                                .spacing(10)
                                .align_y(Alignment::Center),
                                text(format!("PATH: {}", threat.path.display()))
                                    .size(11)
                                    .font(MONO)
                                    .color(DIM)
                                    .width(Length::Fill),
                                text(if truncated_hash.is_empty() {
                                    "HASH: (skipped — file too large)".to_string()
                                } else {
                                    format!("HASH: {}...", truncated_hash)
                                })
                                .size(10)
                                .font(MONO)
                                .color(DIM)
                                .width(Length::Fill),
                                row![
                                    Space::with_width(Length::Fill),
                                    button(text("DETAILS").font(MONO).size(11))
                                        .on_press(Message::OpenThreatDetail(i))
                                        .padding(8)
                                        .style(ghost_button_style),
                                    button(text("⊠ QUARANTINE").font(MONO).size(11))
                                        .on_press(Message::QuarantineThreat(i))
                                        .padding(8)
                                        .style(red_button_style),
                                ]
                                .spacing(8),
                            ]
                            .spacing(3),
                        )
                        .padding(13)
                        .width(Length::Fill)
                        .style(severity_card_style(sev)),
                    )
                });
        // Plain column — outer scrollable on the whole scan_view handles overflow.
        items.into()
    };

    // Build the scan view body. The summary card is now rendered as part of
    // `progress_section` when status is Completed, so no extra injection here.
    let content = column![hero_banner(app), path_row, action_button, progress_section]
        .spacing(10)
        .push(Space::with_height(2))
        .push(results);

    container(
        scroll_wrap(
            content
                .padding(iced::Padding {
                    top: 0.0,
                    right: 14.0,
                    bottom: 0.0,
                    left: 0.0,
                }),
        ),
    )
    .padding(iced::Padding {
        top: 18.0,
        right: 0.0,
        bottom: 18.0,
        left: 18.0,
    })
    .width(Length::Fill)
    .height(Length::Fill)
    .style(|_| container::Style {
        background: Some(Background::Color(Color::TRANSPARENT)),
        ..Default::default()
    })
    .into()
}

fn quarantine_view(app: &App) -> Element<'_, Message> {
    let header = column![
        text("QUARANTINE")
            .size(32)
            .font(DISPLAY)
            .color(RED_BRIGHT),
        text(if app.quarantine.is_some() {
            format!("{} isolated file(s)", app.q_entries.len())
        } else {
            "quarantine unavailable — could not create data directory".to_string()
        })
        .size(13)
        .font(MONO)
        .color(DIM),
    ]
    .spacing(4);

    let body: Element<Message> = if app.q_entries.is_empty() {
        empty_state(
            "🛡",
            "QUARANTINE EMPTY",
            "No files have been isolated. If a scan finds a threat,\nyou can move it here to keep it from running.",
        )
    } else {
        let list = app.q_entries.iter().fold(
            column![].spacing(8),
            |col, entry| {
                let id = entry.id.clone();
                let id_for_delete = entry.id.clone();
                col.push(
                    container(
                        column![
                            row![
                                text("⊠").size(18).color(RED_BRIGHT),
                                text(&entry.signature_name)
                                    .font(MONO)
                                    .size(14)
                                    .color(WHITE)
                                    .width(Length::Fill),
                                text(history::relative_time(&entry.quarantined_at))
                                    .font(MONO)
                                    .size(10)
                                    .color(DIM),
                            ]
                            .spacing(10)
                            .align_y(Alignment::Center),
                            text(format!(
                                "ORIGINAL: {}",
                                entry.original_path.display()
                            ))
                            .font(MONO)
                            .size(11)
                            .color(DIM)
                            .width(Length::Fill),
                            text(format!(
                                "SIZE: {} bytes · ID: {}",
                                entry.size_bytes, entry.id
                            ))
                            .font(MONO)
                            .size(10)
                            .color(DIM)
                            .width(Length::Fill),
                            row![
                                Space::with_width(Length::Fill),
                                button(text("↑ RESTORE").font(MONO).size(11))
                                    .on_press(Message::RestoreEntry(id))
                                    .padding(8)
                                    .style(restore_button_style),
                                button(text("✕ DELETE").font(MONO).size(11))
                                    .on_press(Message::RequestDelete(id_for_delete))
                                    .padding(8)
                                    .style(red_button_style),
                            ]
                            .spacing(8),
                        ]
                        .spacing(3),
                    )
                    .padding(13)
                    .width(Length::Fill)
                    .style(threat_card_style),
                )
            },
        );
        list.into()
    };

    container(
        scroll_wrap(
            column![header, body]
                .spacing(14)
                .padding(iced::Padding {
                    top: 0.0,
                    right: 14.0,
                    bottom: 0.0,
                    left: 0.0,
                }),
        ),
    )
    .padding(iced::Padding {
        top: 18.0,
        right: 0.0,
        bottom: 18.0,
        left: 18.0,
    })
    .width(Length::Fill)
    .height(Length::Fill)
    .style(|_| container::Style {
        background: Some(Background::Color(Color::TRANSPARENT)),
        ..Default::default()
    })
    .into()
}


// ============================================================================
// EMPTY STATE / HISTORY / MODAL
// ============================================================================

/// Centered icon + title + subtitle. Used when a list is empty.
fn empty_state(
    icon: impl Into<String>,
    title: impl Into<String>,
    subtitle: impl Into<String>,
) -> Element<'static, Message> {
    container(
        column![
            text(icon.into()).size(64).color(RED_DARK),
            Space::with_height(8),
            text(title.into())
                .size(24)
                .font(DISPLAY)
                .color(WHITE),
            text(subtitle.into())
                .size(12)
                .font(MONO)
                .color(DIM)
                .align_x(Alignment::Center),
        ]
        .spacing(4)
        .align_x(Alignment::Center),
    )
    .padding(60)
    .center_x(Length::Fill)
    .center_y(Length::Fill)
    .width(Length::Fill)
    .into()
}

/// Compact card summarising the most recent completed scan. Shown at the top
/// of scan_view after a scan finishes.
fn history_view(app: &App) -> Element<'_, Message> {
    let header = column![
        text("HISTORY").size(32).font(DISPLAY).color(RED_BRIGHT),
        text(format!("{} scan(s) recorded", app.recent_scans.len()))
            .size(13)
            .font(MONO)
            .color(DIM),
    ]
    .spacing(4);

    let body: Element<Message> = if app.recent_scans.is_empty() {
        empty_state(
            "≡",
            "NO HISTORY YET",
            "Your scan history will appear here once you've run a scan.",
        )
    } else {
        let list =
            app.recent_scans
                .iter()
                .fold(column![].spacing(6), |col, rec| {
                    let icon = if rec.threats_found > 0 {
                        "⚠"
                    } else if rec.cancelled {
                        "⊘"
                    } else {
                        "✓"
                    };
                    let icon_color = if rec.threats_found > 0 {
                        RED_BRIGHT
                    } else if rec.cancelled {
                        DIM
                    } else {
                        GREEN_OK
                    };
                    let summary_text = if rec.cancelled {
                        format!(
                            "cancelled · {} files · {} threat(s)",
                            rec.files_scanned, rec.threats_found
                        )
                    } else {
                        format!(
                            "{} files · {} threat(s)",
                            rec.files_scanned, rec.threats_found
                        )
                    };

                    let target_for_rescan = rec.target.clone();
                    col.push(
                        container(
                            row![
                                text(icon).size(18).color(icon_color),
                                column![
                                    text(rec.target.clone())
                                        .size(13)
                                        .font(MONO)
                                        .color(WHITE)
                                        .width(Length::Fill),
                                    text(summary_text)
                                        .size(11)
                                        .font(MONO)
                                        .color(DIM)
                                        .width(Length::Fill),
                                ]
                                .spacing(2)
                                .width(Length::Fill),
                                text(history::relative_time(&rec.finished_at))
                                    .size(11)
                                    .font(MONO)
                                    .color(DIM),
                                button(text("↻ RESCAN").font(MONO).size(11))
                                    .on_press(Message::RescanTarget(target_for_rescan))
                                    .padding(8)
                                    .style(red_button_style),
                            ]
                            .spacing(12)
                            .align_y(Alignment::Center),
                        )
                        .padding(12)
                        .width(Length::Fill)
                        .style(|_| container::Style {
                            background: Some(Background::Color(CARD_BG)),
                            border: Border {
                                color: RED_BORDER,
                                width: 1.0,
                                radius: 4.0.into(),
                            },
                            text_color: Some(WHITE),
                            ..Default::default()
                        }),
                    )
                });
        list.into()
    };

    container(
        scroll_wrap(
            column![header, body]
                .spacing(14)
                .padding(iced::Padding {
                    top: 0.0,
                    right: 14.0,
                    bottom: 0.0,
                    left: 0.0,
                }),
        ),
    )
    .padding(iced::Padding {
        top: 18.0,
        right: 0.0,
        bottom: 18.0,
        left: 18.0,
    })
    .width(Length::Fill)
    .height(Length::Fill)
    .style(|_| container::Style {
        background: Some(Background::Color(Color::TRANSPARENT)),
        ..Default::default()
    })
    .into()
}

/// Modal overlay that asks the user to confirm permanent deletion.
fn threat_detail_modal(threat: &ScanResult, idx: usize) -> Element<'_, Message> {
    let sev = threat.severity;
    let sev_col = severity_color(sev);
    let path_str = threat.path.display().to_string();
    let hash_str = if threat.sha256.is_empty() {
        "(skipped — file too large to hash)".to_string()
    } else {
        threat.sha256.clone()
    };

    let file_size = std::fs::metadata(&threat.path)
        .map(|m| format_bytes(m.len()))
        .unwrap_or_else(|_| "(unknown)".to_string());

    let detection_method = if threat.signature_name.starts_with("YARA:") {
        "YARA rule match"
    } else if threat.signature_name.starts_with("Heuristic.") {
        "Heuristic byte-pattern match"
    } else {
        "SHA-256 signature match"
    };

    let dialog = container(
        column![
            // Header
            row![
                text("⚠").size(28).color(sev_col),
                column![
                    text(threat.signature_name.clone())
                        .size(16)
                        .font(SANS_BOLD)
                        .color(WHITE),
                    row![
                        container(
                            text(severity_label(sev))
                                .font(MONO)
                                .size(10)
                                .color(BLACK),
                        )
                        .padding(iced::Padding {
                            top: 3.0,
                            right: 8.0,
                            bottom: 3.0,
                            left: 8.0,
                        })
                        .style(move |_| container::Style {
                            background: Some(Background::Color(sev_col)),
                            border: Border {
                                color: sev_col,
                                width: 0.0,
                                radius: 3.0.into(),
                            },
                            ..Default::default()
                        }),
                        text(detection_method).size(11).font(MONO).color(DIM),
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                ]
                .spacing(4)
                .width(Length::Fill),
            ]
            .spacing(12)
            .align_y(Alignment::Center),
            container(Space::with_height(1))
                .width(Length::Fill)
                .style(|_| container::Style {
                    background: Some(Background::Color(RED_DARK)),
                    ..Default::default()
                }),
            // Detail rows
            detail_row("PATH", path_str.clone(), Some(Message::CopyToClipboard(path_str))),
            detail_row(
                "HASH",
                hash_str,
                if threat.sha256.is_empty() {
                    None
                } else {
                    Some(Message::CopyToClipboard(threat.sha256.clone()))
                },
            ),
            detail_row("SIZE", file_size, None),
            // Footer actions
            row![
                Space::with_width(Length::Fill),
                button(text("CLOSE").font(MONO).size(12))
                    .on_press(Message::CloseThreatDetail)
                    .padding(10)
                    .style(ghost_button_style),
                button(text("⊠ QUARANTINE").font(MONO).size(12))
                    .on_press(Message::QuarantineThreat(idx))
                    .padding(10)
                    .style(red_button_style),
            ]
            .spacing(10),
        ]
        .spacing(14),
    )
    .padding(22)
    .max_width(640)
    .style(|_| container::Style {
        background: Some(Background::Color(NEAR_BLACK)),
        border: Border {
            color: RED_BRIGHT,
            width: 2.0,
            radius: 6.0.into(),
        },
        text_color: Some(WHITE),
        ..Default::default()
    });

    container(dialog)
        .width(Length::Fill)
        .height(Length::Fill)
        .center_x(Length::Fill)
        .center_y(Length::Fill)
        .padding(30)
        .style(|_| container::Style {
            background: Some(Background::Color(Color {
                r: 0.0,
                g: 0.0,
                b: 0.0,
                a: 0.78,
            })),
            ..Default::default()
        })
        .into()
}

fn detail_row(
    label: &'static str,
    value: String,
    copy_action: Option<Message>,
) -> Element<'static, Message> {
    let copy_btn: Element<Message> = match copy_action {
        Some(msg) => button(text("⎘ COPY").font(MONO).size(10))
            .on_press(msg)
            .padding(iced::Padding {
                top: 5.0,
                right: 8.0,
                bottom: 5.0,
                left: 8.0,
            })
            .style(ghost_button_style)
            .into(),
        None => Space::with_width(0).into(),
    };

    column![
        row![
            text(label).size(10).font(MONO).color(VERY_DIM).width(Length::Fill),
            copy_btn,
        ]
        .align_y(Alignment::Center),
        container(
            text(value)
                .size(12)
                .font(MONO)
                .color(WHITE)
                .width(Length::Fill),
        )
        .padding(10)
        .width(Length::Fill)
        .style(|_| container::Style {
            background: Some(Background::Color(BLACK)),
            border: Border {
                color: RED_DARK,
                width: 1.0,
                radius: 3.0.into(),
            },
            ..Default::default()
        }),
    ]
    .spacing(4)
    .into()
}

fn format_bytes(n: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB"];
    let mut size = n as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{} {}", n, UNITS[0])
    } else {
        format!("{:.2} {} ({} bytes)", size, UNITS[unit], n)
    }
}

fn confirm_delete_modal(
    entry: Option<&QuarantineEntry>,
    _id: String,
) -> Element<'static, Message> {
    let target_text = match entry {
        Some(e) => format!(
            "{}\n\nORIGINAL: {}",
            e.signature_name,
            e.original_path.display()
        ),
        None => "Selected entry".to_string(),
    };

    let dialog = container(
        column![
            text("⚠ PERMANENT DELETE")
                .size(20)
                .font(SANS_BOLD)
                .color(RED_BRIGHT),
            text("This file will be erased from disk. There is no undo.")
                .size(12)
                .font(MONO)
                .color(WHITE),
            container(
                text(target_text)
                    .size(11)
                    .font(MONO)
                    .color(DIM)
                    .width(Length::Fill),
            )
            .padding(10)
            .width(Length::Fill)
            .style(|_| container::Style {
                background: Some(Background::Color(BLACK)),
                border: Border {
                    color: RED_DARK,
                    width: 1.0,
                    radius: 4.0.into(),
                },
                ..Default::default()
            }),
            row![
                Space::with_width(Length::Fill),
                button(text("CANCEL").font(MONO).size(12))
                    .on_press(Message::CancelDelete)
                    .padding(10)
                    .style(cancel_button_style),
                button(text("✕ DELETE FOREVER").font(MONO).size(12))
                    .on_press(Message::ConfirmDelete)
                    .padding(10)
                    .style(red_button_style),
            ]
            .spacing(8),
        ]
        .spacing(12),
    )
    .padding(20)
    .max_width(460.0)
    .style(|_| container::Style {
        background: Some(Background::Color(NEAR_BLACK)),
        border: Border {
            color: RED,
            width: 2.0,
            radius: 6.0.into(),
        },
        text_color: Some(WHITE),
        ..Default::default()
    });

    // Dim, tap-to-cancel scrim behind the dialog. Iced doesn't have a click-
    // outside event, so the scrim is just a visual dim.
    let scrim = container(Space::with_width(Length::Fill))
        .width(Length::Fill)
        .height(Length::Fill)
        .style(|_| container::Style {
            background: Some(Background::Color(Color {
                r: 0.0,
                g: 0.0,
                b: 0.0,
                a: 0.55,
            })),
            ..Default::default()
        });

    stack![
        scrim,
        container(dialog)
            .center_x(Length::Fill)
            .center_y(Length::Fill),
    ]
    .into()
}


fn settings_view(app: &App) -> Element<'_, Message> {
    let header = column![
        text("SETTINGS").size(32).font(DISPLAY).color(RED_BRIGHT),
        text("preferences are saved automatically")
            .size(13)
            .font(MONO)
            .color(DIM),
    ]
    .spacing(4);

    let toggles = column![
        section_header("APPEARANCE"),
        toggle_row(
            "Animated background",
            "Grid + scan line + drifting particles. Disable for better performance on low-end machines.",
            app.settings.animated_bg,
            Message::ToggleAnimatedBg,
        ),
        Space::with_height(8),
        section_header("BEHAVIOR"),
        toggle_row(
            "Confirm before delete",
            "Show a confirmation dialog before permanently deleting a quarantined file.",
            app.settings.confirm_delete,
            Message::ToggleConfirmDelete,
        ),
        toggle_row(
            "Confirm before quarantine",
            "Ask before moving a detected threat into quarantine.",
            app.settings.confirm_quarantine,
            Message::ToggleConfirmQuarantine,
        ),
        toggle_row(
            "Toast notifications",
            "Show a small notification card when a scan finishes.",
            app.settings.toast_notifications,
            Message::ToggleToasts,
        ),
        Space::with_height(8),
        section_header("SCAN LIMITS"),
        numeric_row(
            "Max hash file size (MB)",
            "Files larger than this won't be hashed. SHA-256 against the signature DB only catches exact-match files anyway.",
            &app.settings.max_hash_mb.to_string(),
            Message::MaxHashChanged,
        ),
        numeric_row(
            "Max YARA file size (MB)",
            "YARA scans the full file in memory, so very large files are skipped.",
            &app.settings.max_yara_mb.to_string(),
            Message::MaxYaraChanged,
        ),
        Space::with_height(8),
        section_header("EXCLUDE PATTERNS"),
        text("Path segments to skip during scans. Matches whole components, so 'node_modules' matches '/foo/node_modules/bar' but not 'node_modules_backup'.")
            .size(11)
            .font(MONO)
            .color(DIM)
            .width(Length::Fill),
        excludes_section(&app.settings.exclude_patterns, &app.exclude_input),
    ]
    .spacing(8);

    container(
        scroll_wrap(
            column![header, toggles]
                .spacing(14)
                .padding(iced::Padding {
                    top: 0.0,
                    right: 14.0,
                    bottom: 0.0,
                    left: 0.0,
                }),
        ),
    )
    .padding(iced::Padding {
        top: 18.0,
        right: 0.0,
        bottom: 18.0,
        left: 18.0,
    })
    .width(Length::Fill)
    .height(Length::Fill)
    .style(|_| container::Style {
        background: Some(Background::Color(Color::TRANSPARENT)),
        ..Default::default()
    })
    .into()
}

fn section_header(label: &str) -> Element<'static, Message> {
    column![
        text(label.to_string()).size(11).font(MONO).color(HERO_LABEL),
        container(Space::with_height(1))
            .width(Length::Fill)
            .style(|_| container::Style {
                background: Some(Background::Color(RED_DARK)),
                ..Default::default()
            }),
    ]
    .spacing(4)
    .into()
}

fn toggle_row(
    label: &str,
    description: &str,
    value: bool,
    on_toggle: impl Fn(bool) -> Message + 'static,
) -> Element<'static, Message> {
    container(
        row![
            column![
                text(label.to_string()).size(13).font(SANS_BOLD).color(WHITE),
                text(description.to_string()).size(11).font(MONO).color(DIM).width(Length::Fill),
            ]
            .spacing(2)
            .width(Length::Fill),
            checkbox("", value).on_toggle(on_toggle).style(red_checkbox_style),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .padding(10)
    .width(Length::Fill)
    .style(|_| container::Style {
        background: Some(Background::Color(CARD_BG)),
        border: Border {
            color: RED_BORDER,
            width: 1.0,
            radius: 4.0.into(),
        },
        text_color: Some(WHITE),
        ..Default::default()
    })
    .into()
}

fn numeric_row<F>(
    label: &str,
    description: &str,
    value: &str,
    on_change: F,
) -> Element<'static, Message>
where
    F: 'static + Fn(String) -> Message,
{
    container(
        row![
            column![
                text(label.to_string()).size(13).font(SANS_BOLD).color(WHITE),
                text(description.to_string()).size(11).font(MONO).color(DIM).width(Length::Fill),
            ]
            .spacing(2)
            .width(Length::Fill),
            text_input("", value)
                .on_input(on_change)
                .padding(8)
                .font(MONO)
                .width(Length::Fixed(80.0)),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .padding(10)
    .width(Length::Fill)
    .style(|_| container::Style {
        background: Some(Background::Color(CARD_BG)),
        border: Border {
            color: RED_BORDER,
            width: 1.0,
            radius: 4.0.into(),
        },
        text_color: Some(WHITE),
        ..Default::default()
    })
    .into()
}

fn excludes_section(patterns: &[String], input: &str) -> Element<'static, Message> {
    let mut col = column![].spacing(6);
    for (i, pat) in patterns.iter().enumerate() {
        col = col.push(
            row![
                container(text(pat.clone()).font(MONO).size(12).color(WHITE).width(Length::Fill))
                    .padding(8)
                    .width(Length::Fill)
                    .style(|_| container::Style {
                        background: Some(Background::Color(BLACK)),
                        border: Border {
                            color: RED_DARK,
                            width: 1.0,
                            radius: 3.0.into(),
                        },
                        ..Default::default()
                    }),
                button(text("✕").font(MONO).size(11))
                    .on_press(Message::RemoveExclude(i))
                    .padding(8)
                    .style(red_button_style),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        );
    }
    col = col.push(
        row![
            text_input("e.g. node_modules", input)
                .on_input(Message::ExcludeChanged)
                .on_submit(Message::AddExclude)
                .padding(8)
                .font(MONO),
            button(text("+ ADD").font(MONO).size(11))
                .on_press(Message::AddExclude)
                .padding(8)
                .style(red_button_style),
        ]
        .spacing(8),
    );
    container(col)
        .padding(10)
        .width(Length::Fill)
        .style(|_| container::Style {
            background: Some(Background::Color(CARD_BG)),
            border: Border {
                color: RED_BORDER,
                width: 1.0,
                radius: 4.0.into(),
            },
            ..Default::default()
        })
        .into()
}

fn update_view(app: &App) -> Element<'_, Message> {
    let header = column![
        text("UPDATE").size(32).font(DISPLAY).color(RED_BRIGHT),
        text("signature definitions and YARA rules")
            .size(13)
            .font(MONO)
            .color(DIM),
    ]
    .spacing(4);

    let sigs_card = def_card(
        "SIGNATURES",
        app.def_info.signatures_path.as_ref(),
        &format!(
            "{} hash signature(s) · {} heuristic string(s)",
            app.def_info.signatures_count, app.def_info.heuristic_strings,
        ),
        app.def_info.signatures_path.is_some(),
    );
    let yara_card = def_card(
        "YARA RULES",
        app.def_info.yara_path.as_ref(),
        if app.def_info.yara_loaded {
            "rules compiled successfully"
        } else {
            "no rules.yar found"
        },
        app.def_info.yara_loaded,
    );

    let actions = row![
        Space::with_width(Length::Fill),
        button(text("↻ RELOAD FROM DISK").font(MONO).size(13))
            .on_press(Message::ReloadDefinitions)
            .padding(12)
            .style(red_button_style),
    ];

    let info = text(
        "To update, edit signatures.json or rules.yar in the project folder \
         and click Reload. Definitions are looked up first in the working \
         directory, then next to the executable.",
    )
    .size(11)
    .font(MONO)
    .color(DIM)
    .width(Length::Fill);

    container(
        scroll_wrap(
            column![header, sigs_card, yara_card, actions, info]
                .spacing(14)
                .padding(iced::Padding {
                    top: 0.0,
                    right: 14.0,
                    bottom: 0.0,
                    left: 0.0,
                }),
        ),
    )
    .padding(iced::Padding {
        top: 18.0,
        right: 0.0,
        bottom: 18.0,
        left: 18.0,
    })
    .width(Length::Fill)
    .height(Length::Fill)
    .style(|_| container::Style {
        background: Some(Background::Color(Color::TRANSPARENT)),
        ..Default::default()
    })
    .into()
}

fn def_card(
    label: &str,
    path: Option<&PathBuf>,
    detail: &str,
    loaded: bool,
) -> Element<'static, Message> {
    let icon = if loaded { "✓" } else { "⚠" };
    let icon_color = if loaded { GREEN_OK } else { RED_BRIGHT };
    let path_text = path
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "(file not found)".to_string());

    container(
        row![
            text(icon.to_string()).size(20).color(icon_color),
            column![
                text(label.to_string()).size(13).font(SANS_BOLD).color(WHITE),
                text(detail.to_string()).size(11).font(MONO).color(DIM).width(Length::Fill),
                text(path_text).size(10).font(MONO).color(DIM).width(Length::Fill),
            ]
            .spacing(3)
            .width(Length::Fill),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .padding(12)
    .width(Length::Fill)
    .style(|_| container::Style {
        background: Some(Background::Color(CARD_BG)),
        border: Border {
            color: RED_BORDER,
            width: 1.0,
            radius: 4.0.into(),
        },
        text_color: Some(WHITE),
        ..Default::default()
    })
    .into()
}

fn scan_summary_card(app: &App, cancelled: bool) -> Element<'_, Message> {
    let duration = app.scan_duration_secs.unwrap_or(0.0);
    let files = app.files_scanned;
    let rate = if duration > 0.05 {
        files as f32 / duration
    } else {
        0.0
    };

    // Count by severity.
    let mut high = 0usize;
    let mut med = 0usize;
    let mut low = 0usize;
    for t in &app.threats {
        match t.severity {
            Severity::High => high += 1,
            Severity::Medium => med += 1,
            Severity::Low => low += 1,
        }
    }

    let (header_icon, header_text, header_color) = if cancelled {
        ("⊘", "SCAN CANCELLED".to_string(), DIM)
    } else if app.threats.is_empty() {
        ("✓", "NO THREATS DETECTED".to_string(), GREEN_OK)
    } else {
        (
            "⚠",
            format!("{} THREAT(S) FOUND", app.threats.len()),
            RED_BRIGHT,
        )
    };

    // Stat tiles.
    let stats_row = row![
        stat_tile("DURATION", &format!("{:.1}s", duration)),
        stat_tile("FILES", &files.to_string()),
        stat_tile("RATE", &format!("{:.0}/s", rate)),
        stat_tile("THREATS", &app.threats.len().to_string()),
    ]
    .spacing(8);

    // Severity breakdown row, only if there are threats.
    let breakdown: Element<Message> = if app.threats.is_empty() {
        Space::with_height(0).into()
    } else {
        row![
            severity_pill("HIGH", high, Severity::High),
            severity_pill("MEDIUM", med, Severity::Medium),
            severity_pill("LOW", low, Severity::Low),
        ]
        .spacing(8)
        .into()
    };

    container(
        column![
            row![
                text(header_icon).size(22).color(header_color),
                text(header_text).size(16).font(MONO).color(WHITE),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            stats_row,
            breakdown,
        ]
        .spacing(10),
    )
    .padding(14)
    .width(Length::Fill)
    .style(move |_| container::Style {
        background: Some(Background::Color(NEAR_BLACK)),
        border: Border {
            color: header_color,
            width: 1.5,
            radius: 4.0.into(),
        },
        text_color: Some(WHITE),
        ..Default::default()
    })
    .into()
}

fn stat_tile(label: &str, value: &str) -> Element<'static, Message> {
    container(
        column![
            text(label.to_string()).size(10).font(MONO).color(DIM),
            text(value.to_string()).size(18).font(MONO).color(WHITE),
        ]
        .spacing(2)
        .align_x(Alignment::Center),
    )
    .padding(10)
    .width(Length::Fill)
    .style(|_| container::Style {
        background: Some(Background::Color(BLACK)),
        border: Border {
            color: RED_DARK,
            width: 1.0,
            radius: 3.0.into(),
        },
        ..Default::default()
    })
    .into()
}

fn severity_pill(label: &str, count: usize, sev: Severity) -> Element<'static, Message> {
    let color = severity_color(sev);
    container(
        row![
            text(format!("{} ", label)).size(11).font(MONO).color(color),
            text(count.to_string()).size(13).font(MONO).color(WHITE),
        ]
        .spacing(2)
        .align_y(Alignment::Center),
    )
    .padding(iced::Padding {
        top: 4.0,
        right: 10.0,
        bottom: 4.0,
        left: 10.0,
    })
    .style(move |_| container::Style {
        background: Some(Background::Color(BLACK)),
        border: Border {
            color,
            width: 1.0,
            radius: 3.0.into(),
        },
        ..Default::default()
    })
    .into()
}

fn drag_hover_overlay() -> Element<'static, Message> {
    // Full-screen scrim with a centered "drop zone" card.
    let card = container(
        column![
            text("⬇").size(72).color(RED_BRIGHT),
            Space::with_height(8),
            text("DROP TO SCAN").size(28).font(DISPLAY).color(WHITE),
            text("release to set target path")
                .size(13)
                .font(MONO)
                .color(DIM),
        ]
        .spacing(4)
        .align_x(Alignment::Center),
    )
    .padding(40)
    .style(|_| container::Style {
        background: Some(Background::Color(NEAR_BLACK)),
        border: Border {
            color: RED_BRIGHT,
            width: 3.0,
            radius: 8.0.into(),
        },
        text_color: Some(WHITE),
        ..Default::default()
    });

    container(card)
        .width(Length::Fill)
        .height(Length::Fill)
        .center_x(Length::Fill)
        .center_y(Length::Fill)
        .style(|_| container::Style {
            background: Some(Background::Color(Color {
                r: 0.0,
                g: 0.0,
                b: 0.0,
                a: 0.78,
            })),
            ..Default::default()
        })
        .into()
}

fn toast_overlay(toasts: &[Toast]) -> Element<'_, Message> {
    let mut col = column![].spacing(6);
    for (i, t) in toasts.iter().enumerate() {
        let (border_color, icon) = match t.kind {
            ToastKind::Success => (GREEN_OK, "✓"),
            ToastKind::Alert => (RED_BRIGHT, "⚠"),
            ToastKind::Info => (RED_BORDER, "›"),
        };
        col = col.push(
            container(
                row![
                    text(icon.to_string()).size(14).color(border_color),
                    text(t.message.clone()).size(12).font(MONO).color(WHITE).width(Length::Fill),
                    button(text("✕").font(MONO).size(10))
                        .on_press(Message::DismissToast(i))
                        .padding(4)
                        .style(toast_close_style),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            )
            .padding(10)
            .width(Length::Fixed(380.0))
            .style(move |_| container::Style {
                background: Some(Background::Color(NEAR_BLACK)),
                border: Border {
                    color: border_color,
                    width: 1.5,
                    radius: 4.0.into(),
                },
                text_color: Some(WHITE),
                ..Default::default()
            }),
        );
    }

    // Anchor the toast stack to the bottom-right corner.
    container(col)
        .padding(20)
        .width(Length::Fill)
        .height(Length::Fill)
        .align_x(iced::alignment::Horizontal::Right)
        .align_y(iced::alignment::Vertical::Bottom)
        .style(|_| container::Style {
            background: None,
            ..Default::default()
        })
        .into()
}

fn red_checkbox_style(_theme: &Theme, status: checkbox::Status) -> checkbox::Style {
    let checked = matches!(status, checkbox::Status::Active { is_checked: true } | checkbox::Status::Hovered { is_checked: true });
    checkbox::Style {
        background: Background::Color(if checked { RED } else { Color::TRANSPARENT }),
        icon_color: WHITE,
        border: Border {
            color: if checked { RED_BRIGHT } else { RED_BORDER },
            width: 1.5,
            radius: 3.0.into(),
        },
        text_color: Some(WHITE),
    }
}

fn toast_close_style(_theme: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered => Color { r: 0.18, g: 0.04, b: 0.05, a: 1.0 },
        _ => Color::TRANSPARENT,
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: DIM,
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 3.0.into(),
        },
        ..Default::default()
    }
}


// ============================================================================
// HELPERS
// ============================================================================

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn downloads_dir() -> Option<PathBuf> {
    home_dir().map(|h| h.join("Downloads"))
}

fn truncate_path(p: &PathBuf, max: usize) -> String {
    let s = p.to_string_lossy();
    if s.chars().count() <= max {
        s.into_owned()
    } else {
        let tail: String = s.chars().rev().take(max - 3).collect();
        let tail: String = tail.chars().rev().collect();
        format!("...{}", tail)
    }
}

fn truncate_for_toast(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let prefix: String = s.chars().take(max - 1).collect();
        format!("{}…", prefix)
    }
}

// ============================================================================
// STYLE FUNCTIONS
// ============================================================================

fn sidebar_button_style(active: bool, status: button::Status) -> button::Style {
    if active {
        return button::Style {
            background: Some(Background::Color(NAV_ACTIVE_BG)),
            text_color: WHITE,
            border: Border {
                color: Color::TRANSPARENT,
                width: 0.0,
                radius: 0.0.into(),
            },
            ..Default::default()
        };
    }
    let (bg, fg) = match status {
        button::Status::Hovered => (NAV_HOVER_BG, WHITE),
        _ => (Color::TRANSPARENT, DIM),
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: fg,
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 0.0.into(),
        },
        ..Default::default()
    }
}

fn card_button_style(_theme: &Theme, status: button::Status) -> button::Style {
    let (bg, border) = match status {
        button::Status::Hovered => (CARD_BG_HOVER, RED_BRIGHT),
        button::Status::Pressed => (CARD_BG, RED_DARK),
        _ => (CARD_BG, RED_BORDER),
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: WHITE,
        border: Border {
            color: border,
            width: 1.5,
            radius: 6.0.into(),
        },
        ..Default::default()
    }
}

/// Strips the default border/background from a `text_input` so it can sit
/// inside a styled container that owns the visual chrome.
fn transparent_input_style(_theme: &Theme, status: text_input::Status) -> text_input::Style {
    let border_color = match status {
        text_input::Status::Focused { .. } => Color::TRANSPARENT,
        _ => Color::TRANSPARENT,
    };
    text_input::Style {
        background: Background::Color(Color::TRANSPARENT),
        border: Border {
            color: border_color,
            width: 0.0,
            radius: 0.0.into(),
        },
        icon: DIM,
        placeholder: VERY_DIM,
        value: WHITE,
        selection: RED_DARK,
    }
}

fn ghost_button_style(_theme: &Theme, status: button::Status) -> button::Style {
    let (bg, fg, border) = match status {
        button::Status::Hovered => (Color { r: 0.18, g: 0.04, b: 0.05, a: 1.0 }, WHITE, RED_BRIGHT),
        button::Status::Pressed => (Color { r: 0.25, g: 0.06, b: 0.08, a: 1.0 }, WHITE, RED_BRIGHT),
        _ => (Color::TRANSPARENT, DIM, RED_BORDER),
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: fg,
        border: Border {
            color: border,
            width: 1.0,
            radius: 3.0.into(),
        },
        ..Default::default()
    }
}

fn red_button_style(_theme: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered => RED_BRIGHT,
        button::Status::Pressed => RED_DARK,
        _ => RED,
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: WHITE,
        border: Border {
            color: RED_BRIGHT,
            width: 1.0,
            radius: 4.0.into(),
        },
        ..Default::default()
    }
}

fn restore_button_style(_theme: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered => Color { r: 0.10, g: 0.30, b: 0.13, a: 1.0 },
        button::Status::Pressed => Color { r: 0.05, g: 0.20, b: 0.08, a: 1.0 },
        _ => Color { r: 0.07, g: 0.25, b: 0.10, a: 1.0 },
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: WHITE,
        border: Border {
            color: GREEN_OK,
            width: 1.0,
            radius: 4.0.into(),
        },
        ..Default::default()
    }
}

fn cancel_button_style(_theme: &Theme, status: button::Status) -> button::Style {
    // Cancel is outlined rather than filled — visually distinct from "scan."
    let (bg, border) = match status {
        button::Status::Hovered => (
            Color { r: 0.18, g: 0.04, b: 0.05, a: 1.0 },
            RED_BRIGHT,
        ),
        _ => (Color::TRANSPARENT, RED_BORDER),
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: WHITE,
        border: Border {
            color: border,
            width: 1.5,
            radius: 4.0.into(),
        },
        ..Default::default()
    }
}

fn severity_card_style(severity: Severity) -> impl Fn(&Theme) -> container::Style + 'static {
    let (border, bg) = match severity {
        Severity::Low => (SEV_LOW, SEV_LOW_BG),
        Severity::Medium => (SEV_MEDIUM, SEV_MEDIUM_BG),
        Severity::High => (SEV_HIGH, SEV_HIGH_BG),
    };
    move |_| container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border,
            width: 1.5,
            radius: 4.0.into(),
        },
        text_color: Some(WHITE),
        ..Default::default()
    }
}

fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Low => "LOW",
        Severity::Medium => "MED",
        Severity::High => "HIGH",
    }
}

fn severity_color(severity: Severity) -> Color {
    match severity {
        Severity::Low => SEV_LOW,
        Severity::Medium => SEV_MEDIUM,
        Severity::High => SEV_HIGH,
    }
}

// Old style — kept for quarantine entries (which we don't have severity info for).
fn threat_card_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(THREAT_BG)),
        border: Border {
            color: RED,
            width: 1.5,
            radius: 4.0.into(),
        },
        text_color: Some(WHITE),
        ..Default::default()
    }
}

/// Wrap any column content in a vertical scrollable that has a wider, edge-anchored rail.
/// Use this everywhere instead of bare `scrollable(...)`.
fn scroll_wrap<'a>(
    content: impl Into<Element<'a, Message>>,
) -> iced::widget::Scrollable<'a, Message> {
    use iced::widget::scrollable::{Anchor, Direction, Scrollbar};
    scrollable(content)
        .direction(Direction::Vertical(
            Scrollbar::new()
                .width(12.0) // thicker rail
                .scroller_width(10.0) // thumb just under rail width
                .margin(0.0) // flush against the right edge
                .anchor(Anchor::Start),
        ))
        .height(Length::Fill)
        .style(dark_scroll_style)
}

fn dark_scroll_style(theme: &Theme, status: scrollable::Status) -> scrollable::Style {
    let mut style = scrollable::default(theme, status);
    style.container.background = Some(Background::Color(Color::TRANSPARENT));

    // Only show the rail when the *rail itself* is hovered or actively
    // dragged. Hovering anywhere else in the scrollable should leave the
    // rail invisible — that's what eliminates the "ghost scrollbar" look
    // when content fits in the viewport.
    let active = match status {
        scrollable::Status::Hovered {
            is_vertical_scrollbar_hovered: true,
            ..
        } => true,
        scrollable::Status::Dragged {
            is_vertical_scrollbar_dragged: true,
            ..
        } => true,
        _ => false,
    };

    if active {
        style.vertical_rail.background = Some(Background::Color(PROGRESS_BG));
        style.vertical_rail.scroller.color = RED_DARK;
        style.vertical_rail.scroller.border = Border {
            color: RED_BORDER,
            width: 1.0,
            radius: 4.0.into(),
        };
    } else {
        style.vertical_rail.background = Some(Background::Color(Color::TRANSPARENT));
        style.vertical_rail.scroller.color = Color::TRANSPARENT;
        style.vertical_rail.scroller.border = Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 4.0.into(),
        };
    }
    style.vertical_rail.border = Border {
        color: Color::TRANSPARENT,
        width: 0.0,
        radius: 0.0.into(),
    };

    style.horizontal_rail.background = Some(Background::Color(Color::TRANSPARENT));
    style.horizontal_rail.scroller.color = Color::TRANSPARENT;
    style
}