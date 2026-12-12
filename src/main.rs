#![cfg_attr(all(not(debug_assertions), target_os = "windows"), windows_subsystem = "windows")]

mod blocklist;
mod extensions;
mod icon;
mod mcp;
mod memory;
mod security;
mod speedtest;
mod state;
mod tor;
mod ui;
mod updater;
mod webview_ext;

use crate::security::{
    CookiePolicy, HistoryRetention, NavigationDecision, NavigationEvalOpts, SecurityLevel,
    ShieldMode,
};
use crate::speedtest::SpeedTestState;
use crate::state::{
    AppTheme, BlockedPageData, Bookmark, ClosedTabEntry, DownloadEntry, DownloadPrompt,
    ExtensionRecord, PermissionPrompt, PersistentStore, PopupPrompt, SidebarMode,
    SidebarPosition, TabHoverMode, TabRuntime, TabSnapshot, TabWidthMode, internal_page_title,
};
use crate::tor::{TorInstallState, TorProcessGuard};
use crate::updater::UpdateState;
use crate::webview_ext::{BrowserEvent, ShieldPolicy, ShortcutAction};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tao::dpi::{LogicalSize, PhysicalPosition};
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
#[cfg(target_os = "linux")]
use tao::platform::unix::WindowExtUnix;
#[cfg(target_os = "windows")]
use tao::platform::windows::{WindowBuilderExtWindows, WindowExtWindows};
use tao::window::{Fullscreen, Theme as TaoTheme, Window, WindowBuilder};
#[cfg(target_os = "windows")]
use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Environment;
#[cfg(target_os = "windows")]
use windows::Win32::Foundation::HWND;
#[cfg(target_os = "windows")]
use windows::Win32::Graphics::Dwm::{DWMWA_USE_IMMERSIVE_DARK_MODE, DwmSetWindowAttribute};
#[cfg(target_os = "windows")]
use windows::Win32::System::DataExchange::GetClipboardSequenceNumber;
#[cfg(target_os = "windows")]
use windows::Win32::UI::WindowsAndMessaging::{
    GetForegroundWindow, SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE, WDA_NONE,
};
#[cfg(target_os = "windows")]
use windows_core::BOOL;
use wry::http::Response;
#[cfg(target_os = "windows")]
use wry::{
    MemoryUsageLevel, ScrollBarStyle, Theme as WryTheme, WebViewBuilderExtWindows,
    WebViewExtWindows,
};
#[cfg(target_os = "linux")]
use wry::{ProxyConfig, ProxyEndpoint, WebViewBuilderExtUnix};
use wry::{
    NewWindowResponse, PageLoadEvent, PermissionKind, PermissionResponse, Rect, WebContext,
    WebView, WebViewBuilder,
    dpi::{PhysicalPosition as WryPhysicalPosition, PhysicalSize as WryPhysicalSize},
};

const BASE_CHROME_HEIGHT: u32 = 86;
const PROMPT_HEIGHT: u32 = 44;
const DRAWER_HEIGHT: u32 = 198;

fn default_neg_one() -> i32 {
    -1
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PopoverKind {
    None,
    Downloads,
    Omnibox,
    Extensions,
    Tools,
    ExtPopup(String),
}

fn decode_base64_bytes(input: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in input.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' | b'\r' | b'\n' | b' ' | b'\t' => continue,
            _ => continue,
        };
        buf = (buf << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    out
}

fn serve_obstruct_protocol(
    req: &wry::http::Request<Vec<u8>>,
    wp_shared: &Arc<RwLock<Option<PathBuf>>>,
    ext_shared: &Arc<RwLock<Vec<ExtensionRecord>>>,
) -> Response<Cow<'static, [u8]>> {
    let path = req.uri().path();
    if path == "/ext-icon" {
        let ext_id = req
            .uri()
            .query()
            .and_then(|q| {
                url::form_urlencoded::parse(q.as_bytes())
                    .find(|(k, _)| k == "id")
                    .map(|(_, v)| v.into_owned())
            })
            .unwrap_or_default();
        if let Ok(list) = ext_shared.read() {
            if let Some(rec) = list.iter().find(|e| e.id == ext_id) {
                if let Some((mime, bytes)) = extensions::read_extension_icon_bytes(rec) {
                    return Response::builder()
                        .header("Content-Type", mime)
                        .header("Cache-Control", "no-store")
                        .body(Cow::Owned(bytes))
                        .unwrap();
                }
            }
        }
        return Response::builder()
            .header("Content-Type", "image/svg+xml; charset=utf-8")
            .body(Cow::Borrowed(
                br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#5eead4" stroke-width="1.8"><path d="M19 11V9a2 2 0 0 0-2-2h-2V5a2 2 0 1 0-4 0v2H9a2 2 0 0 0-2 2v2H5a2 2 0 1 0 0 4h2v2a2 2 0 0 0 2 2h2v-2a2 2 0 1 1 4 0v2h2a2 2 0 0 0 2-2v-2h2a2 2 0 1 0 0-4h-2z"/></svg>"##
                    as &'static [u8],
            ))
            .unwrap();
    }
    let wp_guard = wp_shared.read().ok().and_then(|g| g.clone());
    let (mime, body) = ui::serve_shell_asset(path, wp_guard.as_deref());
    Response::builder()
        .header("Content-Type", mime)
        .header("Cache-Control", "no-store")
        .body(Cow::Owned(body))
        .unwrap()
}

#[derive(Debug, Clone, Default)]
struct NavPolicy {
    https_only: bool,
    strip_tracking_params: bool,
    de_amp: bool,
    unwrap_redirects: bool,
    tor_only_onion: bool,
    http_exceptions: HashSet<String>,
}

#[derive(Debug, Clone, Default)]
struct PermPolicy {
    block_invasive: bool,
    speech_local: bool,
    google_push: bool,
    tab_hosts: HashMap<u64, String>,
    allowed_once: HashSet<(u64, String)>,
}

#[derive(Debug, Clone, Default)]
struct DownloadPolicy {
    next_id: u64,
    download_dir: String,
    ask_where_to_save: bool,
    allow_once_urls: HashSet<String>,
}

#[derive(Debug, Clone, Default)]
struct PopupPolicy {
    block_popups: bool,
}

#[derive(Debug, Deserialize)]
struct HistoryItemRef {
    url: String,
    timestamp: String,
    #[serde(default)]
    epoch_secs: u64,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum UiCommand {
    NewTab {
        #[serde(default)]
        private: bool,
        #[serde(default)]
        tor: bool,
    },
    NewTabUrl {
        url: String,
        #[serde(default)]
        private: bool,
        #[serde(default = "default_true")]
        focus: bool,
    },
    SwitchTab {
        id: u64,
    },
    CloseTab {
        id: u64,
    },
    ReorderTab {
        id: u64,
        to_index: usize,
    },
    DetachTab {
        id: u64,
        #[serde(default)]
        screen_x: i32,
        #[serde(default)]
        screen_y: i32,
    },
    NavigateActive {
        input: String,
    },
    OpenInternal {
        page: String,
    },
    OpenSettingsSection {
        section: String,
    },
    GoBack,
    GoForward,
    Reload,
    ToggleBookmark,
    AddBookmark {
        title: String,
        url: String,
    },
    RemoveBookmark {
        id: u64,
    },
    ToggleDrawer,
    ToggleDownloadsPopover,
    ToggleExtensionsPopover,
    ToggleToolsPopover,
    ClosePopovers,
    SetOmniboxDropdown {
        height: u32,
        #[serde(default)]
        items: Vec<String>,
        #[serde(default = "default_neg_one")]
        sel: i32,
        #[serde(default)]
        left: i32,
        #[serde(default)]
        width: u32,
    },
    PickSearchQuery {
        query: String,
    },
    InstallActiveWebstore,
    InstallExtensionInput {
        input: String,
    },
    PickExtensionFolder,
    PickExtensionPackage,
    ToggleExtension {
        id: String,
    },
    ToggleExtensionIncognito {
        id: String,
    },
    RemoveExtension {
        id: String,
    },
    OpenExtensionPopup {
        id: String,
    },
    OpenExtensionOptions {
        id: String,
    },
    ToggleSiteShield,
    ToggleSiteScripts,
    ToggleSiteForget,
    ToggleSetting {
        key: String,
    },
    SetSetting {
        key: String,
        value: serde_json::Value,
    },
    HibernateInactive,
    ClearBrowsingData,
    ClearGranular {
        history: bool,
        cookies: bool,
        cache: bool,
        downloads: bool,
    },
    ClearHistory,
    RemoveHistoryEntries {
        items: Vec<HistoryItemRef>,
    },
    ReopenClosedTab {
        index: usize,
    },
    RemoveSearchQuery {
        query: String,
    },
    PermissionReply {
        id: u64,
        allow: bool,
    },
    AllowPopup,
    ForceDownload {
        id: u64,
    },
    DismissPrompt,
    OpenDownload {
        path: String,
    },
    RevealDownload {
        path: String,
    },
    CopyDownloadLink {
        url: String,
    },
    RemoveDownload {
        #[serde(default)]
        id: u64,
        #[serde(default)]
        path: String,
        #[serde(default)]
        url: String,
    },
    AllowHttpOverride {
        url: String,
    },
    AddCustomDomain {
        domain: String,
    },
    RemoveCustomDomain {
        domain: String,
    },
    AddEmailAlias {
        alias: String,
    },
    RemoveEmailAlias {
        alias: String,
    },
    PickDownloadDir,
    AddLanguage {
        lang: String,
    },
    MoveLanguage {
        index: usize,
        dir: i32,
    },
    RemoveLanguage {
        index: usize,
    },
    TestTor,
    OpenTorUrl {
        url: String,
    },
    InstallTorEngine {
        url: String,
    },
    OpenSpeedTest,
    RunSpeedTest,
    CheckUpdates,
    ApplyUpdate,
    PickHomeWallpaper,
    ClearHomeWallpaper,
    DragWindow,
    WinMinimize,
    WinToggleMaximize,
    WinClose,
    ToggleTabMute {
        id: u64,
    },
    SetSidebarHovered {
        hovered: bool,
    },
    TakeScreenshot,
    ExportPdf,
    ToggleScreenRecord,
    SaveRecordingStart {
        filename: String,
    },
    SaveRecordingChunk {
        data_b64: String,
    },
    SaveRecordingFinish,
    SetRecordingState {
        active: bool,
    },
    CopyText {
        text: String,
        #[serde(default)]
        notice: Option<String>,
    },
}

#[derive(Serialize)]
struct ChromePayload {
    theme: AppTheme,
    ram_mb: u64,
    total_ram_mb: u64,
    awake_tabs: usize,
    hibernated_tabs: usize,
    total_blocked: u64,
    active_tab_id: u64,
    tabs: Vec<TabSnapshot>,
    drawer_open: bool,
    has_open_popover: bool,
    search_history: Vec<String>,
    permission_prompt: Option<PermissionPrompt>,
    popup_prompt: Option<PopupPrompt>,
    download_prompt: Option<DownloadPrompt>,
    notice_banner: Option<String>,
    has_recent_download: bool,
    enabled_extensions_count: usize,
    active_webstore_id: Option<String>,
    active_webstore_installed: bool,
    ext_install_busy: bool,
    recording_active: bool,
    cdp_active_port: Option<u16>,
    settings: state::Settings,
}

#[derive(Serialize)]
struct InternalPayload {
    theme: AppTheme,
    page: String,
    is_private: bool,
    is_tor: bool,
    ram_mb: u64,
    total_ram_mb: u64,
    awake_tabs: usize,
    hibernated_tabs: usize,
    tor_status: String,
    tor_install: TorInstallState,
    has_home_wallpaper: bool,
    home_wallpaper_rev: u64,
    preferred_settings_tab: Option<String>,
    has_open_popover: bool,
    settings: state::Settings,
    bookmarks: Vec<Bookmark>,
    downloads: Vec<DownloadEntry>,
    history: Vec<state::HistoryEntry>,
    search_history: Vec<String>,
    closed_tabs: Vec<ClosedTabEntry>,
    extensions: Vec<ExtensionRecord>,
    ext_install_busy: bool,
    ext_install_msg: String,
    native_extensions_supported: bool,
    blocked_page: Option<BlockedPageData>,
    speed_test: SpeedTestState,
    update_state: UpdateState,
    blocked_domains_total: usize,
    recording_active: bool,
    cdp_active_port: Option<u16>,
    mcp_bridge_port: Option<u16>,
    agent_bridge_token: String,
    exe_path: String,
}

#[derive(Serialize)]
struct PopoverPayload<'a> {
    theme: AppTheme,
    kind: &'a str,
    downloads: &'a [DownloadEntry],
    omni_items: &'a [String],
    omni_sel: i32,
    extensions: &'a [ExtensionRecord],
    recording_active: bool,
    cdp_active_port: Option<u16>,
}

struct BrowserApp {
    window: Window,
    #[cfg(target_os = "windows")]
    shared_env: ICoreWebView2Environment,
    #[cfg(target_os = "windows")]
    tor_env: Option<ICoreWebView2Environment>,
    #[cfg(target_os = "windows")]
    tor_env_addr: Option<String>,
    #[cfg(target_os = "linux")]
    gtk_fixed: gtk::Fixed,
    #[cfg(target_os = "linux")]
    shell_ctx: WebContext,
    #[cfg(target_os = "linux")]
    web_ctx: WebContext,
    tor_guard: TorProcessGuard,
    tor_install: TorInstallState,
    pending_tor_url: Option<(u64, String)>,
    chrome_webview: WebView,
    internal_webview: WebView,
    popover_webview: Option<WebView>,
    ext_popup_webview: Option<WebView>,
    left_panel_webview: Option<WebView>,
    right_panel_webview: Option<WebView>,
    proxy: EventLoopProxy<BrowserEvent>,
    start_instant: Instant,

    store: PersistentStore,
    wallpaper_path_shared: Arc<RwLock<Option<PathBuf>>>,
    extensions_shared: Arc<RwLock<Vec<ExtensionRecord>>>,
    home_wallpaper_rev: u64,
    preferred_settings_tab: Option<String>,
    sidebar_hovered: bool,
    should_exit: bool,
    tick_count: u64,
    tabs: Vec<TabRuntime>,
    closed_tabs: VecDeque<ClosedTabEntry>,
    active_tab_id: u64,
    next_tab_id: u64,
    next_prompt_id: u64,

    drawer_open: bool,
    popover_kind: PopoverKind,
    popover_ready: bool,
    omni_popup_items: Vec<String>,
    omni_popup_sel: i32,
    omni_popup_rect: (i32, u32),
    permission_prompt: Option<(PermissionPrompt, String)>,
    popup_prompt: Option<PopupPrompt>,
    download_prompt: Option<DownloadPrompt>,
    notice_banner: Option<String>,
    notice_ticks: u8,
    downloads: Vec<DownloadEntry>,
    has_recent_download: bool,
    tor_status: String,
    #[cfg(target_os = "windows")]
    last_clipboard_seq: u32,
    web_extensions_synced: bool,
    loaded_profile_ext_ids: HashSet<String>,
    pending_ext_open: Option<(String, bool)>,
    ext_install_busy: bool,
    ext_install_msg: String,

    ram_mb: u64,
    total_ram_mb: u64,
    chrome_ready: bool,
    internal_ready: bool,
    smoke_test: bool,
    is_headless: bool,
    is_minimized: bool,
    web_fullscreen: bool,
    ui_dirty: bool,
    last_ui_push: Instant,
    last_chrome_hash: u64,
    last_panel_hash: u64,
    last_internal_hash: u64,
    last_popover_hash: u64,
    speed_test: SpeedTestState,
    update_state: UpdateState,
    cdp_active_port: Option<u16>,
    recording_active: bool,
    recording_path: Option<PathBuf>,
    recording_file: Option<std::fs::File>,
    agent_replies: Option<mcp::ReplyMap>,
    agent_bridge_port: Option<u16>,
    agent_bridge_token: String,
    agent_wait_navs: Vec<(u64, u64, Instant)>,

    shield_policy: Arc<RwLock<ShieldPolicy>>,
    nav_policy: Arc<RwLock<NavPolicy>>,
    perm_policy: Arc<RwLock<PermPolicy>>,
    dl_policy: Arc<RwLock<DownloadPolicy>>,
    popup_policy: Arc<RwLock<PopupPolicy>>,
}

impl BrowserApp {
    fn now_secs(&self) -> u64 {
        self.start_instant.elapsed().as_secs()
    }

    fn current_chrome_height(&self) -> u32 {
        let mut h = BASE_CHROME_HEIGHT;
        if self.permission_prompt.is_some()
            || self.popup_prompt.is_some()
            || self.download_prompt.is_some()
            || self.notice_banner.is_some()
        {
            h += PROMPT_HEIGHT;
        }
        if self.drawer_open {
            h += DRAWER_HEIGHT;
        }
        h
    }

    fn base_popover_anchor_y(&self) -> u32 {
        let mut y = BASE_CHROME_HEIGHT;
        if self.permission_prompt.is_some()
            || self.popup_prompt.is_some()
            || self.download_prompt.is_some()
            || self.notice_banner.is_some()
        {
            y += PROMPT_HEIGHT;
        }
        y
    }

    fn set_webview_bounds(&self, wv: &WebView, rect: Rect) {
        #[cfg(target_os = "windows")]
        let _ = wv.set_bounds(rect);
        #[cfg(target_os = "linux")]
        webview_ext::sync_gtk_fixed_bounds(&self.gtk_fixed, wv, rect);
    }

    fn set_webview_low_mem(&self, wv: &WebView, low: bool) {
        #[cfg(target_os = "windows")]
        let _ = wv.set_memory_usage_level(if low {
            MemoryUsageLevel::Low
        } else {
            MemoryUsageLevel::Normal
        });
        #[cfg(not(target_os = "windows"))]
        let _ = (wv, low);
    }

    fn close_floating_overlays(&mut self) {
        let was_omni = self.popover_kind == PopoverKind::Omnibox;
        if self.popover_kind != PopoverKind::None
            || self.popover_webview.is_some()
            || self.ext_popup_webview.is_some()
        {
            self.popover_kind = PopoverKind::None;
            self.popover_ready = false;
            self.popover_webview = None;
            self.ext_popup_webview = None;
            self.omni_popup_items.clear();
            self.omni_popup_sel = -1;
            self.last_popover_hash = 0;
            self.ui_dirty = true;
            if was_omni && self.chrome_ready {
                let _ = self
                    .chrome_webview
                    .evaluate_script("window.__OBSTRUCT_CLOSE_OMNI__ && window.__OBSTRUCT_CLOSE_OMNI__(false);");
            }
        }
    }

    fn close_chrome_popovers(&mut self) {
        self.drawer_open = false;
        self.close_floating_overlays();
    }

    fn scaled_px(&self, logical: u32) -> i32 {
        (logical as f64 * self.window.scale_factor()).round().max(0.0) as i32
    }

    fn panel_logical_widths(&self) -> (u32, u32) {
        let s = &self.store.settings;
        let rail_w = if s.sidebar_mode == SidebarMode::Always || self.sidebar_hovered {
            48
        } else {
            10
        };
        let has_left_rail =
            s.sidebar_mode != SidebarMode::Never && s.sidebar_position == SidebarPosition::Left;
        let has_right_rail =
            s.sidebar_mode != SidebarMode::Never && s.sidebar_position == SidebarPosition::Right;
        let vtabs_w = if s.vertical_tabs { 226 } else { 0 };
        let left_l = (if has_left_rail { rail_w } else { 0 }) + vtabs_w;
        let right_l = if has_right_rail { rail_w } else { 0 };
        (left_l, right_l)
    }

    fn compute_rects(&self) -> (Rect, Rect, Rect, Rect, i32, i32) {
        let win = self.window.inner_size();
        let win_w = (win.width as i32).max(320);
        let win_h = (win.height as i32).max(240);
        if self.web_fullscreen {
            let hidden = Rect {
                position: WryPhysicalPosition::new(0, 0).into(),
                size: WryPhysicalSize::new(1, 1).into(),
            };
            let full = Rect {
                position: WryPhysicalPosition::new(0, 0).into(),
                size: WryPhysicalSize::new(win_w as u32, win_h as u32).into(),
            };
            return (hidden, hidden, hidden, full, 0, 0);
        }
        let chrome_h = self.scaled_px(self.current_chrome_height()).min(win_h - 80).max(40);
        let body_h = (win_h - chrome_h).max(80);
        let (left_l, right_l) = self.panel_logical_widths();
        let mut left_w = if left_l > 0 { self.scaled_px(left_l) } else { 0 };
        let mut right_w = if right_l > 0 { self.scaled_px(right_l) } else { 0 };
        if left_w + right_w > win_w - 200 {
            left_w = left_w.min((win_w - 200).max(0));
            right_w = right_w.min((win_w - 200 - left_w).max(0));
        }
        let content_w = (win_w - left_w - right_w).max(120);

        let chrome_rect = Rect {
            position: WryPhysicalPosition::new(0, 0).into(),
            size: WryPhysicalSize::new(win_w as u32, chrome_h as u32).into(),
        };
        let left_rect = Rect {
            position: WryPhysicalPosition::new(0, chrome_h).into(),
            size: WryPhysicalSize::new(left_w.max(0) as u32, body_h as u32).into(),
        };
        let right_rect = Rect {
            position: WryPhysicalPosition::new(win_w - right_w, chrome_h).into(),
            size: WryPhysicalSize::new(right_w.max(0) as u32, body_h as u32).into(),
        };
        let content_rect = Rect {
            position: WryPhysicalPosition::new(left_w, chrome_h).into(),
            size: WryPhysicalSize::new(content_w as u32, body_h as u32).into(),
        };
        (chrome_rect, left_rect, right_rect, content_rect, left_w, right_w)
    }

    fn content_rect(&self) -> Rect {
        self.compute_rects().3
    }

    fn compute_popover_rect(&self) -> Rect {
        let win = self.window.inner_size();
        let win_w = (win.width as i32).max(320);
        let win_h = (win.height as i32).max(240);
        let right_w = self.scaled_px(self.panel_logical_widths().1);
        let (x, y, w, h) = match &self.popover_kind {
            PopoverKind::Downloads => {
                let w = self.scaled_px(360).min(win_w - 24);
                let y = self.scaled_px(self.base_popover_anchor_y().saturating_sub(4));
                let max_h = (win_h - y - 12).max(160);
                let h = self.scaled_px(356).min(max_h);
                let x = (win_w - right_w - w - self.scaled_px(44)).clamp(8, (win_w - w - 8).max(8));
                (x, y, w, h)
            }
            PopoverKind::Extensions => {
                let rows = self.store.extensions.len().clamp(1, 5) as u32;
                let logical_h = (118 + rows * 54).clamp(186, 388);
                let w = self.scaled_px(344).min(win_w - 24);
                let y = self.scaled_px(self.base_popover_anchor_y().saturating_sub(4));
                let max_h = (win_h - y - 12).max(160);
                let h = self.scaled_px(logical_h).min(max_h);
                let x = (win_w - right_w - w - self.scaled_px(76)).clamp(8, (win_w - w - 8).max(8));
                (x, y, w, h)
            }
            PopoverKind::Omnibox => {
                let (omni_l, omni_w) = self.omni_popup_rect;
                let logical_h = (42 + (self.omni_popup_items.len().min(6) as u32) * 34).clamp(76, 250);
                let x = self.scaled_px(omni_l.max(0) as u32).clamp(0, (win_w - 240).max(0));
                let w = self.scaled_px(omni_w.max(240)).min((win_w - x).max(240));
                let h = self.scaled_px(logical_h).min(win_h - 96);
                let y = self.scaled_px(82);
                (x, y, w, h)
            }
            PopoverKind::Tools => {
                let w = self.scaled_px(316).min(win_w - 24);
                let y = self.scaled_px(self.base_popover_anchor_y().saturating_sub(4));
                let max_h = (win_h - y - 12).max(160);
                let h = self.scaled_px(250).min(max_h);
                let x = (win_w - right_w - w - self.scaled_px(108)).clamp(8, (win_w - w - 8).max(8));
                (x, y, w, h)
            }
            PopoverKind::ExtPopup(_) => {
                let w = self.scaled_px(400).min(win_w - 24);
                let y = self.scaled_px(self.base_popover_anchor_y().saturating_sub(4));
                let max_h = (win_h - y - 12).max(160);
                let h = self.scaled_px(520).min(max_h);
                let x = (win_w - right_w - w - self.scaled_px(76)).clamp(8, (win_w - w - 8).max(8));
                (x, y, w, h)
            }
            PopoverKind::None => (0, 0, 1, 1),
        };
        Rect {
            position: WryPhysicalPosition::new(x, y).into(),
            size: WryPhysicalSize::new(w.max(80) as u32, h.max(60) as u32).into(),
        }
    }

    fn spawn_popover_shell_webview(&mut self, bounds: Rect) -> Option<WebView> {
        let proxy_ipc = self.proxy.clone();
        let proxy_load = self.proxy.clone();
        let url = "obstruct://shell/popover.html";

        #[cfg(target_os = "windows")]
        let built = {
            let wp_shared = self.wallpaper_path_shared.clone();
            let ext_shared = self.extensions_shared.clone();
            let wry_theme = if self.store.settings.theme == AppTheme::Dark {
                WryTheme::Dark
            } else {
                WryTheme::Light
            };
            WebViewBuilder::new()
                .with_environment(self.shared_env.clone())
                .with_theme(wry_theme)
                .with_scroll_bar_style(ScrollBarStyle::FluentOverlay)
                .with_profile_name("obstruct_shell")
                .with_https_scheme(true)
                .with_bounds(bounds)
                .with_custom_protocol("obstruct".to_string(), move |_id, req| {
                    serve_obstruct_protocol(&req, &wp_shared, &ext_shared)
                })
                .with_navigation_handler(|uri| {
                    uri.starts_with("https://obstruct.") || uri.starts_with("obstruct://")
                })
                .with_ipc_handler(move |req| {
                    let uri = req.uri().to_string();
                    if uri.starts_with("https://obstruct.") || uri.starts_with("obstruct://") {
                        let _ = proxy_ipc.send_event(BrowserEvent::IpcChrome(req.into_body()));
                    }
                })
                .with_on_page_load_handler(move |ev, _| {
                    if matches!(ev, PageLoadEvent::Finished) {
                        let _ = proxy_load.send_event(BrowserEvent::PopoverLoaded);
                    }
                })
                .with_url(url)
                .build_as_child(&self.window)
                .ok()?
        };

        #[cfg(target_os = "linux")]
        let built = {
            let wv = WebViewBuilder::new_with_web_context(&mut self.shell_ctx)
                .with_bounds(bounds)
                .with_navigation_handler(|uri| {
                    uri.starts_with("https://obstruct.") || uri.starts_with("obstruct://")
                })
                .with_ipc_handler(move |req| {
                    let uri = req.uri().to_string();
                    if uri.starts_with("https://obstruct.") || uri.starts_with("obstruct://") {
                        let _ = proxy_ipc.send_event(BrowserEvent::IpcChrome(req.into_body()));
                    }
                })
                .with_on_page_load_handler(move |ev, _| {
                    if matches!(ev, PageLoadEvent::Finished) {
                        let _ = proxy_load.send_event(BrowserEvent::PopoverLoaded);
                    }
                })
                .with_url(url)
                .build_gtk(&self.gtk_fixed)
                .ok()?;
            webview_ext::sync_gtk_fixed_bounds(&self.gtk_fixed, &wv, bounds);
            wv
        };

        webview_ext::configure_shell_webview(&built, self.proxy.clone());
        webview_ext::bring_webview_to_front(&built);
        Some(built)
    }

    #[cfg(target_os = "windows")]
    fn spawn_extension_popup_webview(
        &mut self,
        ext_id: &str,
        bounds: Rect,
        defer_nav: bool,
    ) -> Option<WebView> {
        let rec = self.store.extensions.iter().find(|e| e.id == ext_id)?.clone();
        let rel = rec.popup_path.as_deref()?.trim_start_matches('/');
        let rt_id = if !rec.runtime_id.is_empty() {
            rec.runtime_id.as_str()
        } else {
            rec.id.as_str()
        };
        let popup_url = if defer_nav {
            "about:blank".to_string()
        } else {
            format!("chrome-extension://{rt_id}/{rel}")
        };
        let proxy_new = self.proxy.clone();
        let wry_theme = if self.store.settings.theme == AppTheme::Dark {
            WryTheme::Dark
        } else {
            WryTheme::Light
        };
        let built = WebViewBuilder::new()
            .with_environment(self.shared_env.clone())
            .with_theme(wry_theme)
            .with_scroll_bar_style(ScrollBarStyle::FluentOverlay)
            .with_profile_name("obstruct_web")
            .with_browser_extensions_enabled(true)
            .with_bounds(bounds)
            .with_navigation_handler(|uri| {
                uri == "about:blank"
                    || uri.starts_with("chrome-extension://")
                    || uri.starts_with("extension://")
                    || uri.starts_with("blob:")
                    || uri.starts_with("data:")
            })
            .with_new_window_req_handler(move |uri, _| {
                if uri.starts_with("http://")
                    || uri.starts_with("https://")
                    || uri.starts_with("chrome-extension://")
                    || uri.starts_with("extension://")
                {
                    let _ = proxy_new.send_event(BrowserEvent::NewTabRequested {
                        url: uri,
                        is_private: false,
                        is_tor: false,
                        focus: !webview_ext::is_bg_modifier_or_middle_down(),
                    });
                }
                NewWindowResponse::Deny
            })
            .with_url(&popup_url)
            .build_as_child(&self.window)
            .ok()?;
        webview_ext::configure_shell_webview(&built, self.proxy.clone());
        webview_ext::bring_webview_to_front(&built);
        Some(built)
    }

    fn push_popover_state(&mut self) {
        if !self.popover_ready {
            return;
        }
        let Some(pv) = &self.popover_webview else {
            return;
        };
        let kind_str = match self.popover_kind {
            PopoverKind::Downloads => "downloads",
            PopoverKind::Omnibox => "omnibox",
            PopoverKind::Extensions => "extensions",
            PopoverKind::Tools => "tools",
            _ => return,
        };
        let dl_slice: Vec<DownloadEntry> = self.downloads.iter().take(6).cloned().collect();
        let payload = PopoverPayload {
            theme: self.store.settings.theme,
            kind: kind_str,
            downloads: &dl_slice,
            omni_items: &self.omni_popup_items,
            omni_sel: self.omni_popup_sel,
            extensions: &self.store.extensions,
            recording_active: self.recording_active,
            cdp_active_port: self.cdp_active_port,
        };
        if let Ok(json) = serde_json::to_string(&payload) {
            let h = hash_u64(&json);
            if h != self.last_popover_hash {
                self.last_popover_hash = h;
                let js = format!("window.__OBSTRUCT_POPOVER__ && window.__OBSTRUCT_POPOVER__({json});");
                let _ = pv.evaluate_script(&js);
            }
        }
    }

    fn sync_floating_overlays(&mut self) {
        match self.popover_kind.clone() {
            PopoverKind::None => {
                if self.popover_webview.is_some() || self.ext_popup_webview.is_some() {
                    self.popover_webview = None;
                    self.ext_popup_webview = None;
                    self.popover_ready = false;
                    self.last_popover_hash = 0;
                }
            }
            PopoverKind::Downloads
            | PopoverKind::Omnibox
            | PopoverKind::Extensions
            | PopoverKind::Tools => {
                self.ext_popup_webview = None;
                let rect = self.compute_popover_rect();
                if self.popover_webview.is_none() {
                    self.popover_ready = false;
                    self.last_popover_hash = 0;
                    self.popover_webview = self.spawn_popover_shell_webview(rect);
                }
                if let Some(pv) = &self.popover_webview {
                    self.set_webview_bounds(pv, rect);
                    let _ = pv.set_visible(true);
                    webview_ext::bring_webview_to_front(pv);
                }
            }
            PopoverKind::ExtPopup(ext_id) => {
                self.popover_webview = None;
                self.popover_ready = false;
                self.last_popover_hash = 0;
                #[cfg(target_os = "windows")]
                {
                    let rect = self.compute_popover_rect();
                    if self.ext_popup_webview.is_none() {
                        let defer = !self.web_extensions_synced
                            || !self.loaded_profile_ext_ids.contains(&ext_id);
                        self.ext_popup_webview =
                            self.spawn_extension_popup_webview(&ext_id, rect, defer);
                    }
                    if let Some(ep) = &self.ext_popup_webview {
                        self.set_webview_bounds(ep, rect);
                        let _ = ep.set_visible(true);
                        webview_ext::bring_webview_to_front(ep);
                    }
                }
                #[cfg(not(target_os = "windows"))]
                {
                    let _ = ext_id;
                    self.popover_kind = PopoverKind::None;
                }
            }
        }
    }

    fn spawn_side_panel(&mut self, side: &str, bounds: Rect) -> Option<WebView> {
        let proxy_ipc = self.proxy.clone();
        let proxy_load = self.proxy.clone();
        let url = format!("obstruct://shell/panel.html?side={side}");

        #[cfg(target_os = "windows")]
        let built = {
            let wp_shared = self.wallpaper_path_shared.clone();
            let ext_shared = self.extensions_shared.clone();
            let wry_theme = if self.store.settings.theme == AppTheme::Dark {
                WryTheme::Dark
            } else {
                WryTheme::Light
            };
            WebViewBuilder::new()
                .with_environment(self.shared_env.clone())
                .with_theme(wry_theme)
                .with_scroll_bar_style(ScrollBarStyle::FluentOverlay)
                .with_profile_name("obstruct_shell")
                .with_https_scheme(true)
                .with_bounds(bounds)
                .with_custom_protocol("obstruct".to_string(), move |_id, req| {
                    serve_obstruct_protocol(&req, &wp_shared, &ext_shared)
                })
                .with_navigation_handler(|uri| {
                    uri.starts_with("https://obstruct.") || uri.starts_with("obstruct://")
                })
                .with_ipc_handler(move |req| {
                    let uri = req.uri().to_string();
                    if uri.starts_with("https://obstruct.") || uri.starts_with("obstruct://") {
                        let _ = proxy_ipc.send_event(BrowserEvent::IpcChrome(req.into_body()));
                    }
                })
                .with_on_page_load_handler(move |ev, _| {
                    if matches!(ev, PageLoadEvent::Finished) {
                        let _ = proxy_load.send_event(BrowserEvent::PanelLoaded);
                    }
                })
                .with_url(&url)
                .build_as_child(&self.window)
                .ok()?
        };

        #[cfg(target_os = "linux")]
        let built = {
            let wv = WebViewBuilder::new_with_web_context(&mut self.shell_ctx)
                .with_bounds(bounds)
                .with_navigation_handler(|uri| {
                    uri.starts_with("https://obstruct.") || uri.starts_with("obstruct://")
                })
                .with_ipc_handler(move |req| {
                    let uri = req.uri().to_string();
                    if uri.starts_with("https://obstruct.") || uri.starts_with("obstruct://") {
                        let _ = proxy_ipc.send_event(BrowserEvent::IpcChrome(req.into_body()));
                    }
                })
                .with_on_page_load_handler(move |ev, _| {
                    if matches!(ev, PageLoadEvent::Finished) {
                        let _ = proxy_load.send_event(BrowserEvent::PanelLoaded);
                    }
                })
                .with_url(&url)
                .build_gtk(&self.gtk_fixed)
                .ok()?;
            webview_ext::sync_gtk_fixed_bounds(&self.gtk_fixed, &wv, bounds);
            wv
        };

        webview_ext::configure_shell_webview(&built, self.proxy.clone());
        Some(built)
    }

    fn sync_panels_and_relayout(&mut self) {
        let (chrome_rect, left_rect, right_rect, body_rect, left_w, right_w) = self.compute_rects();

        if self.web_fullscreen {
            let _ = self.chrome_webview.set_visible(false);
            if let Some(lp) = &self.left_panel_webview {
                let _ = lp.set_visible(false);
            }
            if let Some(rp) = &self.right_panel_webview {
                let _ = rp.set_visible(false);
            }
            self.set_webview_bounds(&self.internal_webview, body_rect);
            if let Some(tab) = self.active_tab() {
                if let Some(wv) = &tab.webview {
                    self.set_webview_bounds(wv, body_rect);
                }
            }
            self.sync_floating_overlays();
            return;
        }
        let _ = self.chrome_webview.set_visible(true);

        if left_w > 0 && self.left_panel_webview.is_none() {
            let lp = self.spawn_side_panel("left", left_rect);
            if let Some(ref wv) = lp {
                self.set_webview_low_mem(wv, true);
            }
            self.left_panel_webview = lp;
        } else if left_w == 0 && self.left_panel_webview.is_some() {
            self.left_panel_webview = None;
        }

        if right_w > 0 && self.right_panel_webview.is_none() {
            let rp = self.spawn_side_panel("right", right_rect);
            if let Some(ref wv) = rp {
                self.set_webview_low_mem(wv, true);
            }
            self.right_panel_webview = rp;
        } else if right_w == 0 && self.right_panel_webview.is_some() {
            self.right_panel_webview = None;
        }

        self.set_webview_bounds(&self.chrome_webview, chrome_rect);
        self.set_webview_bounds(&self.internal_webview, body_rect);
        if let Some(lp) = &self.left_panel_webview {
            self.set_webview_bounds(lp, left_rect);
            let _ = lp.set_visible(true);
        }
        if let Some(rp) = &self.right_panel_webview {
            self.set_webview_bounds(rp, right_rect);
            let _ = rp.set_visible(true);
        }
        if let Some(tab) = self.active_tab() {
            if let Some(wv) = &tab.webview {
                self.set_webview_bounds(wv, body_rect);
            }
        }
        self.sync_floating_overlays();
    }

    fn relayout(&mut self) {
        self.sync_panels_and_relayout();
    }

    fn apply_theme_and_recall_to_window(&self) {
        #[cfg(target_os = "windows")]
        {
            let dark = self.store.settings.theme == AppTheme::Dark;
            let hwnd = HWND(self.window.hwnd() as _);
            let dark_val = BOOL::from(dark);
            unsafe {
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_USE_IMMERSIVE_DARK_MODE,
                    &dark_val as *const _ as *const _,
                    std::mem::size_of::<BOOL>() as u32,
                );
                let affinity = if self.store.settings.block_microsoft_recall {
                    WDA_EXCLUDEFROMCAPTURE
                } else {
                    WDA_NONE
                };
                let _ = SetWindowDisplayAffinity(hwnd, affinity);
            }
            let wry_theme = if dark {
                WryTheme::Dark
            } else {
                WryTheme::Light
            };
            let _ = self.chrome_webview.set_theme(wry_theme);
            let _ = self.internal_webview.set_theme(wry_theme);
            if let Some(pv) = &self.popover_webview {
                let _ = pv.set_theme(wry_theme);
            }
            if let Some(ep) = &self.ext_popup_webview {
                let _ = ep.set_theme(wry_theme);
            }
            if let Some(lp) = &self.left_panel_webview {
                let _ = lp.set_theme(wry_theme);
            }
            if let Some(rp) = &self.right_panel_webview {
                let _ = rp.set_theme(wry_theme);
            }
            for tab in &self.tabs {
                if let Some(wv) = &tab.webview {
                    let _ = wv.set_theme(wry_theme);
                }
            }
        }
    }

    fn active_tab(&self) -> Option<&TabRuntime> {
        self.tabs.iter().find(|t| t.id == self.active_tab_id)
    }

    fn active_tab_mut(&mut self) -> Option<&mut TabRuntime> {
        let id = self.active_tab_id;
        self.tabs.iter_mut().find(|t| t.id == id)
    }

    fn tab_mut(&mut self, tab_id: u64) -> Option<&mut TabRuntime> {
        self.tabs.iter_mut().find(|t| t.id == tab_id)
    }

    fn sync_policies(&self) {
        let s = &self.store.settings;
        if let Ok(mut sp) = self.shield_policy.write() {
            sp.shield_mode = s.shield_mode;
            sp.block_scripts = s.block_scripts;
            sp.block_fingerprinting = s.block_fingerprinting;
            sp.block_lang_fingerprint = s.block_lang_fingerprint;
            sp.block_webrtc_js = s.block_webrtc_js;
            sp.strict_referrer = s.strict_referrer;
            sp.send_dnt = s.send_dnt;
            sp.cookie_policy = s.cookie_policy;
            sp.filter_br = s.filter_br;
            sp.filter_cmp = s.filter_cmp;
            sp.filter_malware = s.filter_malware;
            sp.allow_fb_embeds = s.allow_fb_embeds;
            sp.allow_x_embeds = s.allow_x_embeds;
            sp.allow_linkedin_embeds = s.allow_linkedin_embeds;
            sp.custom_blocked_domains = s.custom_blocked_domains.clone();
            sp.preferred_languages = s.preferred_languages.clone();
            sp.focus_highlight = s.focus_highlight;
            sp.caret_browsing = s.caret_browsing;
            sp.swipe_navigation = s.swipe_navigation;
            sp.autofill_enabled = s.autofill_enabled;
            sp.autofill_in_private = s.autofill_in_private;
            sp.paused_hosts.clear();
            sp.site_script_blocks.clear();
            for tab in &self.tabs {
                if let Some(h) = security::extract_host(&tab.url) {
                    if tab.site_shield_paused {
                        sp.paused_hosts.insert(h.clone());
                    }
                    if tab.site_block_scripts {
                        sp.site_script_blocks.insert(h);
                    }
                }
            }
            for tab in &self.tabs {
                if let Some(wv) = &tab.webview {
                    webview_ext::apply_dynamic_settings_to_tab(tab.id, wv, &sp, tab.is_private);
                }
            }
        }
        if let Ok(mut np) = self.nav_policy.write() {
            np.https_only = s.https_only;
            np.strip_tracking_params = s.strip_tracking_params;
            np.de_amp = s.de_amp;
            np.unwrap_redirects = s.unwrap_tracking_redirects;
            np.tor_only_onion = s.tor_only_onion;
        }
        if let Ok(mut pp) = self.perm_policy.write() {
            pp.block_invasive = s.block_invasive_permissions;
            pp.speech_local = s.speech_recognition_local;
            pp.google_push = s.google_push_services;
            pp.tab_hosts.clear();
            for tab in &self.tabs {
                if let Some(h) = security::extract_host(&tab.url) {
                    pp.tab_hosts.insert(tab.id, h);
                }
            }
        }
        if let Ok(mut dp) = self.dl_policy.write() {
            dp.download_dir = s.download_dir.clone();
            dp.ask_where_to_save = s.ask_where_to_save;
        }
        if let Ok(mut pop) = self.popup_policy.write() {
            pop.block_popups = s.block_popups;
        }
    }

    fn awake_and_hibernated_counts(&self) -> (usize, usize) {
        let awake = self.tabs.iter().filter(|t| t.webview.is_some()).count();
        let hibernated = self.tabs.iter().filter(|t| t.is_hibernated).count();
        (awake, hibernated)
    }

    fn mark_ui_dirty(&mut self) {
        self.ui_dirty = true;
        if self.last_ui_push.elapsed() >= Duration::from_millis(250) {
            self.push_ui_state();
        }
    }

    fn push_ui_state(&mut self) {
        self.ui_dirty = false;
        self.last_ui_push = Instant::now();
        let (awake_tabs, hibernated_tabs) = self.awake_and_hibernated_counts();
        let per_awake_ram = if awake_tabs > 0 {
            (self.ram_mb / (awake_tabs as u64 + 1)).max(18)
        } else {
            0
        };
        let snapshots: Vec<TabSnapshot> = self
            .tabs
            .iter()
            .map(|t| {
                let tab_ram = if t.webview.is_some() {
                    per_awake_ram
                } else {
                    0
                };
                t.snapshot(
                    &self.store.bookmarks,
                    self.store.settings.block_scripts,
                    self.store.settings.forget_site_on_close,
                    tab_ram,
                )
            })
            .collect();

        let enabled_extensions_count = self.store.extensions.iter().filter(|e| e.enabled).count();
        let active_webstore_id = self.active_tab().and_then(|t| {
            let low = t.url.to_ascii_lowercase();
            if low.contains("chromewebstore.google.com") || low.contains("chrome.google.com/webstore") {
                extensions::parse_webstore_id(&t.url)
            } else {
                None
            }
        });
        let active_webstore_installed = active_webstore_id
            .as_ref()
            .is_some_and(|id| self.store.extensions.iter().any(|e| &e.id == id));
        let has_open_popover = self.popover_kind != PopoverKind::None;

        if self.chrome_ready {
            let payload = ChromePayload {
                theme: self.store.settings.theme,
                ram_mb: self.ram_mb,
                total_ram_mb: self.total_ram_mb,
                awake_tabs,
                hibernated_tabs,
                total_blocked: self.store.settings.total_trackers_blocked,
                active_tab_id: self.active_tab_id,
                tabs: snapshots.clone(),
                drawer_open: self.drawer_open,
                has_open_popover,
                search_history: self.store.search_history.clone(),
                permission_prompt: self.permission_prompt.as_ref().map(|(p, _)| p.clone()),
                popup_prompt: self.popup_prompt.clone(),
                download_prompt: self.download_prompt.clone(),
                notice_banner: self.notice_banner.clone(),
                has_recent_download: self.has_recent_download,
                enabled_extensions_count,
                active_webstore_id,
                active_webstore_installed,
                ext_install_busy: self.ext_install_busy,
                recording_active: self.recording_active,
                cdp_active_port: self.cdp_active_port,
                settings: self.store.settings.clone(),
            };
            if let Ok(json) = serde_json::to_string(&payload) {
                let h = hash_u64(&json);
                if h != self.last_chrome_hash {
                    self.last_chrome_hash = h;
                    let js =
                        format!("window.__OBSTRUCT_CHROME__ && window.__OBSTRUCT_CHROME__({json});");
                    let _ = self.chrome_webview.evaluate_script(&js);
                }
            }
        }

        if self.left_panel_webview.is_some() || self.right_panel_webview.is_some() {
            let panel_payload = serde_json::json!({
                "theme": self.store.settings.theme,
                "active_tab_id": self.active_tab_id,
                "tabs": snapshots,
                "settings": self.store.settings,
                "sidebar_hovered": self.sidebar_hovered,
            });
            let json = panel_payload.to_string();
            let h = hash_u64(&json);
            if h != self.last_panel_hash {
                self.last_panel_hash = h;
                let js = format!("window.__OBSTRUCT_PANEL__ && window.__OBSTRUCT_PANEL__({json});");
                if let Some(lp) = &self.left_panel_webview {
                    let _ = lp.evaluate_script(&js);
                }
                if let Some(rp) = &self.right_panel_webview {
                    let _ = rp.evaluate_script(&js);
                }
            }
        }

        if self.internal_ready {
            let on_settings = self
                .active_tab()
                .is_some_and(|t| t.url == "obstruct://settings");
            let pref_settings_tab = if on_settings {
                self.preferred_settings_tab.take()
            } else {
                None
            };
            if let Some(tab) = self.active_tab() {
                if tab.url.starts_with("obstruct://") {
                    let payload = InternalPayload {
                        theme: self.store.settings.theme,
                        page: tab.url.clone(),
                        is_private: tab.is_private,
                        is_tor: tab.is_tor,
                        ram_mb: self.ram_mb,
                        total_ram_mb: self.total_ram_mb,
                        awake_tabs,
                        hibernated_tabs,
                        tor_status: self.tor_status.clone(),
                        tor_install: self.tor_install.clone(),
                        has_home_wallpaper: self
                            .wallpaper_path_shared
                            .read()
                            .map(|g| g.is_some())
                            .unwrap_or(false),
                        home_wallpaper_rev: self.home_wallpaper_rev,
                        preferred_settings_tab: pref_settings_tab.clone(),
                        has_open_popover,
                        settings: self.store.settings.clone(),
                        bookmarks: self.store.bookmarks.clone(),
                        downloads: self.downloads.clone(),
                        history: self.store.history.clone(),
                        search_history: self.store.search_history.clone(),
                        closed_tabs: self.closed_tabs.iter().cloned().collect(),
                        extensions: self.store.extensions.clone(),
                        ext_install_busy: self.ext_install_busy,
                        ext_install_msg: self.ext_install_msg.clone(),
                        native_extensions_supported: cfg!(target_os = "windows"),
                        blocked_page: tab.pending_warning.clone(),
                        speed_test: self.speed_test.clone(),
                        update_state: self.update_state.clone(),
                        blocked_domains_total: security::total_blocked_domains_count(),
                        recording_active: self.recording_active,
                        cdp_active_port: self.cdp_active_port,
                        mcp_bridge_port: self.agent_bridge_port,
                        agent_bridge_token: self.agent_bridge_token.clone(),
                        exe_path: std::env::current_exe()
                            .ok()
                            .map(|p| p.to_string_lossy().to_string())
                            .unwrap_or_else(|| "Obstruct.exe".to_string()),
                    };
                    if let Ok(json) = serde_json::to_string(&payload) {
                        let h = hash_u64(&json);
                        if h != self.last_internal_hash || pref_settings_tab.is_some() {
                            self.last_internal_hash = h;
                            let js = format!(
                                "window.__OBSTRUCT_INTERNAL__ && window.__OBSTRUCT_INTERNAL__({json});"
                            );
                            let _ = self.internal_webview.evaluate_script(&js);
                        }
                    }
                }
            }
        }

        self.push_popover_state();
    }

    fn effective_extensions_for_sync(&self) -> Vec<ExtensionRecord> {
        let global_incog = self.store.settings.extensions_allow_incognito;
        self.store
            .extensions
            .iter()
            .cloned()
            .map(|mut r| {
                r.allow_incognito = r.allow_incognito || global_incog;
                r
            })
            .collect()
    }

    fn sync_extensions_shared(&self) {
        if let Ok(mut guard) = self.extensions_shared.write() {
            *guard = self.store.extensions.clone();
        }
    }

    fn sync_extensions_live_state(&mut self) {
        self.sync_extensions_shared();
        let desired = self.effective_extensions_for_sync();
        let mut synced_regular = false;
        let mut synced_private = false;
        for tab in &self.tabs {
            if tab.is_tor {
                continue;
            }
            if let Some(wv) = &tab.webview {
                webview_ext::apply_linux_extension_scripts(tab.id, wv, &desired, tab.is_private);
                if (!tab.is_private && !synced_regular) || (tab.is_private && !synced_private) {
                    webview_ext::sync_profile_extensions(
                        wv,
                        &desired,
                        tab.is_private,
                        self.proxy.clone(),
                    );
                    if tab.is_private {
                        synced_private = true;
                    } else {
                        synced_regular = true;
                    }
                }
            }
        }
        if synced_regular {
            self.web_extensions_synced = true;
        }
    }

    fn start_webstore_install(&mut self, ext_id: String) {
        if self.ext_install_busy {
            return;
        }
        self.ext_install_busy = true;
        self.ext_install_msg = format!("Baixando extensão {ext_id} da Chrome Web Store...");
        self.notice_banner = Some(self.ext_install_msg.clone());
        self.notice_ticks = 6;
        self.relayout();
        self.ui_dirty = true;
        extensions::spawn_webstore_install(ext_id, self.proxy.clone());
    }

    fn finish_extension_install(&mut self, mut rec: ExtensionRecord) {
        if let Some(pos) = self.store.extensions.iter().position(|e| e.id == rec.id) {
            rec.allow_incognito = self.store.extensions[pos].allow_incognito;
            if rec.runtime_id.is_empty() {
                rec.runtime_id = self.store.extensions[pos].runtime_id.clone();
            }
            self.store.extensions[pos] = rec.clone();
        } else {
            self.store.extensions.push(rec.clone());
        }
        self.store.save();
        self.ext_install_busy = false;
        self.ext_install_msg =
            format!("Extensão \"{}\" (v{}) instalada e ativa.", rec.name, rec.version);
        self.notice_banner = Some(format!("Extensão \"{}\" instalada no Obstruct.", rec.name));
        self.notice_ticks = 4;
        self.web_extensions_synced = false;
        self.loaded_profile_ext_ids.clear();
        self.sync_extensions_live_state();
        self.relayout();
        self.ui_dirty = true;
    }

    fn extension_target_url(&self, ext_id: &str, is_options: bool) -> Option<String> {
        let rec = self.store.extensions.iter().find(|e| e.id == ext_id)?;
        let raw_rel = if is_options {
            rec.options_path.as_deref()?
        } else {
            rec.popup_path.as_deref()?
        };
        let rt_id = if !rec.runtime_id.is_empty() {
            rec.runtime_id.as_str()
        } else {
            rec.id.as_str()
        };
        Some(format!("chrome-extension://{rt_id}/{}", raw_rel.trim_start_matches('/')))
    }

    fn reorder_tab(&mut self, id: u64, to_index: usize) {
        let Some(from_idx) = self.tabs.iter().position(|t| t.id == id) else {
            return;
        };
        let clamped_to = to_index.min(self.tabs.len().saturating_sub(1));
        if from_idx == clamped_to {
            return;
        }
        let tab = self.tabs.remove(from_idx);
        self.tabs.insert(clamped_to, tab);
        self.push_ui_state();
    }

    fn detach_tab(&mut self, id: u64, screen_x: i32, screen_y: i32) {
        if self.tabs.len() <= 1 {
            return;
        }
        let Some(pos) = self.tabs.iter().position(|t| t.id == id) else {
            return;
        };
        let (url, is_private, is_tor) = {
            let t = &self.tabs[pos];
            (t.url.clone(), t.is_private, t.is_tor)
        };
        let Ok(exe) = std::env::current_exe() else {
            return;
        };
        let mut cmd = std::process::Command::new(exe);
        let x = (screen_x - 160).max(0);
        let y = (screen_y - 20).max(0);
        cmd.arg("--detached-url")
            .arg(&url)
            .arg("--pos")
            .arg(format!("{x},{y}"));
        if is_private {
            cmd.arg("--private");
        }
        if is_tor {
            cmd.arg("--tor");
        }
        if cmd.spawn().is_err() {
            return;
        }

        let _removed = self.tabs.remove(pos);
        if self.active_tab_id == id {
            let next_pos = pos.min(self.tabs.len().saturating_sub(1));
            self.active_tab_id = self.tabs[next_pos].id;
            if let Some(next_tab) = self.tabs.get(next_pos) {
                if next_tab.is_hibernated && !next_tab.url.starts_with("obstruct://") {
                    let wake_id = next_tab.id;
                    let wake_url = next_tab.url.clone();
                    self.create_tab_webview(wake_id, &wake_url);
                }
            }
        }
        self.close_chrome_popovers();
        self.show_active_surface();
        self.push_ui_state();
    }

    fn show_active_surface(&mut self) {
        self.relayout();
        let active_id = self.active_tab_id;
        let is_internal = self
            .active_tab()
            .map(|t| t.url.starts_with("obstruct://"))
            .unwrap_or(true);

        if is_internal {
            webview_ext::resume_webview(&self.internal_webview);
            self.set_webview_low_mem(&self.internal_webview, false);
            let _ = self.internal_webview.set_visible(true);
            for tab in &self.tabs {
                if let Some(wv) = &tab.webview {
                    let _ = wv.set_visible(false);
                    if !tab.url.starts_with("obstruct://")
                        && (tab.is_playing_audio || webview_ext::is_webview_playing_audio(wv))
                    {
                        // Keep playing audio in background without suspending renderer
                        self.set_webview_low_mem(wv, false);
                    } else if tab.is_loading {
                        // Let background tab finish loading before suspending
                        self.set_webview_low_mem(wv, true);
                    } else {
                        if tab.url.starts_with("obstruct://") {
                            webview_ext::set_webview_muted(wv, true);
                        }
                        self.set_webview_low_mem(wv, true);
                        webview_ext::suspend_webview(wv);
                    }
                }
            }
        } else {
            let _ = self.internal_webview.set_visible(false);
            self.set_webview_low_mem(&self.internal_webview, true);
            webview_ext::suspend_webview(&self.internal_webview);
            for tab in &self.tabs {
                if let Some(wv) = &tab.webview {
                    if tab.id == active_id {
                        webview_ext::resume_webview(wv);
                        webview_ext::set_webview_muted(wv, tab.is_muted);
                        self.set_webview_low_mem(wv, self.ram_mb > 280);
                        let _ = wv.set_visible(true);
                    } else {
                        let _ = wv.set_visible(false);
                        if !tab.url.starts_with("obstruct://")
                            && (tab.is_playing_audio || webview_ext::is_webview_playing_audio(wv))
                        {
                            self.set_webview_low_mem(wv, self.ram_mb > 280);
                        } else if tab.is_loading {
                            self.set_webview_low_mem(wv, true);
                        } else {
                            if tab.url.starts_with("obstruct://") {
                                webview_ext::set_webview_muted(wv, true);
                            }
                            self.set_webview_low_mem(wv, true);
                            webview_ext::suspend_webview(wv);
                        }
                    }
                }
            }
            let any_playing_audio = self.tabs.iter().any(|t| {
                !t.url.starts_with("obstruct://")
                    && (t.is_playing_audio
                        || t.webview
                            .as_ref()
                            .is_some_and(webview_ext::is_webview_playing_audio))
            });
            let active_loading = self.active_tab().is_some_and(|t| t.is_loading);
            if !active_loading {
                if !any_playing_audio {
                    memory::trim_excess_working_sets(96);
                } else {
                    memory::trim_excess_working_sets(120);
                }
            }
        }
        if let Some(pv) = &self.popover_webview {
            webview_ext::bring_webview_to_front(pv);
        }
        if let Some(ep) = &self.ext_popup_webview {
            webview_ext::bring_webview_to_front(ep);
        }
    }

    #[cfg(target_os = "windows")]
    fn ensure_tor_environment(&mut self) -> Option<ICoreWebView2Environment> {
        let configured = self.store.settings.tor_proxy_addr.trim().to_string();
        let data_dir = PersistentStore::data_dir();
        let live_addr =
            match tor::ensure_tor_proxy_running(&configured, &data_dir, &mut self.tor_guard) {
                Some(a) => a,
                None => {
                    self.tor_status = format!(
                        "Nenhum proxy Tor ativo em {configured} (ou 9050/9150) e tor.exe não encontrado localmente."
                    );
                    return None;
                }
            };

        if live_addr != self.store.settings.tor_proxy_addr {
            self.store.settings.tor_proxy_addr = live_addr.clone();
            self.store.save();
        }

        if let (Some(env), Some(cached_addr)) = (&self.tor_env, &self.tor_env_addr) {
            if cached_addr == &live_addr {
                self.tor_status = format!("Conectado ao proxy SOCKS5/Tor em {live_addr}.");
                return Some(env.clone());
            }
        }

        let tor_dir = data_dir.join("TorWebView2");
        let env = webview_ext::create_tor_environment(&tor_dir, &live_addr)?;
        self.tor_env = Some(env.clone());
        self.tor_env_addr = Some(live_addr.clone());
        self.tor_status = format!("Conectado ao proxy SOCKS5/Tor em {live_addr}.");
        Some(env)
    }

    #[cfg(target_os = "linux")]
    fn ensure_tor_proxy_addr(&mut self) -> Option<String> {
        let configured = self.store.settings.tor_proxy_addr.trim().to_string();
        let data_dir = PersistentStore::data_dir();
        let live_addr =
            match tor::ensure_tor_proxy_running(&configured, &data_dir, &mut self.tor_guard) {
                Some(a) => a,
                None => {
                    self.tor_status = format!(
                        "Nenhum proxy Tor ativo em {configured} (ou 9050/9150) e tor não encontrado localmente."
                    );
                    return None;
                }
            };
        if live_addr != self.store.settings.tor_proxy_addr {
            self.store.settings.tor_proxy_addr = live_addr.clone();
            self.store.save();
        }
        self.tor_status = format!("Conectado ao proxy SOCKS5/Tor em {live_addr}.");
        Some(live_addr)
    }

    fn create_tab_webview(&mut self, tab_id: u64, url: &str) {
        let (is_private, is_tor) = self
            .tabs
            .iter()
            .find(|t| t.id == tab_id)
            .map(|t| (t.is_private, t.is_tor))
            .unwrap_or((false, false));
        let effective_tor = is_tor || self.store.settings.hide_ip_via_tor;

        #[cfg(target_os = "windows")]
        let env = if effective_tor {
            match self.ensure_tor_environment() {
                Some(e) => e,
                None => {
                    let data_dir = PersistentStore::data_dir();
                    if !self.tor_install.running && tor::locate_tor_binary(&data_dir).is_none() {
                        self.pending_tor_url = Some((tab_id, url.to_string()));
                        self.tor_guard.kill();
                        tor::stop_managed_tor_processes(&data_dir);
                        self.tor_install = TorInstallState {
                            running: true,
                            progress_msg: "Baixando motor Tor oficial para ocultar seu IP (bloqueio fail-closed ativo)..."
                                .to_string(),
                            ..Default::default()
                        };
                        tor::spawn_tor_installer(data_dir, self.proxy.clone());
                    }
                    self.show_security_block(
                        tab_id,
                        url.to_string(),
                        "tor_unavailable",
                        "Conexão direta bloqueada (IP Protegido via Tor)".to_string(),
                        format!(
                            "O modo de ocultação de IP via Tor ({}) ainda está inicializando ou baixando o motor Tor. Nenhuma conexão direta foi feita para proteger seu IP real.",
                            self.store.settings.tor_proxy_addr
                        ),
                        false,
                    );
                    return;
                }
            }
        } else {
            self.shared_env.clone()
        };

        #[cfg(target_os = "linux")]
        let tor_socks = if effective_tor {
            match self.ensure_tor_proxy_addr() {
                Some(a) => Some(a),
                None => {
                    let data_dir = PersistentStore::data_dir();
                    if !self.tor_install.running && tor::locate_tor_binary(&data_dir).is_none() {
                        self.pending_tor_url = Some((tab_id, url.to_string()));
                        self.tor_guard.kill();
                        tor::stop_managed_tor_processes(&data_dir);
                        self.tor_install = TorInstallState {
                            running: true,
                            progress_msg: "Localizando/configurando motor Tor para ocultar seu IP (bloqueio fail-closed ativo)..."
                                .to_string(),
                            ..Default::default()
                        };
                        tor::spawn_tor_installer(data_dir, self.proxy.clone());
                    }
                    self.show_security_block(
                        tab_id,
                        url.to_string(),
                        "tor_unavailable",
                        "Conexão direta bloqueada (IP Protegido via Tor)".to_string(),
                        format!(
                            "O modo de ocultação de IP via Tor ({}) não encontrou um proxy ativo. Nenhuma conexão direta foi feita para proteger seu IP real.",
                            self.store.settings.tor_proxy_addr
                        ),
                        false,
                    );
                    return;
                }
            }
        } else {
            None
        };

        let rect = self.content_rect();
        let visible = tab_id == self.active_tab_id;

        let proxy_title = self.proxy.clone();
        let proxy_load = self.proxy.clone();
        let proxy_nav = self.proxy.clone();
        let proxy_win = self.proxy.clone();
        let proxy_perm = self.proxy.clone();
        let proxy_dl_start = self.proxy.clone();
        let proxy_dl_done = self.proxy.clone();

        let nav_policy = self.nav_policy.clone();
        let perm_policy = self.perm_policy.clone();
        let dl_policy = self.dl_policy.clone();
        let popup_policy = self.popup_policy.clone();
        let shield_policy_win = self.shield_policy.clone();

        #[cfg(target_os = "windows")]
        let mut builder = {
            let wry_theme = if self.store.settings.theme == AppTheme::Dark {
                WryTheme::Dark
            } else {
                WryTheme::Light
            };
            WebViewBuilder::new()
                .with_environment(env)
                .with_incognito(is_private || is_tor)
                .with_browser_extensions_enabled(!effective_tor)
                .with_theme(wry_theme)
                .with_scroll_bar_style(ScrollBarStyle::FluentOverlay)
        };

        #[cfg(target_os = "linux")]
        let mut builder = {
            let mut b = if is_private || effective_tor {
                WebViewBuilder::new().with_incognito(true)
            } else {
                WebViewBuilder::new_with_web_context(&mut self.web_ctx)
            };
            if let Some(addr) = tor_socks {
                let (h, p) = addr.rsplit_once(':').unwrap_or(("127.0.0.1", "9050"));
                b = b.with_proxy_config(ProxyConfig::Socks5(ProxyEndpoint {
                    host: h.to_string(),
                    port: p.to_string(),
                }));
            }
            b
        };

        builder = builder
            .with_back_forward_navigation_gestures(self.store.settings.swipe_navigation)
            .with_bounds(rect)
            .with_visible(visible)
            .with_url(url)
            .with_document_title_changed_handler(move |title| {
                let _ = proxy_title.send_event(BrowserEvent::TitleChanged { tab_id, title });
            })
            .with_on_page_load_handler(move |event, u| match event {
                PageLoadEvent::Started => {
                    let _ = proxy_load.send_event(BrowserEvent::PageLoadStarted { tab_id, url: u });
                }
                PageLoadEvent::Finished => {
                    let _ =
                        proxy_load.send_event(BrowserEvent::PageLoadFinished { tab_id, url: u });
                }
            })
            .with_navigation_handler(move |uri| {
                if uri.starts_with("https://obstruct.install/") || uri.starts_with("http://obstruct.install/") {
                    if let Some(ext_id) = uri.split('/').last().and_then(extensions::parse_webstore_id) {
                        let _ = proxy_nav.send_event(BrowserEvent::WebstoreInstallRequested {
                            tab_id,
                            ext_id,
                        });
                    }
                    return false;
                }
                if uri == "about:blank"
                    || uri.starts_with("chrome-extension://")
                    || uri.starts_with("extension://")
                    || uri.starts_with("blob:")
                    || uri.starts_with("data:")
                {
                    return !is_tor;
                }
                let np = nav_policy.read().map(|g| g.clone()).unwrap_or_default();
                let opts = NavigationEvalOpts {
                    https_only: np.https_only,
                    strip_tracking_params: np.strip_tracking_params,
                    de_amp: np.de_amp,
                    unwrap_redirects: np.unwrap_redirects,
                    tor_only_onion: np.tor_only_onion,
                    is_tor_tab: effective_tor,
                    http_exceptions: &np.http_exceptions,
                };
                match security::evaluate_navigation(&uri, &opts) {
                    NavigationDecision::Internal(page) => {
                        let _ = proxy_nav.send_event(BrowserEvent::NavigationRedirect {
                            tab_id,
                            target_url: page,
                            upgraded_from_http: false,
                            punycode_warning: false,
                        });
                        false
                    }
                    NavigationDecision::Allow {
                        url: final_url,
                        upgraded_from_http,
                        punycode_warning,
                    } => {
                        if final_url != uri {
                            let _ = proxy_nav.send_event(BrowserEvent::NavigationRedirect {
                                tab_id,
                                target_url: final_url,
                                upgraded_from_http,
                                punycode_warning,
                            });
                            false
                        } else {
                            let _ = proxy_nav.send_event(BrowserEvent::NavigationUpgradedHttps {
                                tab_id,
                                punycode_warning,
                            });
                            true
                        }
                    }
                    NavigationDecision::BlockWithWarning {
                        target_url,
                        reason_code,
                        title,
                        detail,
                        allow_override,
                    } => {
                        let _ = proxy_nav.send_event(BrowserEvent::SecurityNavigationBlocked {
                            tab_id,
                            target_url,
                            reason_code: reason_code.to_string(),
                            title,
                            detail,
                            allow_override,
                        });
                        false
                    }
                }
            })
            .with_new_window_req_handler(move |uri, features| {
                let block_popups = popup_policy.read().map(|p| p.block_popups).unwrap_or(true);
                if block_popups && features.size.is_some() {
                    let _ = proxy_win.send_event(BrowserEvent::PopupBlocked { tab_id, url: uri });
                } else if uri.starts_with("http://")
                    || uri.starts_with("https://")
                    || (!is_tor && (uri.starts_with("chrome-extension://") || uri.starts_with("extension://")))
                {
                    let open_bg = webview_ext::consume_tab_bg_open(&shield_policy_win, tab_id);
                    let _ = proxy_win.send_event(BrowserEvent::NewTabRequested {
                        url: uri,
                        is_private,
                        is_tor,
                        focus: !open_bg,
                    });
                }
                NewWindowResponse::Deny
            })
            .with_permission_handler(move |kind| {
                let pp = perm_policy.read().map(|g| g.clone()).unwrap_or_default();
                let host = pp.tab_hosts.get(&tab_id).cloned().unwrap_or_default();
                let key = format!("{host}:{kind:?}");
                if pp.allowed_once.contains(&(tab_id, key)) {
                    return PermissionResponse::Allow;
                }

                if matches!(kind, PermissionKind::Notifications) && !pp.google_push {
                    return PermissionResponse::Deny;
                }
                if matches!(kind, PermissionKind::Microphone) && !pp.speech_local && pp.block_invasive {
                    let _ = proxy_perm.send_event(BrowserEvent::PermissionRequested {
                        tab_id,
                        kind,
                        url: host,
                    });
                    return PermissionResponse::Deny;
                }

                let is_sensitive = matches!(
                    kind,
                    PermissionKind::Camera
                        | PermissionKind::Microphone
                        | PermissionKind::Geolocation
                        | PermissionKind::Notifications
                        | PermissionKind::ClipboardRead
                        | PermissionKind::Sensors
                        | PermissionKind::Midi
                        | PermissionKind::FileSystemAccess
                        | PermissionKind::AutomaticDownloads
                        | PermissionKind::WindowManagement
                );

                if pp.block_invasive && is_sensitive {
                    let _ = proxy_perm.send_event(BrowserEvent::PermissionRequested {
                        tab_id,
                        kind,
                        url: host,
                    });
                    PermissionResponse::Deny
                } else if matches!(kind, PermissionKind::Autoplay) && pp.block_invasive {
                    PermissionResponse::Deny
                } else {
                    PermissionResponse::Default
                }
            })
            .with_download_started_handler(move |uri, dest_path| {
                let filename = dest_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("arquivo")
                    .to_string();

                let (dl_dir, ask_where, id, allowed_once) = if let Ok(mut dp) = dl_policy.write() {
                    dp.next_id += 1;
                    let allowed = dp.allow_once_urls.remove(&uri);
                    (dp.download_dir.clone(), dp.ask_where_to_save, dp.next_id, allowed)
                } else {
                    (String::new(), false, 1, false)
                };

                let base_dir = if dl_dir.is_empty() {
                    dirs::download_dir().unwrap_or_else(|| PathBuf::from("."))
                } else {
                    PathBuf::from(&dl_dir)
                };

                let dangerous = security::is_dangerous_download(&filename);
                if dangerous && !allowed_once {
                    *dest_path = base_dir.join(&filename);
                    let _ = proxy_dl_start.send_event(BrowserEvent::DownloadStarted {
                        id,
                        tab_id,
                        url: uri,
                        filename: filename.clone(),
                        path: dest_path.to_string_lossy().to_string(),
                        is_dangerous: true,
                    });
                    return false;
                }

                if ask_where {
                    if let Some(chosen) = rfd::FileDialog::new()
                        .set_directory(&base_dir)
                        .set_file_name(&filename)
                        .save_file()
                    {
                        *dest_path = chosen;
                    } else {
                        return false;
                    }
                } else {
                    *dest_path = base_dir.join(&filename);
                }

                let final_path = dest_path.to_string_lossy().to_string();
                let _ = proxy_dl_start.send_event(BrowserEvent::DownloadStarted {
                    id,
                    tab_id,
                    url: uri,
                    filename,
                    path: final_path,
                    is_dangerous: false,
                });
                true
            })
            .with_download_completed_handler(move |uri, path, success| {
                let id = hash_u64(&uri);
                let _ = proxy_dl_done.send_event(BrowserEvent::DownloadCompleted {
                    id,
                    success,
                    path: path.map(|p| p.to_string_lossy().to_string()),
                });
            });

        #[cfg(target_os = "windows")]
        if !is_private && !is_tor {
            builder = builder.with_profile_name("obstruct_web");
        }

        #[cfg(target_os = "windows")]
        let build_res = builder.build_as_child(&self.window);
        #[cfg(target_os = "linux")]
        let build_res = builder.build_gtk(&self.gtk_fixed);

        match build_res {
            Ok(wv) => {
                #[cfg(target_os = "linux")]
                webview_ext::sync_gtk_fixed_bounds(&self.gtk_fixed, &wv, rect);
                webview_ext::configure_tab_webview(
                    tab_id,
                    is_private || is_tor,
                    &wv,
                    self.shield_policy.clone(),
                    self.proxy.clone(),
                );
                webview_ext::optimize_linux_web_context(
                    &wv,
                    self.store.settings.max_awake_tabs <= 2,
                );
                webview_ext::attach_content_focus_listener(&wv, self.proxy.clone());
                if !is_tor {
                    let desired = self.effective_extensions_for_sync();
                    webview_ext::apply_linux_extension_scripts(tab_id, &wv, &desired, is_private);
                    if is_private || !self.web_extensions_synced {
                        webview_ext::sync_profile_extensions(
                            &wv,
                            &desired,
                            is_private,
                            self.proxy.clone(),
                        );
                        if !is_private {
                            self.web_extensions_synced = true;
                        }
                    }
                }
                if let Some(tab) = self.tab_mut(tab_id) {
                    tab.webview = Some(wv);
                    tab.is_hibernated = false;
                }
                self.enforce_max_awake_tabs();
            }
            Err(err) => {
                self.show_security_block(
                    tab_id,
                    url.to_string(),
                    if is_tor { "tor_nav_failed" } else { "webview_error" },
                    "Não foi possível inicializar a visualização da aba".to_string(),
                    format!("Detalhes técnicos do motor WebView2: {err}"),
                    false,
                );
            }
        }
    }

    fn purge_host_if_forgotten(&self, host: &str, closing_tab_id: u64, force_forget: bool) {
        if !force_forget && !self.store.settings.forget_site_on_close {
            return;
        }
        let still_open = self.tabs.iter().any(|t| {
            t.id != closing_tab_id
                && security::extract_host(&t.url)
                    .map(|h| security::is_same_site(&h, host))
                    .unwrap_or(false)
        });
        if still_open {
            return;
        }
        for tab in &self.tabs {
            if let Some(wv) = &tab.webview {
                for scheme in ["https", "http"] {
                    let target = format!("{scheme}://{host}/");
                    if let Ok(cookies) = wv.cookies_for_url(&target) {
                        for c in cookies {
                            let _ = wv.delete_cookie(&c);
                        }
                    }
                }
                break;
            }
        }
    }

    fn navigate_tab(&mut self, tab_id: u64, raw_input: &str) {
        if tab_id == self.active_tab_id {
            self.close_chrome_popovers();
        }
        let is_priv_or_tor = self
            .tabs
            .iter()
            .find(|t| t.id == tab_id)
            .map(|t| t.is_private || t.is_tor)
            .unwrap_or(false);
        if !is_priv_or_tor && security::is_search_query(raw_input) {
            self.store.add_search_history(raw_input);
        }
        let resolved = security::resolve_omnibox_input(raw_input, self.store.settings.search_engine);
        if security::is_onion_url(&resolved) {
            let currently_tor = self
                .tabs
                .iter()
                .find(|t| t.id == tab_id)
                .map(|t| t.is_tor)
                .unwrap_or(false);
            if !currently_tor {
                let on_internal = self
                    .tabs
                    .iter()
                    .find(|t| t.id == tab_id)
                    .map(|t| t.url.starts_with("obstruct://"))
                    .unwrap_or(false);
                if on_internal {
                    if let Some(tab) = self.tab_mut(tab_id) {
                        tab.is_tor = true;
                        tab.is_private = true;
                        tab.webview = None;
                    }
                    if !self.store.settings.tor_enabled {
                        self.store.settings.tor_enabled = true;
                        self.store.save();
                    }
                } else {
                    if !self.store.settings.tor_enabled {
                        self.store.settings.tor_enabled = true;
                        self.store.save();
                    }
                    self.new_tab(&resolved, true, true, true);
                    return;
                }
            }
        }
        let is_tor = self
            .tabs
            .iter()
            .find(|t| t.id == tab_id)
            .map(|t| t.is_tor)
            .unwrap_or(false);

        let np = self.nav_policy.read().map(|g| g.clone()).unwrap_or_default();
        let opts = NavigationEvalOpts {
            https_only: np.https_only,
            strip_tracking_params: np.strip_tracking_params,
            de_amp: np.de_amp,
            unwrap_redirects: np.unwrap_redirects,
            tor_only_onion: np.tor_only_onion,
            is_tor_tab: is_tor || self.store.settings.hide_ip_via_tor,
            http_exceptions: &np.http_exceptions,
        };

        let decision = security::evaluate_navigation(&resolved, &opts);

        let old_host_forget = self
            .tabs
            .iter()
            .find(|t| t.id == tab_id)
            .and_then(|t| {
                let forget = t.site_forget_on_close || self.store.settings.forget_site_on_close;
                if forget {
                    t.last_host.clone().or_else(|| security::extract_host(&t.url))
                } else {
                    None
                }
            });

        match decision {
            NavigationDecision::Internal(page) => {
                let now = self.now_secs();
                if let Some(tab) = self.tab_mut(tab_id) {
                    let prev_url = tab.url.clone();
                    if !prev_url.is_empty()
                        && prev_url != page
                        && prev_url != "obstruct://blocked"
                    {
                        tab.internal_back.push(prev_url.clone());
                        tab.internal_forward.clear();
                    }
                    if old_host_forget.is_some() || tab.is_tor {
                        tab.tucked_webview_url = None;
                        tab.webview = None;
                    } else if !prev_url.starts_with("obstruct://") && tab.webview.is_some() {
                        tab.tucked_webview_url = Some(prev_url);
                    }
                    tab.url = page.clone();
                    tab.title = internal_page_title(&page).unwrap_or("Obstruct").to_string();
                    tab.is_loading = false;
                    tab.is_hibernated = false;
                    tab.favicon = None;
                    tab.pending_warning = None;
                    tab.last_host = None;
                    tab.security_level = if tab.is_tor || tab.is_private {
                        SecurityLevel::Private
                    } else {
                        SecurityLevel::Internal
                    };
                    tab.security_note = if tab.is_tor {
                        "Janela privada Tor / SOCKS5.".to_string()
                    } else if tab.is_private {
                        "Sessão privada sem histórico nem rastros locais.".to_string()
                    } else {
                        "Página interna protegida do Obstruct.".to_string()
                    };
                    tab.last_active_secs = now;
                    tab.sync_nav_flags();
                }
                if let Some(oh) = old_host_forget {
                    self.purge_host_if_forgotten(&oh, tab_id, true);
                }
                self.sync_policies();
                self.show_active_surface();
                self.push_ui_state();
            }
            NavigationDecision::Allow {
                url,
                upgraded_from_http,
                punycode_warning,
            } => {
                let new_host = security::extract_host(&url);
                if let (Some(oh), Some(nh)) = (&old_host_forget, &new_host) {
                    if !security::is_same_site(oh, nh) {
                        self.purge_host_if_forgotten(oh, tab_id, true);
                    }
                }
                let now = self.now_secs();
                let settings_clone = self.store.settings.clone();
                let mut need_spawn = false;
                if let Some(tab) = self.tab_mut(tab_id) {
                    let prev_url = tab.url.clone();
                    if prev_url.starts_with("obstruct://") && prev_url != "obstruct://blocked" {
                        tab.internal_back.push(prev_url.clone());
                        // Drop tucked webview when leaving an internal page for a new URL so WebView2 back stack stays chronological
                        tab.webview = None;
                    }
                    tab.internal_forward.clear();
                    tab.tucked_webview_url = None;
                    tab.url = url.clone();
                    tab.title = new_host.clone().unwrap_or_else(|| url.clone());
                    tab.last_host = new_host;
                    tab.is_loading = true;
                    tab.is_hibernated = false;
                    tab.upgraded_https = upgraded_from_http;
                    tab.punycode_warning = punycode_warning;
                    tab.pending_warning = None;
                    tab.blocked_count = 0;
                    tab.blocked_domains.clear();
                    tab.blocked_domain_set.clear();
                    tab.last_active_secs = now;
                    update_tab_security_status(tab, &settings_clone);
                    tab.sync_nav_flags();

                    if let Some(wv) = &tab.webview {
                        let _ = wv.load_url(&url);
                    } else {
                        need_spawn = true;
                    }
                }
                if need_spawn {
                    self.create_tab_webview(tab_id, &url);
                }
                self.sync_policies();
                self.show_active_surface();
                self.push_ui_state();
            }
            NavigationDecision::BlockWithWarning {
                target_url,
                reason_code,
                title,
                detail,
                allow_override,
            } => {
                self.show_security_block(tab_id, target_url, reason_code, title, detail, allow_override);
            }
        }
    }

    fn show_security_block(
        &mut self,
        tab_id: u64,
        target_url: String,
        reason_code: &str,
        title: String,
        detail: String,
        allow_override: bool,
    ) {
        if let Some(tab) = self.tab_mut(tab_id) {
            tab.url = "obstruct://blocked".to_string();
            tab.title = "Aviso de Segurança".to_string();
            tab.is_loading = false;
            tab.security_level = SecurityLevel::Danger;
            tab.security_note = title.clone();
            tab.pending_warning = Some(BlockedPageData {
                target_url,
                reason_code: reason_code.to_string(),
                title,
                detail,
                allow_override,
            });
            tab.webview = None;
        }
        self.show_active_surface();
        self.push_ui_state();
    }

    fn new_tab(&mut self, url: &str, is_private: bool, is_tor: bool, focus: bool) -> u64 {
        self.next_tab_id += 1;
        let id = self.next_tab_id;
        let now = self.now_secs();
        let tab = TabRuntime::new(id, url, is_private, is_tor, now);
        if focus {
            self.tabs.push(tab);
            self.active_tab_id = id;
        } else {
            let insert_pos = self
                .tabs
                .iter()
                .position(|t| t.id == self.active_tab_id)
                .map(|p| p + 1)
                .unwrap_or(self.tabs.len());
            self.tabs.insert(insert_pos, tab);
        }
        if !url.starts_with("obstruct://") {
            self.navigate_tab(id, url);
        } else {
            self.show_active_surface();
            self.push_ui_state();
        }
        id
    }

    fn open_internal_page(&mut self, page: &str) {
        self.close_chrome_popovers();
        if self.web_fullscreen {
            self.web_fullscreen = false;
            self.window.set_fullscreen(None);
        }
        if page == "obstruct://downloads" {
            state::sync_downloads_disk_state(&mut self.downloads);
        }
        if let Some(existing_id) = self.tabs.iter().find(|t| t.url == page).map(|t| t.id) {
            if existing_id != self.active_tab_id {
                self.switch_tab(existing_id);
            } else {
                self.relayout();
                self.push_ui_state();
            }
            return;
        }
        let active_is_internal = self
            .active_tab()
            .map(|t| t.url.starts_with("obstruct://"))
            .unwrap_or(true);
        if active_is_internal {
            let id = self.active_tab_id;
            self.navigate_tab(id, page);
        } else {
            self.new_tab(page, false, false, true);
        }
    }

    fn restore_history_target(&mut self, tab_id: u64, target: String) {
        let now = self.now_secs();
        if target.starts_with("obstruct://") {
            if let Some(tab) = self.tab_mut(tab_id) {
                if !tab.url.starts_with("obstruct://") && tab.webview.is_some() {
                    tab.tucked_webview_url = Some(tab.url.clone());
                }
                tab.url = target.clone();
                tab.title = internal_page_title(&target).unwrap_or("Obstruct").to_string();
                tab.is_loading = false;
                tab.is_hibernated = false;
                tab.favicon = None;
                tab.pending_warning = None;
                tab.last_host = None;
                tab.security_level = if tab.is_tor || tab.is_private {
                    SecurityLevel::Private
                } else {
                    SecurityLevel::Internal
                };
                tab.security_note = if tab.is_tor {
                    "Janela privada Tor / SOCKS5.".to_string()
                } else if tab.is_private {
                    "Sessão privada sem histórico nem rastros locais.".to_string()
                } else {
                    "Página interna protegida do Obstruct.".to_string()
                };
                tab.last_active_secs = now;
                tab.sync_nav_flags();
            }
            self.sync_policies();
            self.show_active_surface();
            self.push_ui_state();
            return;
        }

        let mut need_spawn = false;
        let settings_clone = self.store.settings.clone();
        if let Some(tab) = self.tab_mut(tab_id) {
            let new_host = security::extract_host(&target);
            tab.url = target.clone();
            tab.title = new_host.clone().unwrap_or_else(|| target.clone());
            tab.last_host = new_host;
            tab.is_hibernated = false;
            tab.pending_warning = None;
            tab.last_active_secs = now;
            update_tab_security_status(tab, &settings_clone);

            if tab.webview.is_some() && tab.tucked_webview_url.as_deref() == Some(target.as_str()) {
                tab.tucked_webview_url = None;
                tab.is_loading = false;
            } else {
                tab.tucked_webview_url = None;
                tab.is_loading = true;
                if let Some(wv) = &tab.webview {
                    let _ = wv.load_url(&target);
                } else {
                    need_spawn = true;
                }
            }
            tab.sync_nav_flags();
        }
        if need_spawn {
            self.create_tab_webview(tab_id, &target);
        }
        self.sync_policies();
        self.show_active_surface();
        self.push_ui_state();
    }

    fn go_back_active(&mut self) {
        let id = self.active_tab_id;
        let Some(tab) = self.tabs.iter().find(|t| t.id == id) else {
            return;
        };
        if !tab.url.starts_with("obstruct://") && tab.wv_can_go_back {
            if let Some(wv) = &tab.webview {
                let _ = wv.go_back();
                return;
            }
        }
        let popped = self.tab_mut(id).and_then(|t| {
            let prev = t.internal_back.pop()?;
            let cur = t.url.clone();
            if !cur.is_empty() && cur != prev && cur != "obstruct://blocked" {
                t.internal_forward.push(cur);
            }
            Some(prev)
        });
        if let Some(target) = popped {
            self.restore_history_target(id, target);
        }
    }

    fn go_forward_active(&mut self) {
        let id = self.active_tab_id;
        let Some(tab) = self.tabs.iter().find(|t| t.id == id) else {
            return;
        };
        if !tab.url.starts_with("obstruct://") && tab.wv_can_go_forward {
            if let Some(wv) = &tab.webview {
                let _ = wv.go_forward();
                return;
            }
        }
        let popped = self.tab_mut(id).and_then(|t| {
            let next = t.internal_forward.pop()?;
            let cur = t.url.clone();
            if !cur.is_empty() && cur != next && cur != "obstruct://blocked" {
                t.internal_back.push(cur);
            }
            Some(next)
        });
        if let Some(target) = popped {
            self.restore_history_target(id, target);
        }
    }

    fn switch_tab(&mut self, id: u64) {
        if !self.tabs.iter().any(|t| t.id == id) {
            return;
        }
        if self.active_tab_id != id && self.web_fullscreen {
            self.web_fullscreen = false;
            self.window.set_fullscreen(None);
        }
        let now = self.now_secs();
        if let Some(prev) = self.active_tab_mut() {
            prev.last_active_secs = now;
        }
        self.active_tab_id = id;
        self.close_chrome_popovers();

        let wake_url = self
            .tabs
            .iter()
            .find(|t| t.id == id)
            .and_then(|t| {
                if t.is_hibernated && !t.url.starts_with("obstruct://") {
                    Some(t.url.clone())
                } else {
                    None
                }
            });

        if let Some(url) = wake_url {
            self.create_tab_webview(id, &url);
        }
        if let Some(tab) = self.active_tab_mut() {
            tab.last_active_secs = now;
        }
        self.show_active_surface();
        self.push_ui_state();
    }

    fn close_tab(&mut self, id: u64) {
        let forget_host = self.tabs.iter().find(|t| t.id == id).and_then(|t| {
            let forget = t.site_forget_on_close || self.store.settings.forget_site_on_close;
            if forget {
                t.last_host.clone().or_else(|| security::extract_host(&t.url))
            } else {
                None
            }
        });
        if let Some(h) = forget_host {
            self.purge_host_if_forgotten(&h, id, true);
        }

        if self.tabs.len() <= 1 {
            self.should_exit = true;
            return;
        }
        let Some(pos) = self.tabs.iter().position(|t| t.id == id) else {
            return;
        };
        let was_active = self.active_tab_id == id;
        let removed = self.tabs.remove(pos);
        if !removed.is_private
            && !removed.is_tor
            && !removed.url.is_empty()
            && !removed.url.starts_with("obstruct://newtab")
        {
            self.closed_tabs.push_front(ClosedTabEntry {
                title: removed.title.clone(),
                url: removed.url.clone(),
                timestamp: state::format_local_time(),
            });
            while self.closed_tabs.len() > 20 {
                self.closed_tabs.pop_back();
            }
        }
        drop(removed);
        if let Ok(sp) = self.shield_policy.read() {
            if let Ok(mut ids) = sp.script_ids.lock() {
                ids.remove(&id);
            }
            if let Ok(mut sigs) = sp.script_sigs.lock() {
                sigs.remove(&id);
            }
            if let Ok(mut bg) = sp.bg_click_tabs.lock() {
                bg.remove(&id);
            }
        }
        memory::trim_tree_working_sets();
        if was_active {
            let next_pos = pos.min(self.tabs.len() - 1);
            self.active_tab_id = self.tabs[next_pos].id;
            let next_id = self.active_tab_id;
            self.switch_tab(next_id);
        } else {
            self.push_ui_state();
        }
    }

    fn hibernate_tab(&mut self, id: u64) {
        if id == self.active_tab_id {
            return;
        }
        if let Some(tab) = self.tab_mut(id) {
            if let Some(wv) = &tab.webview {
                if tab.is_playing_audio || webview_ext::is_webview_playing_audio(wv) {
                    return;
                }
            }
            if tab.webview.is_some() {
                if tab.url.starts_with("obstruct://") {
                    tab.webview = None;
                    tab.tucked_webview_url = None;
                    memory::trim_tree_working_sets();
                } else {
                    tab.webview = None;
                    tab.is_hibernated = true;
                    tab.is_loading = false;
                    tab.is_playing_audio = false;
                    memory::trim_tree_working_sets();
                }
            }
        }
    }

    fn set_notice(&mut self, msg: String) {
        self.notice_banner = Some(msg);
        self.notice_ticks = 2;
        self.relayout();
    }

    fn hibernate_all_inactive(&mut self) {
        let active_id = self.active_tab_id;
        let mut count = 0usize;
        for tab in &mut self.tabs {
            if tab.id != active_id && tab.webview.is_some() {
                if tab.url.starts_with("obstruct://") {
                    tab.webview = None;
                    tab.tucked_webview_url = None;
                } else {
                    tab.webview = None;
                    tab.is_hibernated = true;
                    tab.is_loading = false;
                    count += 1;
                }
            }
        }
        if count > 0 {
            self.set_notice(format!(
                "Modo Eco: {count} aba(s) hibernada(s) para liberar memória RAM."
            ));
        } else {
            self.set_notice("Todas as abas de fundo já estão em economia máxima.".to_string());
        }
        memory::trim_tree_working_sets();
        self.ram_mb = memory::measure_browser_tree_ram_mb();
        self.push_ui_state();
    }

    fn enforce_max_awake_tabs(&mut self) {
        let max_awake = self.store.settings.max_awake_tabs.max(1);
        let active_id = self.active_tab_id;
        loop {
            let awake_count = self.tabs.iter().filter(|t| t.webview.is_some()).count();
            if awake_count <= max_awake {
                break;
            }
            let oldest = self
                .tabs
                .iter()
                .filter(|t| {
                    t.id != active_id
                        && t.webview.is_some()
                        && !t.is_playing_audio
                        && t.webview
                            .as_ref()
                            .map(|wv| !webview_ext::is_webview_playing_audio(wv))
                            .unwrap_or(true)
                })
                .min_by_key(|t| t.last_active_secs)
                .map(|t| t.id);
            if let Some(oid) = oldest {
                self.hibernate_tab(oid);
            } else {
                break;
            }
        }
    }

    fn resolve_capture_dest(&self, prefix: &str, ext: &str, custom: Option<&str>) -> PathBuf {
        if let Some(raw) = custom {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let mut p = PathBuf::from(trimmed);
                if p.extension().is_none() {
                    p.set_extension(ext);
                }
                if let Some(parent) = p.parent() {
                    if !parent.as_os_str().is_empty() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                }
                return p;
            }
        }
        let base_dir = if !self.store.settings.download_dir.trim().is_empty() {
            PathBuf::from(self.store.settings.download_dir.trim())
        } else {
            dirs::download_dir().unwrap_or_else(|| PersistentStore::data_dir())
        };
        let _ = std::fs::create_dir_all(&base_dir);
        let ts = state::unix_now_secs();
        let candidate = base_dir.join(format!("{prefix}-{ts}.{ext}"));
        if !candidate.exists() {
            return candidate;
        }
        for i in 1..100u32 {
            let alt = base_dir.join(format!("{prefix}-{ts}-{i}.{ext}"));
            if !alt.exists() {
                return alt;
            }
        }
        candidate
    }

    fn record_saved_capture(&mut self, path: &std::path::Path, status_label: &str) {
        let filename = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("captura")
            .to_string();
        let path_str = path.to_string_lossy().to_string();
        let bytes = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        let entry = DownloadEntry {
            id: hash_u64(&path_str),
            filename,
            url: format!("file://{}", path_str.replace('\\', "/")),
            path: path_str,
            status: status_label.to_string(),
            is_dangerous: false,
            bytes,
            timestamp: state::format_local_time(),
            epoch_secs: state::unix_now_secs(),
        };
        self.has_recent_download = true;
        self.downloads.insert(0, entry.clone());
        self.store.downloads.insert(0, entry);
        self.store.downloads.truncate(100);
        self.store.save();
    }

    fn trigger_screenshot(&mut self, request_id: Option<u64>, custom_path: Option<&str>) {
        self.close_chrome_popovers();
        let active_id = self.active_tab_id;
        let dest = self.resolve_capture_dest("Obstruct-Captura", "png", custom_path);
        let tab_wv = self
            .tabs
            .iter()
            .find(|t| t.id == active_id && !t.url.starts_with("obstruct://"))
            .and_then(|t| t.webview.as_ref());
        let wv = tab_wv.unwrap_or(&self.internal_webview);
        webview_ext::capture_webview_screenshot(
            active_id,
            wv,
            dest,
            self.proxy.clone(),
            request_id,
        );
    }

    fn trigger_export_pdf(&mut self, request_id: Option<u64>, custom_path: Option<&str>) {
        self.close_chrome_popovers();
        let active_id = self.active_tab_id;
        let dest = self.resolve_capture_dest("Obstruct-Pagina", "pdf", custom_path);
        let tab_wv = self
            .tabs
            .iter()
            .find(|t| t.id == active_id && !t.url.starts_with("obstruct://"))
            .and_then(|t| t.webview.as_ref());
        let wv = tab_wv.unwrap_or(&self.internal_webview);
        webview_ext::export_webview_pdf(active_id, wv, dest, self.proxy.clone(), request_id);
    }

    fn trigger_toggle_screen_record(&mut self) {
        self.close_chrome_popovers();
        let _ = self
            .chrome_webview
            .evaluate_script("window.__OBSTRUCT_TOGGLE_RECORD__ && window.__OBSTRUCT_TOGGLE_RECORD__();");
    }

    fn send_agent_reply(&self, request_id: u64, res: Result<Value, String>) {
        if let Some(map) = &self.agent_replies {
            if let Ok(mut guard) = map.lock() {
                if let Some(tx) = guard.remove(&request_id) {
                    let _ = tx.send(res);
                }
            }
        }
    }

    fn start_live_agent_bridge(&mut self) {
        if self.agent_bridge_port.is_some() {
            return;
        }
        let token = if self.agent_bridge_token.is_empty() {
            mcp::generate_ephemeral_token()
        } else {
            self.agent_bridge_token.clone()
        };
        match mcp::start_agent_bridge(
            self.store.settings.mcp_bridge_port,
            token.clone(),
            self.proxy.clone(),
        ) {
            Ok(h) => {
                self.agent_replies = Some(h.replies);
                self.agent_bridge_port = Some(h.port);
                self.agent_bridge_token = h.token;
            }
            Err(e) => {
                self.set_notice(format!("Bridge MCP: {e}"));
            }
        }
    }

    fn handle_agent_command(&mut self, inv: mcp::AgentInvocation) {
        let rid = inv.request_id;
        let params = inv.params;
        match inv.method.as_str() {
            "ping" => {
                self.send_agent_reply(
                    rid,
                    Ok(json!({
                        "ok": true,
                        "app": "Obstruct",
                        "version": updater::CURRENT_VERSION,
                        "headless": self.is_headless,
                        "cdp_port": self.cdp_active_port,
                        "mcp_port": self.agent_bridge_port,
                    })),
                );
            }
            "shield_stats" => {
                let tor_active = self.store.settings.hide_ip_via_tor
                    || self.active_tab().is_some_and(|t| t.is_tor);
                self.send_agent_reply(
                    rid,
                    Ok(json!({
                        "version": updater::CURRENT_VERSION,
                        "blocked_domains_total": security::total_blocked_domains_count(),
                        "session_trackers_blocked": self.store.settings.total_trackers_blocked,
                        "shield_mode": format!("{:?}", self.store.settings.shield_mode),
                        "anti_fingerprinting": self.store.settings.block_fingerprinting,
                        "webrtc_blocked": self.store.settings.block_webrtc_js,
                        "tor_active": tor_active,
                        "ram_mb": self.ram_mb,
                        "total_ram_mb": self.total_ram_mb,
                        "tabs_count": self.tabs.len(),
                        "cdp_port": self.cdp_active_port,
                        "mcp_port": self.agent_bridge_port,
                        "headless": self.is_headless,
                    })),
                );
            }
            "tabs" => {
                let action = params
                    .get("action")
                    .and_then(|a| a.as_str())
                    .unwrap_or("list");
                match action {
                    "switch" => {
                        if let Some(tid) = params.get("tab_id").and_then(|v| v.as_u64()) {
                            self.switch_tab(tid);
                        }
                    }
                    "close" => {
                        if let Some(tid) = params.get("tab_id").and_then(|v| v.as_u64()) {
                            self.close_tab(tid);
                        }
                    }
                    _ => {}
                }
                let list: Vec<Value> = self
                    .tabs
                    .iter()
                    .map(|t| {
                        json!({
                            "id": t.id,
                            "active": t.id == self.active_tab_id,
                            "title": t.title,
                            "url": t.url,
                            "is_private": t.is_private,
                            "is_tor": t.is_tor,
                            "is_hibernated": t.is_hibernated,
                            "is_loading": t.is_loading,
                        })
                    })
                    .collect();
                self.send_agent_reply(rid, Ok(json!({ "active_tab_id": self.active_tab_id, "tabs": list })));
            }
            "navigate" => {
                let url = params
                    .get("url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if url.is_empty() {
                    self.send_agent_reply(rid, Err("Parâmetro 'url' é obrigatório.".into()));
                    return;
                }
                let new_tab = params.get("new_tab").and_then(|v| v.as_bool()).unwrap_or(false);
                let private = params.get("private").and_then(|v| v.as_bool()).unwrap_or(false);
                let tor = params.get("tor").and_then(|v| v.as_bool()).unwrap_or(false)
                    || security::is_onion_url(&url);
                let wait_ms = params
                    .get("wait_ms")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(3000)
                    .min(15000);

                let tid = if new_tab {
                    self.new_tab(&url, private || tor, tor, true)
                } else {
                    let aid = self.active_tab_id;
                    self.navigate_tab(aid, &url);
                    aid
                };

                if wait_ms == 0 || url.starts_with("obstruct://") {
                    let info = self.tab_summary_json(tid);
                    self.send_agent_reply(rid, Ok(info));
                } else {
                    let deadline = Instant::now() + Duration::from_millis(wait_ms);
                    self.agent_wait_navs.push((rid, tid, deadline));
                    let wake_proxy = self.proxy.clone();
                    std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_millis(wait_ms + 40));
                        let _ = wake_proxy.send_event(BrowserEvent::Tick);
                    });
                }
            }
            "screenshot" => {
                let custom = params.get("path").and_then(|v| v.as_str());
                self.trigger_screenshot(Some(rid), custom);
            }
            "pdf" => {
                let custom = params.get("path").and_then(|v| v.as_str());
                self.trigger_export_pdf(Some(rid), custom);
            }
            "extract" => {
                let fmt = params
                    .get("format")
                    .and_then(|v| v.as_str())
                    .unwrap_or("text");
                let max_chars = params
                    .get("max_chars")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(16000)
                    .clamp(256, 200_000);
                let fmt_json = serde_json::to_string(fmt).unwrap_or_else(|_| "\"text\"".into());
                let js = format!(
                    "(function(){{ var fmt={fmt_json}; var max={max_chars}; var base={{title:document.title,url:location.href}}; if(fmt==='links'){{ base.links=Array.from(document.querySelectorAll('a[href]')).slice(0,250).map(function(a){{return {{text:(a.innerText||'').trim().slice(0,120),href:a.href}};}}); }} else if(fmt==='meta'){{ base.meta=Array.from(document.querySelectorAll('meta')).map(function(m){{return {{name:m.getAttribute('name')||m.getAttribute('property')||'',content:(m.getAttribute('content')||'').slice(0,300)}};}}).filter(function(x){{return x.name&&x.content;}}); }} else if(fmt==='html'){{ base.html=(document.documentElement?document.documentElement.outerHTML:'').slice(0,max); }} else {{ base.text=(document.body?document.body.innerText:'').replace(/\\n{{3,}}/g,'\\n\\n').trim().slice(0,max); }} return base; }})()"
                );
                self.eval_active_web_tab(rid, &js);
            }
            "eval" => {
                let script = params.get("script").and_then(|v| v.as_str()).unwrap_or("");
                if script.trim().is_empty() {
                    self.send_agent_reply(rid, Err("Parâmetro 'script' é obrigatório.".into()));
                    return;
                }
                let script_json = serde_json::to_string(script).unwrap_or_else(|_| "\"\"".into());
                let js = format!(
                    "(function(){{ try {{ var __r = eval({script_json}); return {{ ok: true, value: __r === undefined ? null : __r }}; }} catch(e) {{ return {{ ok: false, error: String(e) }}; }} }})()"
                );
                self.eval_active_web_tab(rid, &js);
            }
            "click" => {
                let sel = params
                    .get("selector")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if sel.trim().is_empty() {
                    self.send_agent_reply(rid, Err("Parâmetro 'selector' é obrigatório.".into()));
                    return;
                }
                let sel_json = serde_json::to_string(sel).unwrap_or_else(|_| "\"\"".into());
                let js = format!(
                    "(function(){{ var el=document.querySelector({sel_json}); if(!el) return {{clicked:false,error:'Elemento não encontrado'}}; el.scrollIntoView({{block:'center',inline:'nearest'}}); el.click(); return {{clicked:true,tag:el.tagName,text:(el.innerText||el.value||'').trim().slice(0,120)}}; }})()"
                );
                self.eval_active_web_tab(rid, &js);
            }
            "type" => {
                let sel = params
                    .get("selector")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let text = params.get("text").and_then(|v| v.as_str()).unwrap_or("");
                let submit = params.get("submit").and_then(|v| v.as_bool()).unwrap_or(false);
                if sel.trim().is_empty() {
                    self.send_agent_reply(rid, Err("Parâmetro 'selector' é obrigatório.".into()));
                    return;
                }
                let sel_json = serde_json::to_string(sel).unwrap_or_else(|_| "\"\"".into());
                let text_json = serde_json::to_string(text).unwrap_or_else(|_| "\"\"".into());
                let js = format!(
                    "(function(){{ var el=document.querySelector({sel_json}); if(!el) return {{typed:false,error:'Campo não encontrado'}}; el.focus(); var proto=el.tagName==='TEXTAREA'?HTMLTextAreaElement.prototype:HTMLInputElement.prototype; var setter=Object.getOwnPropertyDescriptor(proto,'value'); if(setter&&setter.set) setter.set.call(el,{text_json}); else el.value={text_json}; el.dispatchEvent(new Event('input',{{bubbles:true}})); el.dispatchEvent(new Event('change',{{bubbles:true}})); if({submit}){{ if(el.form&&el.form.requestSubmit) el.form.requestSubmit(); else if(el.form) el.form.submit(); else el.dispatchEvent(new KeyboardEvent('keydown',{{key:'Enter',code:'Enter',keyCode:13,which:13,bubbles:true}})); }} return {{typed:true,tag:el.tagName,submitted:{submit}}}; }})()"
                );
                self.eval_active_web_tab(rid, &js);
            }
            other => {
                self.send_agent_reply(rid, Err(format!("Método desconhecido: {other}")));
            }
        }
    }

    fn tab_summary_json(&self, tid: u64) -> Value {
        if let Some(t) = self.tabs.iter().find(|t| t.id == tid) {
            json!({
                "tab_id": t.id,
                "title": t.title,
                "url": t.url,
                "is_loading": t.is_loading,
                "is_private": t.is_private,
                "is_tor": t.is_tor,
            })
        } else {
            json!({ "tab_id": tid })
        }
    }

    fn eval_active_web_tab(&self, request_id: u64, js: &str) {
        let Some(tab) = self.active_tab() else {
            self.send_agent_reply(request_id, Err("Nenhuma aba ativa.".into()));
            return;
        };
        if tab.url.starts_with("obstruct://") {
            self.send_agent_reply(
                request_id,
                Err("Aba ativa está em página interna (obstruct://). Use browser_navigate para abrir um site primeiro.".into()),
            );
            return;
        }
        let Some(wv) = tab.webview.as_ref() else {
            self.send_agent_reply(
                request_id,
                Err("WebView da aba ainda está hibernada ou carregando.".into()),
            );
            return;
        };
        webview_ext::eval_webview_json(wv, js, request_id, self.proxy.clone());
    }

    fn flush_expired_agent_navs(&mut self) {
        if self.agent_wait_navs.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut remaining = Vec::new();
        let mut ready = Vec::new();
        for (rid, tid, deadline) in self.agent_wait_navs.drain(..) {
            if now >= deadline {
                ready.push((rid, tid));
            } else {
                remaining.push((rid, tid, deadline));
            }
        }
        self.agent_wait_navs = remaining;
        for (rid, tid) in ready {
            let info = self.tab_summary_json(tid);
            self.send_agent_reply(rid, Ok(info));
        }
    }

    fn handle_tick(&mut self) {
        self.flush_expired_agent_navs();
        self.tick_count = self.tick_count.wrapping_add(1);
        if !self.is_minimized {
            self.ram_mb = memory::measure_browser_tree_ram_mb();
        }
        let any_playing_audio = self.tabs.iter().any(|t| {
            !t.url.starts_with("obstruct://")
                && (t.is_playing_audio
                    || t.webview
                        .as_ref()
                        .is_some_and(webview_ext::is_webview_playing_audio))
        });
        let low_mem = self.ram_mb > 280;
        for tab in &self.tabs {
            if let Some(wv) = &tab.webview {
                if tab.id == self.active_tab_id {
                    self.set_webview_low_mem(wv, low_mem);
                } else {
                    self.set_webview_low_mem(wv, true);
                }
            }
        }
        if self.is_minimized {
            memory::trim_tree_working_sets();
        } else if !any_playing_audio && self.tick_count % 2 == 0 {
            memory::trim_excess_working_sets(96);
        } else if any_playing_audio && self.tick_count % 3 == 0 {
            memory::trim_excess_working_sets(112);
        }

        // Check clipboard copy confirmation (only while Obstruct window has focus)
        #[cfg(target_os = "windows")]
        unsafe {
            let seq = GetClipboardSequenceNumber();
            if seq != self.last_clipboard_seq {
                self.last_clipboard_seq = seq;
                if self.store.settings.copy_confirmation
                    && GetForegroundWindow() == HWND(self.window.hwnd() as _)
                {
                    self.set_notice("Item copiado para a área de transferência.".to_string());
                }
            }
        }

        if self.notice_ticks > 0 {
            self.notice_ticks -= 1;
            if self.notice_ticks == 0 && self.notice_banner.is_some() {
                self.notice_banner = None;
                self.relayout();
            }
        }

        let mins = self.store.settings.hibernate_minutes;
        if mins > 0 {
            let cutoff = mins * 60;
            let now = self.now_secs();
            let active_id = self.active_tab_id;
            let to_sleep: Vec<u64> = self
                .tabs
                .iter()
                .filter(|t| {
                    t.id != active_id
                        && t.webview.is_some()
                        && !t.url.starts_with("obstruct://")
                        && !t.is_playing_audio
                        && t.webview
                            .as_ref()
                            .map(|wv| !webview_ext::is_webview_playing_audio(wv))
                            .unwrap_or(true)
                        && now.saturating_sub(t.last_active_secs) >= cutoff
                })
                .map(|t| t.id)
                .collect();
            for id in to_sleep {
                self.hibernate_tab(id);
            }
        }
        self.enforce_max_awake_tabs();
        self.push_ui_state();
    }

    fn clear_browsing_data(&mut self, history: bool, cookies: bool, cache: bool, downloads: bool) {
        if cookies || cache {
            for tab in &self.tabs {
                if let Some(wv) = &tab.webview {
                    if cookies && cache {
                        let _ = wv.clear_all_browsing_data();
                    } else if cookies {
                        if let Ok(list) = wv.cookies() {
                            for c in list {
                                let _ = wv.delete_cookie(&c);
                            }
                        }
                    } else if cache {
                        let _ = wv.clear_all_browsing_data();
                    }
                    break;
                }
            }
        }
        if history {
            self.store.history.clear();
            self.store.search_history.clear();
            self.store.save();
        }
        if downloads {
            self.downloads.clear();
            self.store.downloads.clear();
            self.has_recent_download = false;
            self.store.save();
        }
        self.set_notice("Dados selecionados limpos com sucesso.".to_string());
        self.push_ui_state();
    }

    fn handle_ui_command(&mut self, raw_json: &str) {
        let Ok(cmd) = serde_json::from_str::<UiCommand>(raw_json) else {
            return;
        };
        match cmd {
            UiCommand::NewTab { private, tor } => {
                if tor && !self.store.settings.tor_enabled {
                    self.store.settings.tor_enabled = true;
                    self.store.save();
                }
                self.close_chrome_popovers();
                self.new_tab("obstruct://newtab", private || tor, tor, true);
            }
            UiCommand::NewTabUrl {
                url,
                private,
                focus,
            } => {
                if focus {
                    self.close_chrome_popovers();
                }
                let open_tor = security::is_onion_url(&url);
                self.new_tab(&url, private || open_tor, open_tor, focus);
            }
            UiCommand::SwitchTab { id } => {
                self.close_chrome_popovers();
                self.switch_tab(id);
            }
            UiCommand::CloseTab { id } => self.close_tab(id),
            UiCommand::ReorderTab { id, to_index } => self.reorder_tab(id, to_index),
            UiCommand::DetachTab {
                id,
                screen_x,
                screen_y,
            } => self.detach_tab(id, screen_x, screen_y),
            UiCommand::NavigateActive { input } => {
                let id = self.active_tab_id;
                self.close_chrome_popovers();
                self.navigate_tab(id, &input);
            }
            UiCommand::OpenInternal { page } => {
                self.close_chrome_popovers();
                self.open_internal_page(&page);
            }
            UiCommand::OpenSettingsSection { section } => {
                self.close_chrome_popovers();
                self.preferred_settings_tab = Some(section);
                self.open_internal_page("obstruct://settings");
            }
            UiCommand::GoBack => {
                self.go_back_active();
            }
            UiCommand::GoForward => {
                self.go_forward_active();
            }
            UiCommand::Reload => {
                if let Some(wv) = self
                    .active_tab()
                    .filter(|t| !t.url.starts_with("obstruct://"))
                    .and_then(|t| t.webview.as_ref())
                {
                    let _ = wv.reload();
                }
            }
            UiCommand::ToggleBookmark => {
                if let Some(tab) = self.active_tab() {
                    if tab.url.starts_with("obstruct://") {
                        return;
                    }
                    if let Some(idx) = self.store.bookmarks.iter().position(|b| b.url == tab.url) {
                        self.store.bookmarks.remove(idx);
                    } else {
                        let next_id = self.store.bookmarks.iter().map(|b| b.id).max().unwrap_or(0) + 1;
                        self.store.bookmarks.push(Bookmark {
                            id: next_id,
                            title: tab.title.clone(),
                            url: tab.url.clone(),
                        });
                    }
                    self.store.save();
                    self.push_ui_state();
                }
            }
            UiCommand::AddBookmark { title, url } => {
                let normalized =
                    security::resolve_omnibox_input(&url, self.store.settings.search_engine);
                if !self.store.bookmarks.iter().any(|b| b.url == normalized) {
                    let next_id = self.store.bookmarks.iter().map(|b| b.id).max().unwrap_or(0) + 1;
                    self.store.bookmarks.push(Bookmark {
                        id: next_id,
                        title,
                        url: normalized,
                    });
                    self.store.save();
                }
                self.push_ui_state();
            }
            UiCommand::RemoveBookmark { id } => {
                self.store.bookmarks.retain(|b| b.id != id);
                self.store.save();
                self.push_ui_state();
            }
            UiCommand::ToggleDrawer => {
                let next = !self.drawer_open;
                self.close_chrome_popovers();
                self.drawer_open = next;
                self.relayout();
                self.push_ui_state();
            }
            UiCommand::ToggleDownloadsPopover => {
                let opening = self.popover_kind != PopoverKind::Downloads;
                self.drawer_open = false;
                if opening {
                    self.has_recent_download = false;
                    state::sync_downloads_disk_state(&mut self.downloads);
                    self.popover_kind = PopoverKind::Downloads;
                } else {
                    self.close_floating_overlays();
                }
                self.sync_floating_overlays();
                self.push_ui_state();
            }
            UiCommand::ToggleExtensionsPopover => {
                let opening = self.popover_kind != PopoverKind::Extensions;
                self.drawer_open = false;
                if opening {
                    self.sync_extensions_shared();
                    self.popover_kind = PopoverKind::Extensions;
                } else {
                    self.close_floating_overlays();
                }
                self.sync_floating_overlays();
                self.push_ui_state();
            }
            UiCommand::ToggleToolsPopover => {
                let opening = self.popover_kind != PopoverKind::Tools;
                self.drawer_open = false;
                if opening {
                    self.popover_kind = PopoverKind::Tools;
                } else {
                    self.close_floating_overlays();
                }
                self.sync_floating_overlays();
                self.push_ui_state();
            }
            UiCommand::ClosePopovers => {
                self.close_chrome_popovers();
                self.relayout();
                self.push_ui_state();
            }
            UiCommand::SetOmniboxDropdown {
                height,
                items,
                sel,
                left,
                width,
            } => {
                if height == 0 || items.is_empty() {
                    if self.popover_kind == PopoverKind::Omnibox {
                        self.close_floating_overlays();
                        self.sync_floating_overlays();
                        self.push_ui_state();
                    }
                } else {
                    let spawned_new = self.popover_webview.is_none();
                    self.drawer_open = false;
                    self.popover_kind = PopoverKind::Omnibox;
                    self.omni_popup_items = items;
                    self.omni_popup_sel = sel;
                    self.omni_popup_rect = (left, width);
                    self.sync_floating_overlays();
                    if spawned_new {
                        webview_ext::focus_webview(&self.chrome_webview);
                    }
                    self.push_ui_state();
                }
            }
            UiCommand::PickSearchQuery { query } => {
                let id = self.active_tab_id;
                if self.chrome_ready {
                    let _ = self
                        .chrome_webview
                        .evaluate_script("window.__OBSTRUCT_CLOSE_OMNI__ && window.__OBSTRUCT_CLOSE_OMNI__(true);");
                }
                self.close_chrome_popovers();
                self.navigate_tab(id, &query);
            }
            UiCommand::InstallActiveWebstore => {
                let maybe_id = self.active_tab().and_then(|t| {
                    let low = t.url.to_ascii_lowercase();
                    if low.contains("chromewebstore.google.com")
                        || low.contains("chrome.google.com/webstore")
                    {
                        extensions::parse_webstore_id(&t.url)
                    } else {
                        None
                    }
                });
                if let Some(ext_id) = maybe_id {
                    self.start_webstore_install(ext_id);
                } else {
                    self.open_internal_page("obstruct://extensions");
                }
                self.push_ui_state();
            }
            UiCommand::InstallExtensionInput { input } => {
                let trimmed = input.trim();
                let path = std::path::Path::new(trimmed);
                if path.is_dir() {
                    match extensions::install_unpacked_folder(path) {
                        Ok(rec) => self.finish_extension_install(rec),
                        Err(e) => {
                            self.ext_install_msg = e.clone();
                            self.set_notice(e);
                        }
                    }
                    self.push_ui_state();
                } else if path.is_file() {
                    match extensions::install_local_package(path) {
                        Ok(rec) => self.finish_extension_install(rec),
                        Err(e) => {
                            self.ext_install_msg = e.clone();
                            self.set_notice(e);
                        }
                    }
                    self.push_ui_state();
                } else if let Some(ext_id) = extensions::parse_webstore_id(trimmed) {
                    self.start_webstore_install(ext_id);
                    self.push_ui_state();
                } else {
                    self.ext_install_msg =
                        "Informe um link/ID válido da Chrome Web Store ou caminho .crx/.zip."
                            .to_string();
                    self.push_ui_state();
                }
            }
            UiCommand::PickExtensionFolder => {
                let proxy = self.proxy.clone();
                std::thread::spawn(move || {
                    let picked = rfd::FileDialog::new().pick_folder();
                    let _ = proxy.send_event(BrowserEvent::ExtensionFolderPicked(picked));
                });
            }
            UiCommand::PickExtensionPackage => {
                let proxy = self.proxy.clone();
                std::thread::spawn(move || {
                    let picked = rfd::FileDialog::new()
                        .add_filter("Extensões Chrome", &["crx", "zip"])
                        .pick_file();
                    let _ = proxy.send_event(BrowserEvent::ExtensionPackagePicked(picked));
                });
            }
            UiCommand::ToggleExtension { id } => {
                let mut target_info: Option<(String, String, String, bool)> = None;
                if let Some(ext) = self.store.extensions.iter_mut().find(|e| e.id == id) {
                    ext.enabled = !ext.enabled;
                    target_info = Some((
                        ext.runtime_id.clone(),
                        ext.id.clone(),
                        ext.name.clone(),
                        ext.enabled,
                    ));
                }
                if let Some((rt_id, fid, name, enabled)) = target_info {
                    self.store.save();
                    if !enabled && matches!(&self.popover_kind, PopoverKind::ExtPopup(cur) if cur == &id) {
                        self.close_floating_overlays();
                        self.sync_floating_overlays();
                    }
                    if let Some(tab) = self
                        .tabs
                        .iter()
                        .find(|t| !t.is_tor && !t.is_private && t.webview.is_some())
                    {
                        if let Some(wv) = &tab.webview {
                            webview_ext::enable_profile_extension(
                                wv, &rt_id, &fid, &name, enabled,
                            );
                        }
                    }
                    self.sync_extensions_live_state();
                }
                self.push_ui_state();
            }
            UiCommand::ToggleExtensionIncognito { id } => {
                if let Some(ext) = self.store.extensions.iter_mut().find(|e| e.id == id) {
                    ext.allow_incognito = !ext.allow_incognito;
                    self.store.save();
                    self.sync_extensions_live_state();
                }
                self.push_ui_state();
            }
            UiCommand::RemoveExtension { id } => {
                if let Some(pos) = self.store.extensions.iter().position(|e| e.id == id) {
                    let removed = self.store.extensions.remove(pos);
                    self.store.save();
                    let ext_dir = std::path::PathBuf::from(&removed.path);
                    let root = extensions::extensions_root_dir();
                    if ext_dir.starts_with(&root) && ext_dir != root {
                        let _ = std::fs::remove_dir_all(&ext_dir);
                    }
                    if matches!(&self.popover_kind, PopoverKind::ExtPopup(cur) if cur == &id) {
                        self.close_floating_overlays();
                        self.sync_floating_overlays();
                    }
                    if let Some(tab) = self
                        .tabs
                        .iter()
                        .find(|t| !t.is_tor && !t.is_private && t.webview.is_some())
                    {
                        if let Some(wv) = &tab.webview {
                            webview_ext::remove_profile_extension(
                                wv,
                                &removed.runtime_id,
                                &removed.id,
                                &removed.name,
                            );
                        }
                    }
                    self.sync_extensions_live_state();
                }
                self.push_ui_state();
            }
            UiCommand::OpenExtensionPopup { id } => {
                #[cfg(target_os = "windows")]
                {
                    let has_popup = self
                        .store
                        .extensions
                        .iter()
                        .any(|e| e.id == id && e.enabled && e.popup_path.is_some());
                    if has_popup {
                        let ready = self.web_extensions_synced
                            && self.loaded_profile_ext_ids.contains(&id);
                        self.drawer_open = false;
                        self.popover_webview = None;
                        self.ext_popup_webview = None;
                        self.popover_kind = PopoverKind::ExtPopup(id.clone());
                        self.sync_floating_overlays();
                        if !ready {
                            self.pending_ext_open = Some((id, false));
                            if let Some(ep) = &self.ext_popup_webview {
                                let desired = self.effective_extensions_for_sync();
                                webview_ext::sync_profile_extensions(
                                    ep,
                                    &desired,
                                    false,
                                    self.proxy.clone(),
                                );
                            }
                        }
                    }
                }
                #[cfg(not(target_os = "windows"))]
                {
                    let _ = id;
                    self.set_notice(
                        "Popups nativos de extensão usam WebView2 (Windows); no Linux os scripts de conteúdo permanecem ativos.".to_string(),
                    );
                }
                self.push_ui_state();
            }
            UiCommand::OpenExtensionOptions { id } => {
                #[cfg(target_os = "windows")]
                {
                    if let Some(url) = self.extension_target_url(&id, true) {
                        self.close_chrome_popovers();
                        let ready = self.web_extensions_synced
                            && self.loaded_profile_ext_ids.contains(&id);
                        if ready {
                            self.new_tab(&url, false, false, true);
                        } else {
                            self.pending_ext_open = Some((id, true));
                            self.new_tab("about:blank", false, false, true);
                        }
                    } else {
                        self.set_notice(
                            "Esta extensão não possui página de opções configurável."
                                .to_string(),
                        );
                        self.push_ui_state();
                    }
                }
                #[cfg(not(target_os = "windows"))]
                {
                    let _ = id;
                    self.set_notice(
                        "Páginas de opções chrome-extension:// usam WebView2 (Windows).".to_string(),
                    );
                    self.push_ui_state();
                }
            }
            UiCommand::ToggleSiteShield => {
                let settings_clone = self.store.settings.clone();
                if let Some(tab) = self.active_tab_mut() {
                    tab.site_shield_paused = !tab.site_shield_paused;
                    update_tab_security_status(tab, &settings_clone);
                }
                self.sync_policies();
                if let Some(wv) = self.active_tab().and_then(|t| t.webview.as_ref()) {
                    let _ = wv.reload();
                }
                self.push_ui_state();
            }
            UiCommand::ToggleSiteScripts => {
                if let Some(tab) = self.active_tab_mut() {
                    tab.site_block_scripts = !tab.site_block_scripts;
                }
                self.sync_policies();
                if let Some(wv) = self.active_tab().and_then(|t| t.webview.as_ref()) {
                    let _ = wv.reload();
                }
                self.push_ui_state();
            }
            UiCommand::ToggleSiteForget => {
                if let Some(tab) = self.active_tab_mut() {
                    tab.site_forget_on_close = !tab.site_forget_on_close;
                }
                self.push_ui_state();
            }
            UiCommand::ToggleSetting { key } => {
                let s = &mut self.store.settings;
                match key.as_str() {
                    "show_blocked_count_badge" => {
                        s.show_blocked_count_badge = !s.show_blocked_count_badge
                    }
                    "block_scripts" => s.block_scripts = !s.block_scripts,
                    "block_fingerprinting" => s.block_fingerprinting = !s.block_fingerprinting,
                    "forget_site_on_close" => s.forget_site_on_close = !s.forget_site_on_close,
                    "filter_br" => s.filter_br = !s.filter_br,
                    "filter_cmp" => s.filter_cmp = !s.filter_cmp,
                    "filter_malware" => s.filter_malware = !s.filter_malware,
                    "allow_fb_embeds" => s.allow_fb_embeds = !s.allow_fb_embeds,
                    "allow_x_embeds" => s.allow_x_embeds = !s.allow_x_embeds,
                    "allow_linkedin_embeds" => s.allow_linkedin_embeds = !s.allow_linkedin_embeds,
                    "https_only" => s.https_only = !s.https_only,
                    "strip_tracking_params" => s.strip_tracking_params = !s.strip_tracking_params,
                    "de_amp" => s.de_amp = !s.de_amp,
                    "unwrap_tracking_redirects" => {
                        s.unwrap_tracking_redirects = !s.unwrap_tracking_redirects
                    }
                    "block_lang_fingerprint" => {
                        s.block_lang_fingerprint = !s.block_lang_fingerprint
                    }
                    "block_webrtc_js" => {
                        s.block_webrtc_js = !s.block_webrtc_js
                    }
                    "strict_referrer" => {
                        s.strict_referrer = !s.strict_referrer
                    }
                    "block_microsoft_recall" => {
                        s.block_microsoft_recall = !s.block_microsoft_recall;
                        self.apply_theme_and_recall_to_window();
                    }
                    "send_dnt" => s.send_dnt = !s.send_dnt,
                    "block_popups" => s.block_popups = !s.block_popups,
                    "block_invasive_permissions" => {
                        s.block_invasive_permissions = !s.block_invasive_permissions
                    }
                    "speech_recognition_local" => {
                        s.speech_recognition_local = !s.speech_recognition_local
                    }
                    "google_push_services" => s.google_push_services = !s.google_push_services,
                    "clear_on_exit" => s.clear_on_exit = !s.clear_on_exit,
                    "tor_enabled" => s.tor_enabled = !s.tor_enabled,
                    "tor_only_onion" => s.tor_only_onion = !s.tor_only_onion,
                    "hide_ip_via_tor" => {
                        s.hide_ip_via_tor = !s.hide_ip_via_tor;
                        if s.hide_ip_via_tor {
                            s.tor_enabled = true;
                        }
                    }
                    "zero_telemetry_p3a_off" => {
                        s.zero_telemetry_p3a_off = !s.zero_telemetry_p3a_off
                    }
                    "block_diagnostic_reports" => {
                        s.block_diagnostic_reports = !s.block_diagnostic_reports
                    }
                    "block_sponsored_ads" => s.block_sponsored_ads = !s.block_sponsored_ads,
                    "focus_highlight" => s.focus_highlight = !s.focus_highlight,
                    "caret_browsing" => s.caret_browsing = !s.caret_browsing,
                    "swipe_navigation" => s.swipe_navigation = !s.swipe_navigation,
                    "copy_confirmation" => s.copy_confirmation = !s.copy_confirmation,
                    "autofill_enabled" => s.autofill_enabled = !s.autofill_enabled,
                    "autofill_in_private" => s.autofill_in_private = !s.autofill_in_private,
                    "ask_where_to_save" => s.ask_where_to_save = !s.ask_where_to_save,
                    "show_downloads_on_complete" => {
                        s.show_downloads_on_complete = !s.show_downloads_on_complete
                    }
                    "show_home_clock" => s.show_home_clock = !s.show_home_clock,
                    "vertical_tabs" => {
                        s.vertical_tabs = !s.vertical_tabs;
                    }
                    "disable_tab_mute" => s.disable_tab_mute = !s.disable_tab_mute,
                    "always_hide_tab_close" => s.always_hide_tab_close = !s.always_hide_tab_close,
                    "middle_click_close_tab" => {
                        s.middle_click_close_tab = !s.middle_click_close_tab
                    }
                    "scrollable_tab_strip" => s.scrollable_tab_strip = !s.scrollable_tab_strip,
                    "show_tab_scroll_buttons" => {
                        s.show_tab_scroll_buttons = !s.show_tab_scroll_buttons
                    }
                    "show_tab_memory_on_hover" => {
                        s.show_tab_memory_on_hover = !s.show_tab_memory_on_hover
                    }
                    "dim_inactive_tabs" => s.dim_inactive_tabs = !s.dim_inactive_tabs,
                    "extensions_allow_incognito" => {
                        s.extensions_allow_incognito = !s.extensions_allow_incognito;
                    }
                    "cdp_enabled" => {
                        s.cdp_enabled = !s.cdp_enabled;
                        let msg = if s.cdp_enabled {
                            format!(
                                "CDP remoto (Puppeteer/Playwright) ativado na porta {} (será aplicado ao reiniciar o Obstruct).",
                                s.cdp_port
                            )
                        } else {
                            "CDP remoto desativado (aplicado na próxima inicialização).".to_string()
                        };
                        self.set_notice(msg);
                    }
                    "mcp_bridge_enabled" => {
                        s.mcp_bridge_enabled = !s.mcp_bridge_enabled;
                        if s.mcp_bridge_enabled {
                            self.store.save();
                            self.start_live_agent_bridge();
                            if let Some(p) = self.agent_bridge_port {
                                self.set_notice(format!("Bridge MCP local ativa em 127.0.0.1:{p}."));
                            }
                        } else {
                            self.set_notice(
                                "Bridge MCP automática desativada para futuras sessões.".to_string(),
                            );
                        }
                    }
                    _ => {}
                }
                self.store.save();
                self.sync_policies();
                if key == "extensions_allow_incognito" {
                    self.sync_extensions_live_state();
                }
                if key == "hide_ip_via_tor" {
                    let active_id = self.active_tab_id;
                    let enabled = self.store.settings.hide_ip_via_tor;
                    let settings_snapshot = self.store.settings.clone();
                    let mut reload_active: Option<String> = None;
                    for tab in &mut self.tabs {
                        if !tab.url.starts_with("obstruct://") {
                            tab.webview = None;
                            tab.tucked_webview_url = None;
                            tab.is_hibernated = tab.id != active_id;
                            update_tab_security_status(tab, &settings_snapshot);
                            if tab.id == active_id {
                                reload_active = Some(tab.url.clone());
                            }
                        } else if tab.url == "obstruct://blocked" {
                            if let Some(w) = &tab.pending_warning {
                                if w.reason_code == "tor_unavailable" && !enabled {
                                    reload_active = Some(w.target_url.clone());
                                }
                            }
                        }
                    }
                    if enabled {
                        let ready = {
                            #[cfg(target_os = "windows")]
                            {
                                self.ensure_tor_environment().is_some()
                            }
                            #[cfg(target_os = "linux")]
                            {
                                self.ensure_tor_proxy_addr().is_some()
                            }
                        };
                        if ready {
                            self.set_notice(
                                "IP oculto ativo: todas as abas agora passam pelo Tor (fail-closed)."
                                    .to_string(),
                            );
                        } else {
                            let data_dir = PersistentStore::data_dir();
                            if !self.tor_install.running && tor::locate_tor_binary(&data_dir).is_none()
                            {
                                self.tor_guard.kill();
                                tor::stop_managed_tor_processes(&data_dir);
                                self.tor_install = TorInstallState {
                                    running: true,
                                    progress_msg: "Baixando motor Tor oficial para ocultar seu IP..."
                                        .to_string(),
                                    ..Default::default()
                                };
                                tor::spawn_tor_installer(data_dir, self.proxy.clone());
                                self.set_notice(
                                    "Baixando motor Tor oficial para ocultar seu IP (conexão direta bloqueada)."
                                        .to_string(),
                                );
                            } else {
                                self.set_notice(
                                    "Ocultação de IP ativa (fail-closed): aguardando proxy Tor."
                                        .to_string(),
                                );
                            }
                        }
                    } else {
                        self.set_notice(
                            "Ocultação global de IP via Tor desativada.".to_string(),
                        );
                    }
                    if let Some(url) = reload_active {
                        self.navigate_tab(active_id, &url);
                        return;
                    }
                }
                self.relayout();
                self.push_ui_state();
            }
            UiCommand::SetSetting { key, value } => {
                match key.as_str() {
                    "shield_mode" => {
                        if let Ok(m) = serde_json::from_value::<ShieldMode>(value) {
                            self.store.settings.shield_mode = m;
                        }
                    }
                    "cookie_policy" => {
                        if let Ok(c) = serde_json::from_value::<CookiePolicy>(value) {
                            self.store.settings.cookie_policy = c;
                        }
                    }
                    "webrtc_policy" => {
                        if let Ok(w) = serde_json::from_value::<security::WebRtcPolicy>(value) {
                            self.store.settings.webrtc_policy = w;
                            self.set_notice(
                                "Política WebRTC salva (será aplicada na próxima inicialização)."
                                    .to_string(),
                            );
                        }
                    }
                    "history_retention" => {
                        if let Ok(r) = serde_json::from_value::<HistoryRetention>(value) {
                            self.store.settings.history_retention = r;
                            self.store.prune_history();
                        }
                    }
                    "tor_proxy_addr" => {
                        if let Some(a) = value.as_str() {
                            self.store.settings.tor_proxy_addr = a.trim().to_string();
                            #[cfg(target_os = "windows")]
                            {
                                self.tor_env = None;
                            }
                        }
                    }
                    "search_engine" => {
                        if let Ok(eng) = serde_json::from_value(value) {
                            self.store.settings.search_engine = eng;
                        }
                    }
                    "hibernate_minutes" => {
                        if let Some(v) = value.as_u64() {
                            self.store.settings.hibernate_minutes = v;
                        }
                    }
                    "max_awake_tabs" => {
                        if let Some(v) = value.as_u64() {
                            self.store.settings.max_awake_tabs = (v as usize).clamp(1, 16);
                        }
                    }
                    "theme" => {
                        if let Ok(t) = serde_json::from_value(value) {
                            self.store.settings.theme = t;
                            self.apply_theme_and_recall_to_window();
                        }
                    }
                    "tab_min_width" => {
                        if let Ok(w) = serde_json::from_value::<TabWidthMode>(value) {
                            self.store.settings.tab_min_width = w;
                        }
                    }
                    "tab_hover_mode" => {
                        if let Ok(m) = serde_json::from_value::<TabHoverMode>(value) {
                            self.store.settings.tab_hover_mode = m;
                        }
                    }
                    "sidebar_mode" => {
                        if let Ok(sm) = serde_json::from_value::<SidebarMode>(value) {
                            self.store.settings.sidebar_mode = sm;
                            self.sidebar_hovered = false;
                        }
                    }
                    "sidebar_position" => {
                        if let Ok(sp) = serde_json::from_value::<SidebarPosition>(value) {
                            self.store.settings.sidebar_position = sp;
                        }
                    }
                    "cdp_port" => {
                        if let Some(p) = value.as_u64() {
                            self.store.settings.cdp_port = (p.clamp(1024, 65535)) as u16;
                        }
                    }
                    "mcp_bridge_port" => {
                        if let Some(p) = value.as_u64() {
                            self.store.settings.mcp_bridge_port = (p.clamp(1024, 65535)) as u16;
                        }
                    }
                    _ => {}
                }
                self.store.save();
                self.sync_policies();
                self.relayout();
                self.push_ui_state();
            }
            UiCommand::HibernateInactive => self.hibernate_all_inactive(),
            UiCommand::ClearBrowsingData => {
                self.clear_browsing_data(true, true, true, false);
            }
            UiCommand::ClearGranular {
                history,
                cookies,
                cache,
                downloads,
            } => {
                self.clear_browsing_data(history, cookies, cache, downloads);
            }
            UiCommand::ClearHistory => {
                self.store.history.clear();
                self.store.search_history.clear();
                self.store.save();
                self.push_ui_state();
            }
            UiCommand::RemoveHistoryEntries { items } => {
                let tuples: Vec<(String, String, u64)> = items
                    .into_iter()
                    .map(|it| (it.url, it.timestamp, it.epoch_secs))
                    .collect();
                self.store.remove_history_items(&tuples);
                self.push_ui_state();
            }
            UiCommand::ReopenClosedTab { index } => {
                if let Some(entry) = self.closed_tabs.remove(index) {
                    self.new_tab(&entry.url, false, false, true);
                }
            }
            UiCommand::RemoveSearchQuery { query } => {
                self.store.remove_search_history(&query);
                self.omni_popup_items.retain(|q| q != &query);
                if self.popover_kind == PopoverKind::Omnibox && self.omni_popup_items.is_empty() {
                    self.close_floating_overlays();
                }
                self.sync_floating_overlays();
                self.push_ui_state();
            }
            UiCommand::PermissionReply { id, allow } => {
                if let Some((prompt, allow_key)) = self.permission_prompt.take() {
                    if prompt.id == id && allow {
                        if let Ok(mut pp) = self.perm_policy.write() {
                            pp.allowed_once.insert((prompt.tab_id, allow_key));
                        }
                        if let Some(wv) = self.tab_mut(prompt.tab_id).and_then(|t| t.webview.as_ref()) {
                            let _ = wv.reload();
                        }
                    }
                }
                self.relayout();
                self.push_ui_state();
            }
            UiCommand::AllowPopup => {
                if let Some(pp) = self.popup_prompt.take() {
                    let (is_priv, is_tor) = self
                        .tabs
                        .iter()
                        .find(|t| t.id == pp.tab_id)
                        .map(|t| (t.is_private, t.is_tor))
                        .unwrap_or((false, false));
                    self.new_tab(&pp.url, is_priv, is_tor, true);
                }
                self.relayout();
                self.push_ui_state();
            }
            UiCommand::ForceDownload { id } => {
                if let Some(dl) = self.download_prompt.take() {
                    if dl.id == id {
                        if let Ok(mut dp) = self.dl_policy.write() {
                            dp.allow_once_urls.insert(dl.url.clone());
                        }
                        if let Some(wv) = self.tab_mut(dl.tab_id).and_then(|t| t.webview.as_ref()) {
                            let _ = wv.load_url(&dl.url);
                        }
                    }
                }
                self.relayout();
                self.push_ui_state();
            }
            UiCommand::DismissPrompt => {
                self.permission_prompt = None;
                self.popup_prompt = None;
                self.download_prompt = None;
                self.notice_banner = None;
                self.relayout();
                self.push_ui_state();
            }
            UiCommand::OpenDownload { path } => {
                if security::is_dangerous_download(&path) {
                    webview_ext::reveal_download_in_folder(&path);
                } else {
                    webview_ext::open_downloaded_file(&path);
                }
            }
            UiCommand::RevealDownload { path } => {
                webview_ext::reveal_download_in_folder(&path);
            }
            UiCommand::CopyDownloadLink { url } => {
                if webview_ext::copy_text_to_clipboard(&url) {
                    self.set_notice("Link de download copiado.".to_string());
                    self.push_ui_state();
                }
            }
            UiCommand::RemoveDownload { id, path, url } => {
                let matches_entry = |d: &DownloadEntry| {
                    (id != 0 && (d.id == id || (d.id & 0x000F_FFFF_FFFF_FFFF) == id))
                        || (!path.is_empty() && d.path == path && (url.is_empty() || d.url == url))
                        || (path.is_empty() && !url.is_empty() && d.url == url)
                };
                self.downloads.retain(|d| !matches_entry(d));
                self.store.downloads.retain(|d| !matches_entry(d));
                self.store.save();
                self.push_ui_state();
            }
            UiCommand::AllowHttpOverride { url } => {
                if let Some(host) = security::extract_host(&url) {
                    if let Ok(mut np) = self.nav_policy.write() {
                        np.http_exceptions.insert(host);
                    }
                }
                let id = self.active_tab_id;
                self.navigate_tab(id, &url);
            }
            UiCommand::AddCustomDomain { domain } => {
                let clean = domain.trim().to_ascii_lowercase();
                if !clean.is_empty() && !self.store.settings.custom_blocked_domains.contains(&clean) {
                    self.store.settings.custom_blocked_domains.push(clean);
                    self.store.save();
                    self.sync_policies();
                }
                self.push_ui_state();
            }
            UiCommand::RemoveCustomDomain { domain } => {
                self.store
                    .settings
                    .custom_blocked_domains
                    .retain(|d| d != &domain);
                self.store.save();
                self.sync_policies();
                self.push_ui_state();
            }
            UiCommand::AddEmailAlias { alias } => {
                let clean = alias.trim().to_string();
                if !clean.is_empty() && !self.store.settings.email_aliases.contains(&clean) {
                    self.store.settings.email_aliases.push(clean);
                    self.store.save();
                }
                self.push_ui_state();
            }
            UiCommand::RemoveEmailAlias { alias } => {
                self.store.settings.email_aliases.retain(|a| a != &alias);
                self.store.save();
                self.push_ui_state();
            }
            UiCommand::PickDownloadDir => {
                let cur = PathBuf::from(&self.store.settings.download_dir);
                let proxy = self.proxy.clone();
                std::thread::spawn(move || {
                    let chosen = rfd::FileDialog::new()
                        .set_title("Escolha a pasta padrão de downloads")
                        .set_directory(&cur)
                        .pick_folder();
                    let _ = proxy.send_event(BrowserEvent::DownloadDirPicked(chosen));
                });
            }
            UiCommand::AddLanguage { lang } => {
                if !self.store.settings.preferred_languages.contains(&lang) {
                    self.store.settings.preferred_languages.push(lang);
                    self.store.save();
                    self.sync_policies();
                }
                self.push_ui_state();
            }
            UiCommand::MoveLanguage { index, dir } => {
                let langs = &mut self.store.settings.preferred_languages;
                let target = index as isize + dir as isize;
                if index < langs.len() && target >= 0 && (target as usize) < langs.len() {
                    langs.swap(index, target as usize);
                    self.store.save();
                    self.sync_policies();
                }
                self.push_ui_state();
            }
            UiCommand::RemoveLanguage { index } => {
                if self.store.settings.preferred_languages.len() > 1
                    && index < self.store.settings.preferred_languages.len()
                {
                    self.store.settings.preferred_languages.remove(index);
                    self.store.save();
                    self.sync_policies();
                }
                self.push_ui_state();
            }
            UiCommand::TestTor => {
                let configured = self.store.settings.tor_proxy_addr.trim().to_string();
                let data_dir = PersistentStore::data_dir();
                if let Some(addr) =
                    tor::ensure_tor_proxy_running(&configured, &data_dir, &mut self.tor_guard)
                {
                    if addr != self.store.settings.tor_proxy_addr {
                        self.store.settings.tor_proxy_addr = addr.clone();
                        self.store.save();
                    }
                    self.tor_status =
                        format!("Proxy Tor/SOCKS5 conectado e respondendo em {addr}.");
                } else {
                    self.tor_status = format!(
                        "Nenhum proxy Tor/SOCKS5 encontrado em {configured} (ou 9050/9150). Clique em \"Baixar motor Tor\" ou inicie o Tor/Orbot."
                    );
                }
                self.push_ui_state();
            }
            UiCommand::OpenTorUrl { url } => {
                if !self.store.settings.tor_enabled {
                    self.store.settings.tor_enabled = true;
                    self.store.save();
                }
                let id = self.active_tab_id;
                if let Some(tab) = self.tab_mut(id) {
                    tab.is_tor = true;
                    tab.is_private = true;
                    tab.webview = None;
                    tab.pending_warning = None;
                }
                self.navigate_tab(id, &url);
            }
            UiCommand::InstallTorEngine { url } => {
                if !self.tor_install.running {
                    let target = url.trim().to_string();
                    let data_dir = PersistentStore::data_dir();
                    if !target.is_empty() && tor::locate_tor_binary(&data_dir).is_some() {
                        if let Some(addr) = tor::ensure_tor_proxy_running(
                            &self.store.settings.tor_proxy_addr,
                            &data_dir,
                            &mut self.tor_guard,
                        ) {
                            self.store.settings.tor_proxy_addr = addr.clone();
                            self.store.settings.tor_enabled = true;
                            self.store.save();
                            self.tor_status = format!("Conectado ao proxy SOCKS5/Tor em {addr}.");
                            let id = self.active_tab_id;
                            if let Some(tab) = self.tab_mut(id) {
                                tab.is_tor = true;
                                tab.is_private = true;
                                tab.webview = None;
                                tab.pending_warning = None;
                            }
                            self.navigate_tab(id, &target);
                            return;
                        }
                    }
                    if !target.is_empty() {
                        self.pending_tor_url = Some((self.active_tab_id, target));
                    }
                    self.tor_guard.kill();
                    tor::stop_managed_tor_processes(&data_dir);
                    self.tor_install = TorInstallState {
                        running: true,
                        progress_msg: "Encerrando processos antigos e iniciando download do Tor..."
                            .to_string(),
                        ..Default::default()
                    };
                    self.push_ui_state();
                    tor::spawn_tor_installer(data_dir, self.proxy.clone());
                }
            }
            UiCommand::OpenSpeedTest => {
                self.open_internal_page("obstruct://speedtest");
            }
            UiCommand::RunSpeedTest => {
                if !self.speed_test.running {
                    self.speed_test = SpeedTestState {
                        running: true,
                        stage: "Iniciando medição de 10 segundos...".to_string(),
                        duration_secs: 10,
                        elapsed_secs: 0.0,
                        progress_pct: 1,
                        ..Default::default()
                    };
                    self.push_ui_state();
                    speedtest::spawn_speed_test(self.proxy.clone());
                }
            }
            UiCommand::CheckUpdates => {
                if !self.update_state.checking && !self.update_state.downloading {
                    self.update_state.checking = true;
                    self.update_state.error = None;
                    self.update_state.progress_msg = "Consultando GitHub Releases...".to_string();
                    self.push_ui_state();
                    updater::spawn_check_updates(self.proxy.clone());
                }
            }
            UiCommand::ApplyUpdate => {
                if !self.update_state.downloading {
                    if let (Some(url), Some(name)) = (
                        self.update_state.asset_url.clone(),
                        self.update_state.asset_name.clone(),
                    ) {
                        let ver = self
                            .update_state
                            .latest_version
                            .clone()
                            .unwrap_or_else(|| updater::CURRENT_VERSION.to_string());
                        self.update_state.downloading = true;
                        self.update_state.error = None;
                        self.update_state.progress_msg = format!("Baixando {name}...");
                        self.push_ui_state();
                        updater::spawn_apply_update(url, name, ver, self.proxy.clone());
                    }
                }
            }
            UiCommand::PickHomeWallpaper => {
                let proxy = self.proxy.clone();
                std::thread::spawn(move || {
                    let chosen = rfd::FileDialog::new()
                        .set_title("Escolha uma imagem de fundo para a Página Inicial")
                        .add_filter(
                            "Imagens",
                            &["png", "jpg", "jpeg", "jfif", "webp", "bmp", "gif"],
                        )
                        .pick_file();
                    let _ = proxy.send_event(BrowserEvent::WallpaperPicked(chosen));
                });
            }
            UiCommand::ClearHomeWallpaper => {
                if let Some(old_path) = self
                    .wallpaper_path_shared
                    .write()
                    .ok()
                    .and_then(|mut wp| wp.take())
                {
                    let _ = std::fs::remove_file(old_path);
                }
                self.store.settings.home_wallpaper_path = None;
                self.store.save();
                self.home_wallpaper_rev += 1;
                self.push_ui_state();
            }
            UiCommand::DragWindow => {
                let _ = self.window.drag_window();
            }
            UiCommand::WinMinimize => {
                self.window.set_minimized(true);
            }
            UiCommand::WinToggleMaximize => {
                let max = self.window.is_maximized();
                self.window.set_maximized(!max);
            }
            UiCommand::WinClose => {
                self.should_exit = true;
            }
            UiCommand::ToggleTabMute { id } => {
                if !self.store.settings.disable_tab_mute {
                    if let Some(tab) = self.tab_mut(id) {
                        let new_muted = !tab.is_muted;
                        tab.is_muted = new_muted;
                        if let Some(wv) = &tab.webview {
                            webview_ext::set_webview_muted(wv, new_muted);
                        }
                    }
                    self.push_ui_state();
                }
            }
            UiCommand::SetSidebarHovered { hovered } => {
                if self.store.settings.sidebar_mode == SidebarMode::Hover
                    && self.sidebar_hovered != hovered
                {
                    self.sidebar_hovered = hovered;
                    self.relayout();
                    self.push_ui_state();
                }
            }
            UiCommand::TakeScreenshot => {
                self.trigger_screenshot(None, None);
            }
            UiCommand::ExportPdf => {
                self.trigger_export_pdf(None, None);
            }
            UiCommand::ToggleScreenRecord => {
                self.trigger_toggle_screen_record();
            }
            UiCommand::SaveRecordingStart { filename } => {
                let clean_base = filename
                    .trim_end_matches(".webm")
                    .replace(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_', "-");
                let prefix = if clean_base.is_empty() {
                    "Obstruct-Gravacao"
                } else {
                    clean_base.as_str()
                };
                let dest = self.resolve_capture_dest(prefix, "webm", None);
                if let Ok(file) = std::fs::File::create(&dest) {
                    self.recording_file = Some(file);
                    self.recording_path = Some(dest);
                    self.recording_active = true;
                    self.set_notice("Gravação de tela iniciada.".to_string());
                } else {
                    self.recording_active = false;
                    self.set_notice("Não foi possível criar arquivo de gravação WebM.".to_string());
                }
                self.push_ui_state();
            }
            UiCommand::SaveRecordingChunk { data_b64 } => {
                if let Some(file) = self.recording_file.as_mut() {
                    let bytes = decode_base64_bytes(&data_b64);
                    if !bytes.is_empty() {
                        let _ = file.write_all(&bytes);
                    }
                }
            }
            UiCommand::SaveRecordingFinish => {
                if let Some(mut file) = self.recording_file.take() {
                    let _ = file.flush();
                }
                self.recording_active = false;
                if let Some(path) = self.recording_path.take() {
                    let name = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("gravacao.webm")
                        .to_string();
                    self.record_saved_capture(&path, "Gravação concluída");
                    self.set_notice(format!("Gravação salva em Downloads: {name}"));
                }
                self.push_ui_state();
            }
            UiCommand::SetRecordingState { active } => {
                if !active && self.recording_file.is_some() {
                    if let Some(mut file) = self.recording_file.take() {
                        let _ = file.flush();
                    }
                    self.recording_path = None;
                }
                self.recording_active = active;
                self.push_ui_state();
            }
            UiCommand::CopyText { text, notice } => {
                if webview_ext::copy_text_to_clipboard(&text) {
                    self.set_notice(
                        notice.unwrap_or_else(|| "Copiado para a área de transferência.".into()),
                    );
                    self.push_ui_state();
                }
            }
        }
    }

    fn handle_shortcut(&mut self, act: ShortcutAction) {
        match act {
            ShortcutAction::NewTab => {
                self.new_tab("obstruct://newtab", false, false, true);
            }
            ShortcutAction::NewPrivateTab => {
                self.new_tab("obstruct://newtab", true, false, true);
            }
            ShortcutAction::NewTorTab => {
                self.new_tab("obstruct://newtab", true, true, true);
            }
            ShortcutAction::CloseTab => {
                let id = self.active_tab_id;
                self.close_tab(id);
            }
            ShortcutAction::FocusOmnibox => {
                let _ = self.chrome_webview.focus();
                let _ = self
                    .chrome_webview
                    .evaluate_script("window.focusOmnibox && window.focusOmnibox();");
            }
            ShortcutAction::NextTab => {
                if self.tabs.len() > 1 {
                    if let Some(pos) = self.tabs.iter().position(|t| t.id == self.active_tab_id) {
                        let next = self.tabs[(pos + 1) % self.tabs.len()].id;
                        self.switch_tab(next);
                    }
                }
            }
            ShortcutAction::PrevTab => {
                if self.tabs.len() > 1 {
                    if let Some(pos) = self.tabs.iter().position(|t| t.id == self.active_tab_id) {
                        let prev = if pos == 0 {
                            self.tabs[self.tabs.len() - 1].id
                        } else {
                            self.tabs[pos - 1].id
                        };
                        self.switch_tab(prev);
                    }
                }
            }
            ShortcutAction::Reload => {
                if let Some(wv) = self
                    .active_tab()
                    .filter(|t| !t.url.starts_with("obstruct://"))
                    .and_then(|t| t.webview.as_ref())
                {
                    let _ = wv.reload();
                }
            }
            ShortcutAction::GoBack => {
                self.go_back_active();
            }
            ShortcutAction::GoForward => {
                self.go_forward_active();
            }
            ShortcutAction::ToggleBookmark => {
                self.handle_ui_command(r#"{"cmd":"toggle_bookmark"}"#);
            }
            ShortcutAction::OpenHistory => {
                self.open_internal_page("obstruct://history");
            }
            ShortcutAction::OpenDownloads => {
                self.open_internal_page("obstruct://downloads");
            }
            ShortcutAction::OpenSettings => {
                self.open_internal_page("obstruct://settings");
            }
            ShortcutAction::HibernateInactive => self.hibernate_all_inactive(),
            ShortcutAction::ToggleCaretBrowsing => {
                self.store.settings.caret_browsing = !self.store.settings.caret_browsing;
                self.store.save();
                self.sync_policies();
                let state_str = if self.store.settings.caret_browsing {
                    "ativada"
                } else {
                    "desativada"
                };
                self.set_notice(format!("Navegação com cursor de texto (F7) {state_str}."));
                self.push_ui_state();
            }
            ShortcutAction::ToggleFullscreen => {
                let is_fs = self.window.fullscreen().is_some();
                if is_fs && self.web_fullscreen {
                    self.web_fullscreen = false;
                    self.relayout();
                }
                self.window
                    .set_fullscreen(if is_fs { None } else { Some(Fullscreen::Borderless(None)) });
            }
            ShortcutAction::ToggleDevtools => {
                if let Some(wv) = self.active_tab().and_then(|t| t.webview.as_ref()) {
                    wv.open_devtools();
                }
            }
            ShortcutAction::TakeScreenshot => {
                self.trigger_screenshot(None, None);
            }
            ShortcutAction::ExportPdf => {
                self.trigger_export_pdf(None, None);
            }
            ShortcutAction::ToggleScreenRecord => {
                self.trigger_toggle_screen_record();
            }
        }
    }

    fn handle_event(&mut self, event: BrowserEvent) {
        match event {
            BrowserEvent::IpcChrome(body) | BrowserEvent::IpcInternal(body) => {
                self.handle_ui_command(&body)
            }
            BrowserEvent::TitleChanged { tab_id, title } => {
                if let Some(tab) = self.tab_mut(tab_id) {
                    if !tab.url.starts_with("obstruct://") && !title.trim().is_empty() {
                        tab.title = title;
                    }
                }
                self.push_ui_state();
            }
            BrowserEvent::PageLoadStarted { tab_id, url } => {
                let settings_clone = self.store.settings.clone();
                if let Some(tab) = self.tab_mut(tab_id) {
                    if !tab.url.starts_with("obstruct://")
                        && !url.is_empty()
                        && !url.starts_with("about:")
                    {
                        tab.url = url.clone();
                        tab.last_host = security::extract_host(&url);
                        tab.is_loading = true;
                        update_tab_security_status(tab, &settings_clone);
                    }
                }
                self.sync_policies();
                self.push_ui_state();
            }
            BrowserEvent::PageLoadFinished { tab_id, url } => {
                let mut record_hist: Option<(String, String)> = None;
                let mut suspend_bg = false;
                let active_id = self.active_tab_id;
                let settings_clone = self.store.settings.clone();
                if let Some(tab) = self.tab_mut(tab_id) {
                    tab.is_loading = false;
                    if !tab.url.starts_with("obstruct://")
                        && !url.is_empty()
                        && !url.starts_with("about:")
                    {
                        tab.url = url.clone();
                        tab.last_host = security::extract_host(&url);
                        update_tab_security_status(tab, &settings_clone);
                    }
                    if let Some(wv) = &tab.webview {
                        tab.wv_can_go_back = wv.can_go_back().unwrap_or(false);
                        tab.wv_can_go_forward = wv.can_go_forward().unwrap_or(false);
                        if tab_id != active_id
                            && !tab.is_playing_audio
                            && !webview_ext::is_webview_playing_audio(wv)
                        {
                            suspend_bg = true;
                        }
                    }
                    tab.sync_nav_flags();
                    if !tab.is_private
                        && !tab.is_tor
                        && !tab.url.starts_with("obstruct://")
                        && !tab.url.starts_with("chrome-extension://")
                        && !tab.url.starts_with("extension://")
                    {
                        record_hist = Some((tab.title.clone(), tab.url.clone()));
                    }
                }
                if suspend_bg {
                    if let Some(wv) = self.tabs.iter().find(|t| t.id == tab_id).and_then(|t| t.webview.as_ref()) {
                        self.set_webview_low_mem(wv, true);
                        webview_ext::suspend_webview(wv);
                    }
                }
                if let Some((t, u)) = record_hist {
                    self.store.add_history(&t, &u);
                }
                if !self.agent_wait_navs.is_empty() {
                    let mut remaining = Vec::new();
                    let mut ready_rids = Vec::new();
                    for (rid, tid, deadline) in self.agent_wait_navs.drain(..) {
                        if tid == tab_id {
                            ready_rids.push(rid);
                        } else {
                            remaining.push((rid, tid, deadline));
                        }
                    }
                    self.agent_wait_navs = remaining;
                    if !ready_rids.is_empty() {
                        let summary = self.tab_summary_json(tab_id);
                        for rid in ready_rids {
                            self.send_agent_reply(rid, Ok(summary.clone()));
                        }
                    }
                }
                self.sync_policies();
                self.push_ui_state();
            }
            BrowserEvent::HistoryChanged {
                tab_id,
                url,
                can_back,
                can_forward,
            } => {
                let settings_clone = self.store.settings.clone();
                if let Some(tab) = self.tab_mut(tab_id) {
                    if !url.is_empty()
                        && !url.starts_with("about:")
                        && !tab.url.starts_with("obstruct://")
                    {
                        tab.url = url.clone();
                        tab.last_host = security::extract_host(&url);
                        update_tab_security_status(tab, &settings_clone);
                    }
                    tab.wv_can_go_back = can_back;
                    tab.wv_can_go_forward = can_forward;
                    tab.sync_nav_flags();
                }
                self.sync_policies();
                self.push_ui_state();
            }
            BrowserEvent::FaviconChanged {
                tab_id,
                favicon_url,
            } => {
                if let Some(tab) = self.tab_mut(tab_id) {
                    if !tab.url.starts_with("obstruct://") {
                        tab.favicon = if favicon_url.is_empty() {
                            None
                        } else {
                            Some(favicon_url)
                        };
                    }
                }
                self.push_ui_state();
            }
            BrowserEvent::ResourceBlocked { tab_id, domain } => {
                self.store.settings.total_trackers_blocked += 1;
                if let Some(tab) = self.tab_mut(tab_id) {
                    tab.record_blocked(domain);
                }
                self.mark_ui_dirty();
            }
            BrowserEvent::CertificateBlocked { tab_id, url } => {
                self.show_security_block(
                    tab_id,
                    url,
                    "cert_error",
                    "Conexão bloqueada — Certificado de segurança inválido".to_string(),
                    "O certificado HTTPS deste site está expirado, mal configurado ou pode indicar interceptação de rede. O Obstruct bloqueou o carregamento para proteger seus dados.".to_string(),
                    false,
                );
            }
            BrowserEvent::NavigationFailed { tab_id, url } => {
                let (upgraded_http, is_tor_tab) = self
                    .tabs
                    .iter()
                    .find(|t| t.id == tab_id)
                    .map(|t| (t.upgraded_https, t.is_tor))
                    .unwrap_or((false, false));
                if let Some(tab) = self.tab_mut(tab_id) {
                    tab.is_loading = false;
                }
                if upgraded_http && url.starts_with("https://") {
                    let http_fallback = url.replacen("https://", "http://", 1);
                    self.show_security_block(
                        tab_id,
                        http_fallback,
                        "https_upgrade_failed",
                        "Este site não suporta conexão segura (HTTPS)".to_string(),
                        "O Obstruct tentou atualizar este endereço para HTTPS criptografado, mas o servidor não respondeu com segurança. Você pode voltar ou abrir via HTTP sem criptografia.".to_string(),
                        true,
                    );
                } else if is_tor_tab {
                    self.show_security_block(
                        tab_id,
                        url,
                        "tor_nav_failed",
                        "Não foi possível carregar este endereço na rede Tor".to_string(),
                        "Se o motor Tor acabou de iniciar, aguarde alguns segundos para completar o circuito Tor e clique em \"Tentar novamente\".".to_string(),
                        false,
                    );
                } else {
                    self.push_ui_state();
                }
            }
            BrowserEvent::NavigationRedirect {
                tab_id,
                target_url,
                upgraded_from_http,
                punycode_warning,
            } => {
                if target_url.starts_with("obstruct://") {
                    self.navigate_tab(tab_id, &target_url);
                } else {
                    let settings_clone = self.store.settings.clone();
                    if let Some(tab) = self.tab_mut(tab_id) {
                        tab.url = target_url.clone();
                        tab.last_host = security::extract_host(&target_url);
                        tab.upgraded_https = upgraded_from_http;
                        tab.punycode_warning = punycode_warning;
                        update_tab_security_status(tab, &settings_clone);
                        if let Some(wv) = &tab.webview {
                            let _ = wv.load_url(&target_url);
                        }
                    }
                }
                self.push_ui_state();
            }
            BrowserEvent::NavigationUpgradedHttps {
                tab_id,
                punycode_warning,
            } => {
                let settings_clone = self.store.settings.clone();
                if let Some(tab) = self.tab_mut(tab_id) {
                    tab.punycode_warning = punycode_warning;
                    update_tab_security_status(tab, &settings_clone);
                }
                self.push_ui_state();
            }
            BrowserEvent::SecurityNavigationBlocked {
                tab_id,
                target_url,
                reason_code,
                title,
                detail,
                allow_override,
            } => {
                self.show_security_block(
                    tab_id,
                    target_url,
                    &reason_code,
                    title,
                    detail,
                    allow_override,
                );
            }
            BrowserEvent::ExternalSchemeBlocked { uri } => {
                self.set_notice(format!(
                    "Abertura silenciosa de aplicativo externo bloqueada ({uri})."
                ));
                self.push_ui_state();
            }
            BrowserEvent::NewTabRequested {
                url,
                is_private,
                is_tor,
                focus,
            } => {
                let open_tor = is_tor || security::is_onion_url(&url);
                self.new_tab(&url, is_private || open_tor, open_tor, focus);
            }
            BrowserEvent::PopupBlocked { tab_id, url } => {
                let host = security::extract_host(&url).unwrap_or_else(|| url.clone());
                self.popup_prompt = Some(PopupPrompt { tab_id, url, host });
                self.relayout();
                self.push_ui_state();
            }
            BrowserEvent::PermissionRequested { tab_id, kind, url } => {
                self.next_prompt_id += 1;
                let host = if url.is_empty() {
                    self.tabs
                        .iter()
                        .find(|t| t.id == tab_id)
                        .and_then(|t| security::extract_host(&t.url))
                        .unwrap_or_else(|| "este site".to_string())
                } else {
                    url
                };
                let allow_key = format!("{host}:{kind:?}");
                let kind_label = match kind {
                    PermissionKind::Camera => "Câmera",
                    PermissionKind::Microphone => "Microfone",
                    PermissionKind::Geolocation => "Localização",
                    PermissionKind::Notifications => "Notificações",
                    PermissionKind::ClipboardRead => "Área de transferência",
                    PermissionKind::Sensors => "Sensores",
                    PermissionKind::Midi => "Dispositivos MIDI",
                    PermissionKind::FileSystemAccess => "Arquivos locais",
                    PermissionKind::AutomaticDownloads => "Downloads automáticos",
                    _ => "Recurso sensível",
                }
                .to_string();
                self.permission_prompt = Some((
                    PermissionPrompt {
                        id: self.next_prompt_id,
                        tab_id,
                        host,
                        kind_label,
                    },
                    allow_key,
                ));
                self.relayout();
                self.push_ui_state();
            }
            BrowserEvent::DownloadStarted {
                id,
                tab_id,
                url,
                filename,
                path,
                is_dangerous,
            } => {
                let host = security::extract_host(&url).unwrap_or_default();
                let is_priv_or_tor = self
                    .tabs
                    .iter()
                    .find(|t| t.id == tab_id)
                    .map(|t| t.is_private || t.is_tor)
                    .unwrap_or(false);
                let ts = state::format_local_time();
                let ep = state::unix_now_secs();
                if is_dangerous {
                    self.download_prompt = Some(DownloadPrompt {
                        id,
                        tab_id,
                        filename: filename.clone(),
                        host,
                        url: url.clone(),
                    });
                    let entry = DownloadEntry {
                        id: hash_u64(&url),
                        filename,
                        url,
                        path,
                        status: "Bloqueado (executável)".to_string(),
                        is_dangerous: true,
                        bytes: 0,
                        timestamp: ts,
                        epoch_secs: ep,
                    };
                    self.downloads.insert(0, entry.clone());
                    if !is_priv_or_tor {
                        self.store.downloads.insert(0, entry);
                        self.store.downloads.truncate(100);
                        self.store.save();
                    }
                    self.relayout();
                } else {
                    self.has_recent_download = true;
                    let entry = DownloadEntry {
                        id: hash_u64(&url),
                        filename: filename.clone(),
                        url,
                        path,
                        status: "Baixando...".to_string(),
                        is_dangerous: false,
                        bytes: 0,
                        timestamp: ts,
                        epoch_secs: ep,
                    };
                    self.downloads.insert(0, entry.clone());
                    if !is_priv_or_tor {
                        self.store.downloads.insert(0, entry);
                        self.store.downloads.truncate(100);
                        self.store.save();
                    }
                    self.set_notice(format!("Download iniciado: {filename}"));
                }
                self.push_ui_state();
            }
            BrowserEvent::DownloadCompleted { id, success, path } => {
                let mut completed_msg = None;
                let file_bytes = path
                    .as_deref()
                    .and_then(|p| std::fs::metadata(p).ok())
                    .map(|m| m.len())
                    .unwrap_or(0);
                let status_str = if success { "Concluído" } else { "Cancelado" };
                if let Some(entry) = self.downloads.iter_mut().find(|d| d.id == id) {
                    entry.status = status_str.to_string();
                    if let Some(p) = &path {
                        entry.path = p.clone();
                    }
                    if file_bytes > 0 {
                        entry.bytes = file_bytes;
                    }
                    if success && self.store.settings.show_downloads_on_complete {
                        completed_msg = Some(format!("Download concluído: {}", entry.filename));
                    }
                }
                if let Some(entry) = self.store.downloads.iter_mut().find(|d| d.id == id) {
                    entry.status = status_str.to_string();
                    if let Some(p) = &path {
                        entry.path = p.clone();
                    }
                    if file_bytes > 0 {
                        entry.bytes = file_bytes;
                    }
                    self.store.save();
                }
                if let Some(msg) = completed_msg {
                    self.set_notice(msg);
                }
                self.push_ui_state();
            }
            BrowserEvent::Shortcut(act) => self.handle_shortcut(act),
            BrowserEvent::ChromeLoaded => {
                if self.smoke_test {
                    eprintln!("[smoke] chrome_loaded");
                }
                self.chrome_ready = true;
                self.last_chrome_hash = 0;
                self.set_webview_low_mem(&self.chrome_webview, true);
                self.relayout();
                self.push_ui_state();
            }
            BrowserEvent::InternalLoaded => {
                if self.smoke_test {
                    eprintln!("[smoke] internal_loaded");
                }
                self.internal_ready = true;
                self.last_internal_hash = 0;
                self.relayout();
                memory::trim_tree_working_sets();
                self.push_ui_state();
            }
            BrowserEvent::PanelLoaded => {
                self.last_panel_hash = 0;
                self.push_ui_state();
            }
            BrowserEvent::PopoverLoaded => {
                self.popover_ready = true;
                self.last_popover_hash = 0;
                self.push_popover_state();
                if self.popover_kind == PopoverKind::Omnibox {
                    webview_ext::focus_webview(&self.chrome_webview);
                }
            }
            BrowserEvent::FullscreenChanged { tab_id, fullscreen } => {
                if tab_id == self.active_tab_id {
                    self.web_fullscreen = fullscreen;
                    if fullscreen {
                        self.close_chrome_popovers();
                    }
                    self.window.set_fullscreen(if fullscreen {
                        Some(Fullscreen::Borderless(None))
                    } else {
                        None
                    });
                    self.relayout();
                    if fullscreen {
                        if let Some(wv) = self.active_tab().and_then(|t| t.webview.as_ref()) {
                            webview_ext::bring_webview_to_front(wv);
                            webview_ext::focus_webview(wv);
                        }
                    }
                    self.push_ui_state();
                }
            }
            BrowserEvent::ContentFocused => {
                if self.chrome_ready {
                    let _ = self
                        .chrome_webview
                        .evaluate_script("window.__OBSTRUCT_CLOSE_OMNI__ && window.__OBSTRUCT_CLOSE_OMNI__(true);");
                }
                if self.popover_kind != PopoverKind::None || self.drawer_open {
                    self.close_chrome_popovers();
                    self.relayout();
                    self.push_ui_state();
                }
            }
            BrowserEvent::WebstoreInstallRequested { tab_id, ext_id } => {
                let from_store = self.tabs.iter().find(|t| t.id == tab_id).is_some_and(|t| {
                    let low = t.url.to_ascii_lowercase();
                    low.contains("chromewebstore.google.com")
                        || low.contains("chrome.google.com/webstore")
                });
                if from_store {
                    self.start_webstore_install(ext_id);
                    self.push_ui_state();
                }
            }
            BrowserEvent::ExtensionInstallFinished { ext_id, result } => {
                match result {
                    Ok(rec) => self.finish_extension_install(rec),
                    Err(err) => {
                        self.ext_install_busy = false;
                        let msg = format!("Extensão ({ext_id}): {err}");
                        self.ext_install_msg = msg.clone();
                        self.set_notice(msg);
                    }
                }
                self.push_ui_state();
            }
            BrowserEvent::ExtensionsSynced { items } => {
                let mut changed = false;
                let mut updated_open_popup = false;
                let open_popup_id = match &self.popover_kind {
                    PopoverKind::ExtPopup(id) => Some(id.clone()),
                    _ => None,
                };
                for (id, rt_id, enabled) in items {
                    self.loaded_profile_ext_ids.insert(id.clone());
                    if let Some(ext) = self
                        .store
                        .extensions
                        .iter_mut()
                        .find(|e| e.id == id || (!rt_id.is_empty() && e.runtime_id == rt_id))
                    {
                        if !rt_id.is_empty() && ext.runtime_id != rt_id {
                            ext.runtime_id = rt_id;
                            changed = true;
                            if open_popup_id.as_deref() == Some(ext.id.as_str()) {
                                updated_open_popup = true;
                            }
                        }
                        if ext.enabled != enabled && ext.enabled {
                            // Keep persisted toggle state authoritative unless synced first time
                        }
                    }
                }
                self.web_extensions_synced = true;
                if changed {
                    self.store.save();
                }
                if let Some((pend_id, is_options)) = self.pending_ext_open.clone() {
                    if self.loaded_profile_ext_ids.contains(&pend_id) {
                        self.pending_ext_open = None;
                        if let Some(target_url) = self.extension_target_url(&pend_id, is_options) {
                            if is_options {
                                let aid = self.active_tab_id;
                                self.navigate_tab(aid, &target_url);
                            } else if let Some(ep) = &self.ext_popup_webview {
                                let _ = ep.load_url(&target_url);
                            } else {
                                self.ext_popup_webview = None;
                                self.sync_floating_overlays();
                            }
                        }
                    }
                } else if updated_open_popup {
                    self.ext_popup_webview = None;
                    self.sync_floating_overlays();
                }
                if changed {
                    self.push_ui_state();
                }
            }
            BrowserEvent::ExtensionSyncError { ext_id, detail } => {
                if let Some((pend_id, _)) = &self.pending_ext_open {
                    if pend_id == &ext_id {
                        self.pending_ext_open = None;
                    }
                }
                self.set_notice(format!("Falha ao carregar extensão ({ext_id}): {detail}"));
                self.push_ui_state();
            }
            BrowserEvent::UpdateStatusChanged(st) => {
                self.update_state = st;
                self.push_ui_state();
            }
            BrowserEvent::UpdateReadyRestart => {
                self.close_chrome_popovers();
                self.should_exit = true;
            }
            BrowserEvent::ExtensionFolderPicked(Some(dir)) => {
                match extensions::install_unpacked_folder(&dir) {
                    Ok(rec) => self.finish_extension_install(rec),
                    Err(err) => {
                        self.ext_install_msg = err.clone();
                        self.set_notice(err);
                    }
                }
                self.push_ui_state();
            }
            BrowserEvent::ExtensionFolderPicked(None) => {}
            BrowserEvent::ExtensionPackagePicked(Some(path)) => {
                match extensions::install_local_package(&path) {
                    Ok(rec) => self.finish_extension_install(rec),
                    Err(err) => {
                        self.ext_install_msg = err.clone();
                        self.set_notice(err);
                    }
                }
                self.push_ui_state();
            }
            BrowserEvent::ExtensionPackagePicked(None) => {}
            BrowserEvent::TabAudioChanged {
                tab_id,
                is_playing,
                is_muted,
            } => {
                if let Some(tab) = self.tab_mut(tab_id) {
                    tab.is_playing_audio = is_playing;
                    tab.is_muted = is_muted;
                }
                self.push_ui_state();
            }
            BrowserEvent::WallpaperPicked(Some(src)) => {
                if let Some(old_path) = self
                    .wallpaper_path_shared
                    .write()
                    .ok()
                    .and_then(|mut wp| wp.take())
                {
                    let _ = std::fs::remove_file(old_path);
                }
                let ext = src
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_else(|| "jpg".to_string());
                let filename = format!("wallpaper.{ext}");
                let data_dir = PersistentStore::data_dir();
                let _ = std::fs::create_dir_all(&data_dir);
                let dest = data_dir.join(&filename);
                if std::fs::copy(&src, &dest).is_ok() {
                    self.store.settings.home_wallpaper_path = Some(filename);
                    self.store.save();
                    if let Ok(mut wp) = self.wallpaper_path_shared.write() {
                        *wp = Some(dest);
                    }
                    self.home_wallpaper_rev += 1;
                    self.push_ui_state();
                } else {
                    self.set_notice("Não foi possível copiar a imagem selecionada.".to_string());
                    self.push_ui_state();
                }
            }
            BrowserEvent::WallpaperPicked(None) => {}
            BrowserEvent::DownloadDirPicked(Some(dir)) => {
                self.store.settings.download_dir = dir.to_string_lossy().to_string();
                self.store.save();
                self.sync_policies();
                self.push_ui_state();
            }
            BrowserEvent::DownloadDirPicked(None) => {}
            BrowserEvent::SpeedTestUpdated(st) => {
                self.speed_test = st;
                self.push_ui_state();
            }
            BrowserEvent::TorInstallUpdated(st) => {
                let finished_ok = !st.running && st.error.is_none() && st.ready_addr.is_some();
                if finished_ok {
                    if let Some(addr) = tor::ensure_tor_proxy_running(
                        &self.store.settings.tor_proxy_addr,
                        &PersistentStore::data_dir(),
                        &mut self.tor_guard,
                    ) {
                        self.store.settings.tor_proxy_addr = addr.clone();
                        self.store.settings.tor_enabled = true;
                        self.store.save();
                        #[cfg(target_os = "windows")]
                        {
                            self.tor_env = None;
                            self.tor_env_addr = None;
                        }
                        self.tor_status = format!("Motor Tor instalado e rodando em {addr}.");
                    }
                }
                self.tor_install = st;
                if finished_ok {
                    if let Some((tab_id, pending_url)) = self.pending_tor_url.take() {
                        let hide_all = self.store.settings.hide_ip_via_tor;
                        if let Some(tab) = self.tab_mut(tab_id) {
                            if !hide_all {
                                tab.is_tor = true;
                                tab.is_private = true;
                            }
                            tab.webview = None;
                            tab.pending_warning = None;
                        }
                        self.navigate_tab(tab_id, &pending_url);
                        return;
                    }
                }
                self.push_ui_state();
            }
            BrowserEvent::CaptureCompleted {
                tab_id,
                kind,
                path,
                success,
                error,
                request_id,
            } => {
                if success {
                    let p = PathBuf::from(&path);
                    let label = if kind == "pdf" {
                        "PDF gerado"
                    } else {
                        "Captura salva"
                    };
                    self.record_saved_capture(&p, label);
                    let fname = p
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or(&path)
                        .to_string();
                    self.set_notice(format!("{label}: {fname}"));
                    if let Some(rid) = request_id {
                        self.send_agent_reply(
                            rid,
                            Ok(json!({ "ok": true, "tab_id": tab_id, "kind": kind, "path": path })),
                        );
                    }
                } else {
                    let err_msg = error.unwrap_or_else(|| "Falha desconhecida".into());
                    self.set_notice(format!("Falha ao gerar {kind}: {err_msg}"));
                    if let Some(rid) = request_id {
                        self.send_agent_reply(rid, Err(err_msg));
                    }
                }
                self.push_ui_state();
            }
            BrowserEvent::AgentEvalCompleted { request_id, result } => {
                match result {
                    Ok(raw) => {
                        let parsed = serde_json::from_str::<Value>(&raw)
                            .unwrap_or_else(|_| Value::String(raw));
                        self.send_agent_reply(request_id, Ok(parsed));
                    }
                    Err(e) => {
                        self.send_agent_reply(request_id, Err(e));
                    }
                }
            }
            BrowserEvent::AgentCommand(inv) => {
                self.handle_agent_command(inv);
            }
            BrowserEvent::Tick => {
                if self.smoke_test {
                    eprintln!(
                        "[smoke] tick count={} chrome={} internal={}",
                        self.tick_count, self.chrome_ready, self.internal_ready
                    );
                }
                self.handle_tick();
            }
        }
    }
}

fn update_tab_security_status(tab: &mut TabRuntime, settings: &state::Settings) {
    if tab.url.starts_with("obstruct://") {
        tab.security_level = if tab.is_tor || tab.is_private {
            SecurityLevel::Private
        } else {
            SecurityLevel::Internal
        };
        return;
    }

    if tab.url.starts_with("chrome-extension://") || tab.url.starts_with("extension://") {
        tab.security_level = SecurityLevel::Internal;
        tab.security_note = "Página local de extensão instalada no Obstruct.".to_string();
        return;
    }

    if tab.is_tor || settings.hide_ip_via_tor {
        tab.security_level = SecurityLevel::Private;
        tab.security_note = if settings.hide_ip_via_tor {
            "IP Oculto via Tor: todo o tráfego roteado pelo proxy Tor/SOCKS5 (fail-closed)."
                .to_string()
        } else {
            "Janela privada Tor/SOCKS5: tráfego roteado pelo proxy local.".to_string()
        };
        return;
    }

    if tab.is_private {
        tab.security_level = SecurityLevel::Private;
        tab.security_note =
            "Aba privada: histórico e cookies isolados e descartados ao fechar.".to_string();
        return;
    }

    if tab.punycode_warning {
        tab.security_level = SecurityLevel::Warning;
        tab.security_note =
            "Atenção: domínio internacional (Punycode). Verifique se o endereço é legítimo."
                .to_string();
    } else if tab.url.starts_with("http://") {
        let host = security::extract_host(&tab.url).unwrap_or_default();
        if security::is_local_host(&host) {
            tab.security_level = SecurityLevel::Secure;
            tab.security_note = "Endereço local.".to_string();
        } else {
            tab.security_level = SecurityLevel::Warning;
            tab.security_note =
                "Conexão HTTP sem criptografia. Evite inserir senhas ou dados pessoais."
                    .to_string();
        }
    } else if tab.site_shield_paused || settings.shield_mode == ShieldMode::Off {
        tab.security_level = SecurityLevel::Warning;
        tab.security_note =
            "HTTPS ativo, mas os Escudos estão pausados neste site.".to_string();
    } else {
        tab.security_level = SecurityLevel::Secure;
        tab.security_note = if tab.upgraded_https {
            "Conexão atualizada para HTTPS seguro e protegida pelos Escudos Obstruct."
                .to_string()
        } else {
            "Conexão criptografada (HTTPS) e protegida pelos Escudos Obstruct.".to_string()
        };
    }
}

fn hash_u64(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h & 0x000F_FFFF_FFFF_FFFF
}

fn main() -> wry::Result<()> {
    if std::env::args().any(|a| a == "--mcp") {
        let mut attach_port: Option<u16> = None;
        let mut attach_token = String::new();
        let mut headless = true;
        let mut cdp_port: Option<u16> = None;
        let mut it = std::env::args().skip(1);
        while let Some(arg) = it.next() {
            if let Some(v) = arg.strip_prefix("--attach-port=") {
                attach_port = v.parse().ok();
            } else if let Some(v) = arg.strip_prefix("--attach-token=") {
                attach_token = v.to_string();
            } else if let Some(v) = arg.strip_prefix("--cdp-port=") {
                cdp_port = v.parse().ok();
            } else if arg == "--cdp-port" {
                cdp_port = it.next().and_then(|v| v.parse().ok());
            } else if arg == "--no-headless" {
                headless = false;
            }
        }
        let code = mcp::run_mcp_stdio_server(attach_port, attach_token, headless, cdp_port);
        std::process::exit(code);
    }

    let smoke_test = std::env::args().any(|a| a == "--smoke-test");
    let headless = std::env::args().any(|a| a == "--headless");
    let mut cdp_port_cli: Option<u16> = None;
    let mut agent_port_cli: Option<u16> = None;
    let mut agent_token_cli = String::new();
    let mut start_url_cli: Option<String> = None;
    let mut detached_url: Option<String> = None;
    let mut detached_private = false;
    let mut detached_tor = false;
    let mut detached_pos: Option<(i32, i32)> = None;
    {
        let mut it = std::env::args().skip(1);
        while let Some(arg) = it.next() {
            match arg.as_str() {
                "--detached-url" => detached_url = it.next(),
                "--private" => detached_private = true,
                "--tor" => detached_tor = true,
                "--smoke-test" | "--headless" => {}
                "--cdp-port" => {
                    cdp_port_cli = it.next().and_then(|v| v.parse().ok());
                }
                "--agent-port" => {
                    agent_port_cli = it.next().and_then(|v| v.parse().ok());
                }
                "--agent-token" => {
                    if let Some(v) = it.next() {
                        agent_token_cli = v;
                    }
                }
                "--pos" => {
                    if let Some(v) = it.next() {
                        if let Some((xs, ys)) = v.split_once(',') {
                            if let (Ok(x), Ok(y)) = (xs.parse::<i32>(), ys.parse::<i32>()) {
                                detached_pos = Some((x, y));
                            }
                        }
                    }
                }
                other => {
                    if let Some(v) = other.strip_prefix("--cdp-port=") {
                        cdp_port_cli = v.parse().ok();
                    } else if let Some(v) = other.strip_prefix("--agent-port=") {
                        agent_port_cli = v.parse().ok();
                    } else if let Some(v) = other.strip_prefix("--agent-token=") {
                        agent_token_cli = v.to_string();
                    } else if !other.starts_with('-') && start_url_cli.is_none() {
                        start_url_cli = Some(other.to_string());
                    }
                }
            }
        }
    }
    let is_detached = detached_url.is_some();

    if smoke_test {
        eprintln!("[smoke] start");
    }
    memory::enable_host_timer_efficiency();
    let store = PersistentStore::load();
    if smoke_test {
        eprintln!("[smoke] store_loaded");
    }
    let webview_dir = PersistentStore::webview_data_dir();

    if !is_detached && store.settings.clear_on_exit {
        #[cfg(target_os = "windows")]
        let web_profile = webview_dir.join("EBWebView").join("obstruct_web");
        #[cfg(not(target_os = "windows"))]
        let web_profile = webview_dir.clone();
        let _ = std::fs::remove_dir_all(web_profile);
    }

    let event_loop = EventLoopBuilder::<BrowserEvent>::with_user_event().build();
    if smoke_test {
        eprintln!("[smoke] event_loop_built");
    }
    let proxy = event_loop.create_proxy();

    let (win_icon, task_icon) = icon::load_tao_icons();
    if smoke_test {
        eprintln!("[smoke] icons_loaded");
    }
    let tao_theme = if store.settings.theme == AppTheme::Dark {
        TaoTheme::Dark
    } else {
        TaoTheme::Light
    };

    let mut wb = WindowBuilder::new()
        .with_title("Obstruct")
        .with_decorations(false)
        .with_resizable(true)
        .with_visible(!headless)
        .with_inner_size(LogicalSize::new(1240, 820))
        .with_min_inner_size(LogicalSize::new(720, 520))
        .with_window_icon(win_icon)
        .with_theme(Some(tao_theme));
    if let Some((px, py)) = detached_pos {
        wb = wb.with_position(PhysicalPosition::new(px.max(0), py.max(0)));
    }
    #[cfg(target_os = "windows")]
    {
        wb = wb.with_taskbar_icon(task_icon);
    }
    #[cfg(not(target_os = "windows"))]
    let _ = task_icon;
    let window = wb.build(&event_loop).expect("Falha ao criar janela principal");
    if smoke_test {
        eprintln!("[smoke] window_built");
    }
    webview_ext::prepare_linux_memory_limits();

    #[cfg(target_os = "linux")]
    let gtk_fixed = {
        use gtk::prelude::*;
        let fixed = gtk::Fixed::new();
        if let Some(vbox) = window.default_vbox() {
            vbox.pack_start(&fixed, true, true, 0);
            fixed.show_all();
        }
        webview_ext::attach_gtk_shortcuts(window.gtk_window(), proxy.clone());
        fixed
    };

    let phys_size = window.inner_size();
    let chrome_phys_h = (BASE_CHROME_HEIGHT as f64 * window.scale_factor()).round() as u32;

    #[cfg(target_os = "linux")]
    let mut shell_ctx = WebContext::new(Some(PersistentStore::data_dir().join("ShellWebKit")));
    #[cfg(target_os = "windows")]
    let mut shell_ctx = WebContext::new(Some(webview_dir));
    #[cfg(target_os = "linux")]
    let web_ctx = WebContext::new(Some(webview_dir));

    let initial_wallpaper = PersistentStore::resolve_wallpaper_path(&store.settings);
    let wallpaper_path_shared = Arc::new(RwLock::new(initial_wallpaper));
    let extensions_shared = Arc::new(RwLock::new(store.extensions.clone()));
    let wp_chrome = wallpaper_path_shared.clone();
    let wp_internal = wallpaper_path_shared.clone();
    let ext_chrome = extensions_shared.clone();
    let ext_internal = extensions_shared.clone();

    let proxy_chrome_ipc = proxy.clone();
    let proxy_chrome_load = proxy.clone();
    let chrome_bounds = Rect {
        position: WryPhysicalPosition::new(0, 0).into(),
        size: WryPhysicalSize::new(phys_size.width.max(320), chrome_phys_h).into(),
    };

    let effective_cdp_port = cdp_port_cli.or_else(|| {
        if store.settings.cdp_enabled {
            Some(store.settings.cdp_port)
        } else {
            None
        }
    });

    #[cfg(target_os = "windows")]
    let chrome_webview = {
        let wry_theme = if store.settings.theme == AppTheme::Dark {
            WryTheme::Dark
        } else {
            WryTheme::Light
        };
        let mut browser_args = format!(
            "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection,msEdgeShopping,msEdgeFollowableWebsites,msEdgeCollections,msEdgeSidePane,msEdgeWorkspaces,msEdgeWallet,msEdgeAutofillEnableSaveCard,msEdgeMiniMenu,msEdgeReadingView,HardwareMediaKeyHandling,WebBluetooth,WebUSB,WebSerial,WebHID,WebXR,Payments,SharedStorageAPI,FencedFrames,InterestCohort,Floc,PrivacySandboxAdsAPIs,BrowsingTopics,Fledge,AttributionReportingCrossAppWeb,ProtectedAudiences,Reporting,NetworkErrorLogging,FirstPartySets,RelatedWebsiteSets,OptimizationHints,OptimizationHintsFetching,NavigationPredictor,SpeculativeServiceWorkerStartOnQueryInput,LoadingPredictor,NetworkTimeServiceQuerying,MediaRouter,SpareRendererForSitePerProcess,BackForwardCache,Prerender2,HeavyAdIntervention,AutofillServerCommunication,MetricsReporting,TranslateUI --enable-features=QuickIntensiveWakeUpThrottlingAfterLoading --disk-cache-size=67108864 --media-cache-size=33554432 --num-raster-threads=2 --disable-background-networking --disable-component-update --disable-client-side-phishing-detection --disable-sync --disable-breakpad --disable-domain-reliability --no-pings --renderer-process-limit=3 --js-flags=--max-old-space-size=224 --webrtc-ip-handling-policy={} --process-per-site",
            store.settings.webrtc_policy.flag_value()
        );
        if !store.settings.speech_recognition_local {
            browser_args.push_str(" --disable-speech-api --disable-speech-input");
        }
        if store.settings.caret_browsing {
            browser_args.push_str(" --enable-caret-browsing");
        }
        if let Some(cp) = effective_cdp_port {
            browser_args.push_str(&format!(
                " --remote-debugging-port={cp} --remote-allow-origins=*"
            ));
        }
        WebViewBuilder::new_with_web_context(&mut shell_ctx)
            .with_additional_browser_args(&browser_args)
            .with_browser_extensions_enabled(true)
            .with_theme(wry_theme)
            .with_scroll_bar_style(ScrollBarStyle::FluentOverlay)
            .with_profile_name("obstruct_shell")
            .with_https_scheme(true)
            .with_bounds(chrome_bounds)
            .with_custom_protocol("obstruct".to_string(), move |_id, req| {
                serve_obstruct_protocol(&req, &wp_chrome, &ext_chrome)
            })
            .with_navigation_handler(|uri| {
                uri.starts_with("https://obstruct.") || uri.starts_with("obstruct://")
            })
            .with_permission_handler(|kind| {
                if matches!(kind, PermissionKind::DisplayCapture | PermissionKind::Microphone) {
                    PermissionResponse::Allow
                } else {
                    PermissionResponse::Deny
                }
            })
            .with_ipc_handler(move |req| {
                let uri = req.uri().to_string();
                if uri.starts_with("https://obstruct.") || uri.starts_with("obstruct://") {
                    let _ = proxy_chrome_ipc.send_event(BrowserEvent::IpcChrome(req.into_body()));
                }
            })
            .with_on_page_load_handler(move |ev, _| {
                if matches!(ev, PageLoadEvent::Finished) {
                    let _ = proxy_chrome_load.send_event(BrowserEvent::ChromeLoaded);
                }
            })
            .with_url("obstruct://shell/chrome.html")
            .build_as_child(&window)?
    };

    #[cfg(target_os = "linux")]
    let chrome_webview = {
        let wv = WebViewBuilder::new_with_web_context(&mut shell_ctx)
            .with_bounds(chrome_bounds)
            .with_custom_protocol("obstruct".to_string(), move |_id, req| {
                serve_obstruct_protocol(&req, &wp_chrome, &ext_chrome)
            })
            .with_navigation_handler(|uri| {
                uri.starts_with("https://obstruct.") || uri.starts_with("obstruct://")
            })
            .with_ipc_handler(move |req| {
                let uri = req.uri().to_string();
                if uri.starts_with("https://obstruct.") || uri.starts_with("obstruct://") {
                    let _ = proxy_chrome_ipc.send_event(BrowserEvent::IpcChrome(req.into_body()));
                }
            })
            .with_on_page_load_handler(move |ev, _| {
                if matches!(ev, PageLoadEvent::Finished) {
                    let _ = proxy_chrome_load.send_event(BrowserEvent::ChromeLoaded);
                }
            })
            .with_url("obstruct://shell/chrome.html")
            .build_gtk(&gtk_fixed)?;
        webview_ext::sync_gtk_fixed_bounds(&gtk_fixed, &wv, chrome_bounds);
        wv
    };

    webview_ext::configure_shell_webview(&chrome_webview, proxy.clone());
    webview_ext::optimize_linux_web_context(&chrome_webview, true);
    #[cfg(target_os = "windows")]
    let shared_env = chrome_webview.environment();

    let proxy_int_ipc = proxy.clone();
    let proxy_int_load = proxy.clone();
    let internal_bounds = Rect {
        position: WryPhysicalPosition::new(0, chrome_phys_h as i32).into(),
        size: WryPhysicalSize::new(
            phys_size.width.max(320),
            phys_size.height.saturating_sub(chrome_phys_h).max(120),
        )
        .into(),
    };

    #[cfg(target_os = "windows")]
    let internal_webview = {
        let wry_theme = if store.settings.theme == AppTheme::Dark {
            WryTheme::Dark
        } else {
            WryTheme::Light
        };
        WebViewBuilder::new()
            .with_environment(shared_env.clone())
            .with_theme(wry_theme)
            .with_scroll_bar_style(ScrollBarStyle::FluentOverlay)
            .with_profile_name("obstruct_shell")
            .with_https_scheme(true)
            .with_bounds(internal_bounds)
            .with_custom_protocol("obstruct".to_string(), move |_id, req| {
                serve_obstruct_protocol(&req, &wp_internal, &ext_internal)
            })
            .with_navigation_handler(|uri| {
                uri.starts_with("https://obstruct.") || uri.starts_with("obstruct://")
            })
            .with_ipc_handler(move |req| {
                let uri = req.uri().to_string();
                if uri.starts_with("https://obstruct.") || uri.starts_with("obstruct://") {
                    let _ = proxy_int_ipc.send_event(BrowserEvent::IpcInternal(req.into_body()));
                }
            })
            .with_on_page_load_handler(move |ev, _| {
                if matches!(ev, PageLoadEvent::Finished) {
                    let _ = proxy_int_load.send_event(BrowserEvent::InternalLoaded);
                }
            })
            .with_url("obstruct://shell/internal.html")
            .build_as_child(&window)?
    };

    #[cfg(target_os = "linux")]
    let internal_webview = {
        let _ = (&wp_internal, &ext_internal);
        let wv = WebViewBuilder::new_with_web_context(&mut shell_ctx)
            .with_bounds(internal_bounds)
            .with_navigation_handler(|uri| {
                uri.starts_with("https://obstruct.") || uri.starts_with("obstruct://")
            })
            .with_ipc_handler(move |req| {
                let uri = req.uri().to_string();
                if uri.starts_with("https://obstruct.") || uri.starts_with("obstruct://") {
                    let _ = proxy_int_ipc.send_event(BrowserEvent::IpcInternal(req.into_body()));
                }
            })
            .with_on_page_load_handler(move |ev, _| {
                if matches!(ev, PageLoadEvent::Finished) {
                    let _ = proxy_int_load.send_event(BrowserEvent::InternalLoaded);
                }
            })
            .with_url("obstruct://shell/internal.html")
            .build_gtk(&gtk_fixed)?;
        webview_ext::sync_gtk_fixed_bounds(&gtk_fixed, &wv, internal_bounds);
        wv
    };

    webview_ext::configure_shell_webview(&internal_webview, proxy.clone());
    webview_ext::attach_content_focus_listener(&internal_webview, proxy.clone());
    if smoke_test {
        eprintln!("[smoke] shell_webviews_built");
    }

    let shield_policy = Arc::new(RwLock::new(ShieldPolicy::default()));
    let nav_policy = Arc::new(RwLock::new(NavPolicy::default()));
    let perm_policy = Arc::new(RwLock::new(PermPolicy::default()));
    let dl_policy = Arc::new(RwLock::new(DownloadPolicy::default()));
    let popup_policy = Arc::new(RwLock::new(PopupPolicy::default()));

    let initial_tab = TabRuntime::new(1, "obstruct://newtab", false, false, 0);
    let ram_mb = memory::measure_browser_tree_ram_mb();
    let total_ram_mb = memory::measure_total_system_ram_mb();
    #[cfg(target_os = "windows")]
    let initial_clip_seq = unsafe { GetClipboardSequenceNumber() };

    let mut initial_downloads = store.downloads.clone();
    state::sync_downloads_disk_state(&mut initial_downloads);

    let (agent_replies, agent_bridge_port, agent_bridge_token) = if let Some(req_port) = agent_port_cli
        .or_else(|| if store.settings.mcp_bridge_enabled { Some(store.settings.mcp_bridge_port) } else { None })
    {
        let tok = if agent_token_cli.is_empty() {
            mcp::generate_ephemeral_token()
        } else {
            agent_token_cli
        };
        match mcp::start_agent_bridge(req_port, tok.clone(), proxy.clone()) {
            Ok(h) => (Some(h.replies), Some(h.port), h.token),
            Err(_) => (None, None, String::new()),
        }
    } else {
        (None, None, String::new())
    };

    let mut app = BrowserApp {
        window,
        #[cfg(target_os = "windows")]
        shared_env,
        #[cfg(target_os = "windows")]
        tor_env: None,
        #[cfg(target_os = "windows")]
        tor_env_addr: None,
        #[cfg(target_os = "linux")]
        gtk_fixed,
        #[cfg(target_os = "linux")]
        shell_ctx,
        #[cfg(target_os = "linux")]
        web_ctx,
        tor_guard: TorProcessGuard::new(),
        tor_install: TorInstallState::default(),
        pending_tor_url: None,
        chrome_webview,
        internal_webview,
        popover_webview: None,
        ext_popup_webview: None,
        left_panel_webview: None,
        right_panel_webview: None,
        proxy: proxy.clone(),
        start_instant: Instant::now(),
        store,
        wallpaper_path_shared,
        extensions_shared,
        home_wallpaper_rev: 1,
        preferred_settings_tab: None,
        sidebar_hovered: false,
        should_exit: false,
        tick_count: 0,
        tabs: vec![initial_tab],
        closed_tabs: VecDeque::new(),
        active_tab_id: 1,
        next_tab_id: 1,
        next_prompt_id: 0,
        drawer_open: false,
        popover_kind: PopoverKind::None,
        popover_ready: false,
        omni_popup_items: Vec::new(),
        omni_popup_sel: -1,
        omni_popup_rect: (120, 420),
        permission_prompt: None,
        popup_prompt: None,
        download_prompt: None,
        notice_banner: None,
        notice_ticks: 0,
        downloads: initial_downloads,
        has_recent_download: false,
        tor_status: String::new(),
        #[cfg(target_os = "windows")]
        last_clipboard_seq: initial_clip_seq,
        web_extensions_synced: false,
        loaded_profile_ext_ids: HashSet::new(),
        pending_ext_open: None,
        ext_install_busy: false,
        ext_install_msg: String::new(),
        ram_mb,
        total_ram_mb,
        chrome_ready: false,
        internal_ready: false,
        smoke_test,
        is_headless: headless,
        is_minimized: false,
        web_fullscreen: false,
        ui_dirty: false,
        last_ui_push: Instant::now(),
        last_chrome_hash: 0,
        last_panel_hash: 0,
        last_internal_hash: 0,
        last_popover_hash: 0,
        speed_test: SpeedTestState::default(),
        update_state: UpdateState::default(),
        cdp_active_port: effective_cdp_port,
        recording_active: false,
        recording_path: None,
        recording_file: None,
        agent_replies,
        agent_bridge_port,
        agent_bridge_token,
        agent_wait_navs: Vec::new(),
        shield_policy,
        nav_policy,
        perm_policy,
        dl_policy,
        popup_policy,
    };

    app.sync_policies();
    app.apply_theme_and_recall_to_window();
    if let Some(d_url) = detached_url {
        if let Some(t) = app.tab_mut(1) {
            t.is_private = detached_private || detached_tor;
            t.is_tor = detached_tor;
        }
        if !d_url.is_empty() && d_url != "obstruct://newtab" {
            app.navigate_tab(1, &d_url);
        } else {
            app.show_active_surface();
            app.push_ui_state();
        }
    } else if let Some(start_u) = start_url_cli {
        app.navigate_tab(1, &start_u);
    } else {
        app.show_active_surface();
        app.push_ui_state();
    }

    let mut smoke_tested_tab = false;
    if smoke_test {
        eprintln!("[smoke] entering_event_loop");
    }

    let tick_proxy = proxy;
    std::thread::spawn(move || {
        let mut secs: u64 = 0;
        loop {
            let interval = if smoke_test { 1 } else { 10 };
            std::thread::sleep(Duration::from_secs(interval));
            secs += interval;
            if tick_proxy.send_event(BrowserEvent::Tick).is_err() {
                break;
            }
            if smoke_test && secs >= 18 {
                eprintln!("[smoke] main_loop_unresponsive elapsed={secs}s");
                std::process::exit(2);
            }
        }
    });

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::WindowEvent {
                event: WindowEvent::Resized(_),
                ..
            } => {
                let minimized = app.window.is_minimized();
                if minimized != app.is_minimized {
                    app.is_minimized = minimized;
                    memory::set_tree_eco_qos(minimized);
                    if minimized {
                        memory::trim_tree_working_sets();
                    }
                }
                if !minimized {
                    app.relayout();
                }
            }
            Event::WindowEvent {
                event: WindowEvent::ScaleFactorChanged { .. },
                ..
            } => {
                app.relayout();
            }
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                if !is_detached && app.store.settings.clear_on_exit {
                    app.clear_browsing_data(true, true, true, false);
                } else {
                    app.store.save();
                }
                app.tor_guard.kill();
                *control_flow = ControlFlow::Exit;
            }
            Event::UserEvent(browser_event) => {
                app.handle_event(browser_event);
                if app.should_exit {
                    if !is_detached && app.store.settings.clear_on_exit {
                        app.clear_browsing_data(true, true, true, false);
                    } else {
                        app.store.save();
                    }
                    app.tor_guard.kill();
                    *control_flow = ControlFlow::Exit;
                    return;
                }
                if smoke_test {
                    if app.chrome_ready && app.internal_ready && !smoke_tested_tab {
                        smoke_tested_tab = true;
                        eprintln!("[smoke] creating_bg_tab");
                        let bg_id = app.new_tab("about:blank", false, false, false);
                        eprintln!("[smoke] hibernating_bg_tab");
                        app.hibernate_tab(bg_id);
                        app.ram_mb = memory::measure_browser_tree_ram_mb();
                        println!(
                            "SMOKE_OK app=Obstruct chrome_ready={} internal_ready={} ram_mb={} tabs={} hibernated={}",
                            app.chrome_ready,
                            app.internal_ready,
                            app.ram_mb,
                            app.tabs.len(),
                            app.tabs.iter().filter(|t| t.is_hibernated).count()
                        );
                        let _ = std::io::Write::flush(&mut std::io::stdout());
                        app.tor_guard.kill();
                        *control_flow = ControlFlow::Exit;
                    } else if app.start_instant.elapsed() > Duration::from_secs(12) {
                        eprintln!(
                            "SMOKE_TIMEOUT chrome_ready={} internal_ready={}",
                            app.chrome_ready, app.internal_ready
                        );
                        std::process::exit(1);
                    }
                }
            }
            _ => {}
        }
    });
}
