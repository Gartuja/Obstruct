use crate::security::{
    CookiePolicy, HistoryRetention, SearchEngine, SecurityLevel, ShieldMode, WebRtcPolicy,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppTheme {
    Dark,
    Light,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TabWidthMode {
    Small,
    Normal,
    Large,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TabHoverMode {
    Card,
    Tooltip,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SidebarMode {
    Always,
    Hover,
    Never,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SidebarPosition {
    Right,
    Left,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    // Escudos (Prints 5 & 6)
    pub shield_mode: ShieldMode,
    pub show_blocked_count_badge: bool,
    pub block_scripts: bool,
    pub block_fingerprinting: bool,
    pub cookie_policy: CookiePolicy,
    pub forget_site_on_close: bool,
    pub filter_br: bool,
    pub filter_cmp: bool,
    pub filter_malware: bool,
    pub custom_blocked_domains: Vec<String>,
    pub allow_fb_embeds: bool,
    pub allow_x_embeds: bool,
    pub allow_linkedin_embeds: bool,

    // Privacidade e Segurança (Prints 2, 3, 4)
    pub https_only: bool,
    pub strip_tracking_params: bool,
    pub de_amp: bool,
    pub unwrap_tracking_redirects: bool,
    pub block_lang_fingerprint: bool,
    pub block_microsoft_recall: bool,
    pub send_dnt: bool,
    pub block_popups: bool,
    pub block_invasive_permissions: bool,
    pub speech_recognition_local: bool,
    pub google_push_services: bool,
    pub webrtc_policy: WebRtcPolicy,
    #[serde(default = "default_true")]
    pub block_webrtc_js: bool,
    #[serde(default = "default_true")]
    pub strict_referrer: bool,
    #[serde(default)]
    pub hide_ip_via_tor: bool,
    pub history_retention: HistoryRetention,
    pub clear_on_exit: bool,

    // Janelas Tor / Proxy SOCKS5 (Print 3)
    pub tor_enabled: bool,
    pub tor_only_onion: bool,
    pub tor_proxy_addr: String,

    // Coleta de Dados — Zero Telemetria (Print 4)
    pub zero_telemetry_p3a_off: bool,
    pub block_diagnostic_reports: bool,
    pub block_sponsored_ads: bool,

    // Acessibilidade (Print 7)
    pub focus_highlight: bool,
    pub caret_browsing: bool,
    pub swipe_navigation: bool,
    pub copy_confirmation: bool,

    // Preenchimento Automático e Senhas (Print 8)
    pub autofill_enabled: bool,
    pub autofill_in_private: bool,
    pub email_aliases: Vec<String>,

    // Downloads (Print 9)
    pub download_dir: String,
    pub ask_where_to_save: bool,
    pub show_downloads_on_complete: bool,

    // Idiomas Preferidos (Print 10)
    pub preferred_languages: Vec<String>,

    // Otimização e Aparência
    pub hibernate_minutes: u64,
    pub max_awake_tabs: usize,
    pub search_engine: SearchEngine,
    pub theme: AppTheme,
    pub total_trackers_blocked: u64,
    pub home_wallpaper_path: Option<String>,
    pub show_home_clock: bool,

    // Aparência e Customização — Guias e Barra Lateral
    pub vertical_tabs: bool,
    pub disable_tab_mute: bool,
    pub always_hide_tab_close: bool,
    pub middle_click_close_tab: bool,
    pub scrollable_tab_strip: bool,
    pub tab_min_width: TabWidthMode,
    pub show_tab_scroll_buttons: bool,
    pub tab_hover_mode: TabHoverMode,
    pub show_tab_memory_on_hover: bool,
    pub dim_inactive_tabs: bool,
    pub sidebar_mode: SidebarMode,
    pub sidebar_position: SidebarPosition,
    pub extensions_allow_incognito: bool,

    // Automação IA / MCP / CDP (Puppeteer & Playwright)
    #[serde(default)]
    pub cdp_enabled: bool,
    #[serde(default = "default_cdp_port")]
    pub cdp_port: u16,
    #[serde(default)]
    pub mcp_bridge_enabled: bool,
    #[serde(default = "default_mcp_port")]
    pub mcp_bridge_port: u16,
}

fn default_cdp_port() -> u16 {
    9222
}

fn default_mcp_port() -> u16 {
    19222
}

impl Default for Settings {
    fn default() -> Self {
        let dl_dir = dirs::download_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .to_string_lossy()
            .to_string();
        Self {
            shield_mode: ShieldMode::Aggressive,
            show_blocked_count_badge: true,
            block_scripts: false,
            block_fingerprinting: true,
            cookie_policy: CookiePolicy::BlockThirdParty,
            forget_site_on_close: false,
            filter_br: true,
            filter_cmp: true,
            filter_malware: true,
            custom_blocked_domains: Vec::new(),
            allow_fb_embeds: false,
            allow_x_embeds: false,
            allow_linkedin_embeds: false,

            https_only: true,
            strip_tracking_params: true,
            de_amp: true,
            unwrap_tracking_redirects: true,
            block_lang_fingerprint: false,
            block_microsoft_recall: false,
            send_dnt: true,
            block_popups: true,
            block_invasive_permissions: true,
            speech_recognition_local: false,
            google_push_services: false,
            webrtc_policy: WebRtcPolicy::DisableNonProxiedUdp,
            block_webrtc_js: true,
            strict_referrer: true,
            hide_ip_via_tor: false,
            history_retention: HistoryRetention::ThreeMonths,
            clear_on_exit: false,

            tor_enabled: false,
            tor_only_onion: true,
            tor_proxy_addr: "127.0.0.1:9050".to_string(),

            zero_telemetry_p3a_off: true,
            block_diagnostic_reports: true,
            block_sponsored_ads: true,

            focus_highlight: false,
            caret_browsing: false,
            swipe_navigation: true,
            copy_confirmation: true,

            autofill_enabled: false,
            autofill_in_private: false,
            email_aliases: Vec::new(),

            download_dir: dl_dir,
            ask_where_to_save: false,
            show_downloads_on_complete: true,

            preferred_languages: vec![
                "pt-BR".to_string(),
                "en-US".to_string(),
            ],

            hibernate_minutes: 3,
            max_awake_tabs: 4,
            search_engine: SearchEngine::DuckDuckGo,
            theme: AppTheme::Dark,
            total_trackers_blocked: 0,
            home_wallpaper_path: None,
            show_home_clock: true,

            vertical_tabs: false,
            disable_tab_mute: false,
            always_hide_tab_close: false,
            middle_click_close_tab: true,
            scrollable_tab_strip: false,
            tab_min_width: TabWidthMode::Normal,
            show_tab_scroll_buttons: false,
            tab_hover_mode: TabHoverMode::Card,
            show_tab_memory_on_hover: true,
            dim_inactive_tabs: true,
            sidebar_mode: SidebarMode::Never,
            sidebar_position: SidebarPosition::Right,
            extensions_allow_incognito: false,
            cdp_enabled: false,
            cdp_port: 9222,
            mcp_bridge_enabled: false,
            mcp_bridge_port: 19222,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bookmark {
    pub id: u64,
    pub title: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub title: String,
    pub url: String,
    pub timestamp: String,
    #[serde(default)]
    pub epoch_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadEntry {
    pub id: u64,
    pub filename: String,
    pub url: String,
    pub path: String,
    pub status: String,
    pub is_dangerous: bool,
    #[serde(default)]
    pub bytes: u64,
    #[serde(default)]
    pub timestamp: String,
    #[serde(default)]
    pub epoch_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClosedTabEntry {
    pub title: String,
    pub url: String,
    pub timestamp: String,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtensionRecord {
    pub id: String,
    #[serde(default)]
    pub runtime_id: String,
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub path: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub allow_incognito: bool,
    #[serde(default)]
    pub popup_path: Option<String>,
    #[serde(default)]
    pub options_path: Option<String>,
    #[serde(default)]
    pub icon_path: Option<String>,
    #[serde(default)]
    pub manifest_version: u8,
    #[serde(default)]
    pub permissions_summary: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct PersistentStore {
    #[serde(default)]
    pub schema_version: u32,
    pub settings: Settings,
    pub bookmarks: Vec<Bookmark>,
    pub history: Vec<HistoryEntry>,
    pub search_history: Vec<String>,
    pub downloads: Vec<DownloadEntry>,
    pub extensions: Vec<ExtensionRecord>,
}

impl PersistentStore {
    pub fn data_dir() -> PathBuf {
        let portable_arg = std::env::args().any(|a| a == "--portable");
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                if portable_arg
                    || dir.join("portable.flag").exists()
                    || dir.join("portable.txt").exists()
                {
                    return dir.join("Data");
                }
            }
        }
        let base = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."));
        base.join("Obstruct")
    }

    pub fn webview_data_dir() -> PathBuf {
        Self::data_dir().join(if cfg!(target_os = "windows") {
            "WebView2"
        } else {
            "WebKit"
        })
    }

    pub fn store_path() -> PathBuf {
        Self::data_dir().join("profile.json")
    }

    pub fn resolve_wallpaper_path(settings: &Settings) -> Option<PathBuf> {
        let rel = settings.home_wallpaper_path.as_deref()?;
        let candidate = PathBuf::from(rel);
        let full = if candidate.is_absolute() {
            candidate
        } else {
            Self::data_dir().join(candidate)
        };
        if full.is_file() { Some(full) } else { None }
    }

    pub fn load() -> Self {
        let path = Self::store_path();
        if let Ok(raw) = fs::read_to_string(&path) {
            if let Ok(mut store) = serde_json::from_str::<PersistentStore>(&raw) {
                if store.schema_version < 2 {
                    // Align navigator/worker language consistency by default so Cloudflare challenges pass smoothly
                    store.settings.block_lang_fingerprint = false;
                    store.schema_version = 2;
                    store.save();
                }
                store.prune_history();
                sync_downloads_disk_state(&mut store.downloads);
                return store;
            }
        }
        Self {
            schema_version: 2,
            settings: Settings::default(),
            bookmarks: vec![
                Bookmark {
                    id: 1,
                    title: "DuckDuckGo".to_string(),
                    url: "https://duckduckgo.com/".to_string(),
                },
                Bookmark {
                    id: 2,
                    title: "Wikipedia".to_string(),
                    url: "https://pt.wikipedia.org/".to_string(),
                },
                Bookmark {
                    id: 3,
                    title: "GitHub".to_string(),
                    url: "https://github.com/".to_string(),
                },
                Bookmark {
                    id: 4,
                    title: "Proton".to_string(),
                    url: "https://proton.me/".to_string(),
                },
            ],
            history: Vec::new(),
            search_history: Vec::new(),
            downloads: Vec::new(),
            extensions: Vec::new(),
        }
    }

    pub fn save(&self) {
        let dir = Self::data_dir();
        let _ = fs::create_dir_all(&dir);
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = fs::write(Self::store_path(), json);
        }
    }

    pub fn prune_history(&mut self) {
        let now = unix_now_secs();
        match self.settings.history_retention {
            HistoryRetention::Never => self.history.clear(),
            HistoryRetention::Days7 => {
                let cutoff = now.saturating_sub(7 * 86_400);
                self.history.retain(|h| h.epoch_secs == 0 || h.epoch_secs >= cutoff);
            }
            HistoryRetention::Days30 => {
                let cutoff = now.saturating_sub(30 * 86_400);
                self.history.retain(|h| h.epoch_secs == 0 || h.epoch_secs >= cutoff);
            }
            HistoryRetention::ThreeMonths => {
                let cutoff = now.saturating_sub(90 * 86_400);
                self.history.retain(|h| h.epoch_secs == 0 || h.epoch_secs >= cutoff);
            }
            HistoryRetention::Always => {}
        }
    }

    pub fn add_history(&mut self, title: &str, url: &str) {
        if self.settings.history_retention == HistoryRetention::Never {
            return;
        }
        if url.starts_with("obstruct://") || url.is_empty() || url == "about:blank" {
            return;
        }
        if let Some(first) = self.history.first() {
            if first.url == url && first.title == title {
                return;
            }
        }
        let timestamp = format_local_time();
        self.history.insert(
            0,
            HistoryEntry {
                title: if title.trim().is_empty() {
                    url.to_string()
                } else {
                    title.to_string()
                },
                url: url.to_string(),
                timestamp,
                epoch_secs: unix_now_secs(),
            },
        );
        self.prune_history();
        if self.history.len() > 400 {
            self.history.truncate(400);
        }
        self.save();
    }

    pub fn push_search_query(&mut self, query: &str) -> bool {
        if self.settings.history_retention == HistoryRetention::Never {
            return false;
        }
        let clean = query.trim();
        if clean.is_empty() || clean.len() > 200 {
            return false;
        }
        self.search_history
            .retain(|q| !q.eq_ignore_ascii_case(clean));
        self.search_history.insert(0, clean.to_string());
        if self.search_history.len() > 30 {
            self.search_history.truncate(30);
        }
        true
    }

    pub fn add_search_history(&mut self, query: &str) {
        if self.push_search_query(query) {
            self.save();
        }
    }

    pub fn remove_search_history(&mut self, query: &str) {
        let before = self.search_history.len();
        self.search_history.retain(|q| q != query);
        if self.search_history.len() != before {
            self.save();
        }
    }

    pub fn remove_history_items(&mut self, items: &[(String, String, u64)]) -> usize {
        if items.is_empty() {
            return 0;
        }
        let before = self.history.len();
        self.history.retain(|h| {
            !items.iter().any(|(u, ts, ep)| {
                h.url == *u && (h.epoch_secs == *ep || h.timestamp == *ts)
            })
        });
        let removed = before.saturating_sub(self.history.len());
        if removed > 0 {
            self.save();
        }
        removed
    }
}

pub fn sync_downloads_disk_state(list: &mut [DownloadEntry]) {
    for d in list.iter_mut() {
        d.id &= 0x000F_FFFF_FFFF_FFFF;
        if d.status == "Concluído" && !d.path.is_empty() && !std::path::Path::new(&d.path).exists() {
            d.status = "Excluído".to_string();
        }
        if d.bytes == 0 && d.status == "Concluído" && !d.path.is_empty() {
            if let Ok(meta) = std::fs::metadata(&d.path) {
                d.bytes = meta.len();
            }
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BlockedPageData {
    pub target_url: String,
    pub reason_code: String,
    pub title: String,
    pub detail: String,
    pub allow_override: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PermissionPrompt {
    pub id: u64,
    pub tab_id: u64,
    pub host: String,
    pub kind_label: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PopupPrompt {
    pub tab_id: u64,
    pub url: String,
    pub host: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DownloadPrompt {
    pub id: u64,
    pub tab_id: u64,
    pub filename: String,
    pub host: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TabSnapshot {
    pub id: u64,
    pub title: String,
    pub url: String,
    pub favicon: Option<String>,
    pub is_private: bool,
    pub is_tor: bool,
    pub is_loading: bool,
    pub is_hibernated: bool,
    pub can_go_back: bool,
    pub can_go_forward: bool,
    pub blocked_count: u64,
    pub blocked_domains: Vec<String>,
    pub security_level: SecurityLevel,
    pub security_note: String,
    pub punycode_warning: bool,
    pub upgraded_https: bool,
    pub site_shield_paused: bool,
    pub site_block_scripts: bool,
    pub site_forget_on_close: bool,
    pub is_bookmarked: bool,
    pub is_playing_audio: bool,
    pub is_muted: bool,
    pub approx_ram_mb: u64,
}

pub struct TabRuntime {
    pub id: u64,
    pub title: String,
    pub url: String,
    pub favicon: Option<String>,
    pub is_private: bool,
    pub is_tor: bool,
    pub is_loading: bool,
    pub is_hibernated: bool,
    pub is_playing_audio: bool,
    pub is_muted: bool,
    pub can_go_back: bool,
    pub can_go_forward: bool,
    pub wv_can_go_back: bool,
    pub wv_can_go_forward: bool,
    pub internal_back: Vec<String>,
    pub internal_forward: Vec<String>,
    pub tucked_webview_url: Option<String>,
    pub blocked_count: u64,
    pub blocked_domains: VecDeque<String>,
    pub blocked_domain_set: HashSet<String>,
    pub security_level: SecurityLevel,
    pub security_note: String,
    pub punycode_warning: bool,
    pub upgraded_https: bool,
    pub site_shield_paused: bool,
    pub site_block_scripts: bool,
    pub site_forget_on_close: bool,
    pub last_host: Option<String>,
    pub last_active_secs: u64,
    pub pending_warning: Option<BlockedPageData>,
    pub webview: Option<wry::WebView>,
}

impl TabRuntime {
    pub fn new(id: u64, url: &str, is_private: bool, is_tor: bool, now_secs: u64) -> Self {
        let is_internal = url.starts_with("obstruct://");
        let title = internal_page_title(url).unwrap_or("Carregando...").to_string();
        Self {
            id,
            title,
            url: url.to_string(),
            favicon: None,
            is_private: is_private || is_tor,
            is_tor,
            is_loading: !is_internal,
            is_hibernated: false,
            is_playing_audio: false,
            is_muted: false,
            can_go_back: false,
            can_go_forward: false,
            wv_can_go_back: false,
            wv_can_go_forward: false,
            internal_back: Vec::new(),
            internal_forward: Vec::new(),
            tucked_webview_url: None,
            blocked_count: 0,
            blocked_domains: VecDeque::new(),
            blocked_domain_set: HashSet::new(),
            security_level: if is_tor || is_private {
                SecurityLevel::Private
            } else if is_internal {
                SecurityLevel::Internal
            } else {
                SecurityLevel::Secure
            },
            security_note: if is_tor {
                "Janela privada com roteamento SOCKS5/Tor ativo.".to_string()
            } else if is_private {
                "Sessão privada sem histórico nem rastros locais.".to_string()
            } else if is_internal {
                "Página interna protegida do Obstruct.".to_string()
            } else {
                "Conexão protegida.".to_string()
            },
            punycode_warning: false,
            upgraded_https: false,
            site_shield_paused: false,
            site_block_scripts: false,
            site_forget_on_close: false,
            last_host: None,
            last_active_secs: now_secs,
            pending_warning: None,
            webview: None,
        }
    }

    pub fn record_blocked(&mut self, domain: String) {
        self.blocked_count += 1;
        if !self.blocked_domain_set.contains(&domain) {
            if self.blocked_domains.len() >= 20 {
                if let Some(old) = self.blocked_domains.pop_back() {
                    self.blocked_domain_set.remove(&old);
                }
            }
            self.blocked_domain_set.insert(domain.clone());
            self.blocked_domains.push_front(domain);
        }
    }

    pub fn sync_nav_flags(&mut self) {
        let is_internal = self.url.starts_with("obstruct://");
        if is_internal {
            self.can_go_back = !self.internal_back.is_empty();
            self.can_go_forward = !self.internal_forward.is_empty();
        } else {
            self.can_go_back = self.wv_can_go_back || !self.internal_back.is_empty();
            self.can_go_forward = self.wv_can_go_forward || !self.internal_forward.is_empty();
        }
    }

    pub fn snapshot(
        &self,
        bookmarks: &[Bookmark],
        global_block_scripts: bool,
        global_forget: bool,
        approx_ram_mb: u64,
    ) -> TabSnapshot {
        let is_bookmarked = !self.url.starts_with("obstruct://")
            && bookmarks.iter().any(|b| b.url == self.url);
        TabSnapshot {
            id: self.id,
            title: self.title.clone(),
            url: self.url.clone(),
            favicon: self.favicon.clone(),
            is_private: self.is_private,
            is_tor: self.is_tor,
            is_loading: self.is_loading,
            is_hibernated: self.is_hibernated,
            can_go_back: self.can_go_back,
            can_go_forward: self.can_go_forward,
            blocked_count: self.blocked_count,
            blocked_domains: self.blocked_domains.iter().cloned().collect(),
            security_level: self.security_level.clone(),
            security_note: self.security_note.clone(),
            punycode_warning: self.punycode_warning,
            upgraded_https: self.upgraded_https,
            site_shield_paused: self.site_shield_paused,
            site_block_scripts: self.site_block_scripts || global_block_scripts,
            site_forget_on_close: self.site_forget_on_close || global_forget,
            is_bookmarked,
            is_playing_audio: self.is_playing_audio,
            is_muted: self.is_muted,
            approx_ram_mb,
        }
    }
}

pub fn internal_page_title(url: &str) -> Option<&'static str> {
    match url {
        "obstruct://newtab" => Some("Página Inicial"),
        "obstruct://speedtest" => Some("Teste de Velocidade"),
        "obstruct://settings" => Some("Configurações"),
        "obstruct://bookmarks" => Some("Favoritos"),
        "obstruct://downloads" => Some("Downloads"),
        "obstruct://history" => Some("Histórico"),
        "obstruct://blocked" => Some("Aviso de Segurança"),
        _ => None,
    }
}

pub fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(target_os = "windows")]
pub fn format_local_time() -> String {
    unsafe {
        let st = windows::Win32::System::SystemInformation::GetLocalTime();
        format!(
            "{:02}/{:02}/{:04} {:02}:{:02}",
            st.wDay, st.wMonth, st.wYear, st.wHour, st.wMinute
        )
    }
}

#[cfg(not(target_os = "windows"))]
pub fn format_local_time() -> String {
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm = std::mem::zeroed::<libc::tm>();
        if !libc::localtime_r(&now, &mut tm).is_null() {
            return format!(
                "{:02}/{:02}/{:04} {:02}:{:02}",
                tm.tm_mday,
                tm.tm_mon + 1,
                tm.tm_year + 1900,
                tm.tm_hour,
                tm.tm_min
            );
        }
    }
    "01/01/1970 00:00".to_string()
}

#[cfg(test)]
mod tests {
    use super::{DownloadEntry, PersistentStore, TabRuntime, sync_downloads_disk_state};

    #[test]
    fn sync_nav_flags_combines_internal_and_webview_stacks() {
        let mut tab = TabRuntime::new(1, "obstruct://newtab", false, false, 0);
        assert!(!tab.can_go_back);
        assert!(!tab.can_go_forward);

        // Moving to a web page after internal page keeps internal back active
        tab.internal_back.push("obstruct://newtab".to_string());
        tab.url = "https://www.youtube.com/watch?v=abc".to_string();
        tab.wv_can_go_back = false;
        tab.sync_nav_flags();
        assert!(tab.can_go_back);
        assert!(!tab.can_go_forward);

        // Navigating to internal page pushes prior URL and preserves back/forward flags
        tab.internal_back.push(tab.url.clone());
        tab.url = "obstruct://settings".to_string();
        tab.wv_can_go_forward = true;
        tab.sync_nav_flags();
        assert!(tab.can_go_back);
        assert!(!tab.can_go_forward);

        tab.internal_forward.push("https://www.youtube.com/watch?v=abc".to_string());
        tab.sync_nav_flags();
        assert!(tab.can_go_forward);
    }

    #[test]
    fn search_history_deduplicates_and_caps() {
        let mut store = PersistentStore::default();
        assert!(store.push_search_query("rust browser"));
        assert!(store.push_search_query("linux download"));
        assert!(store.push_search_query("RUST BROWSER"));
        assert_eq!(store.search_history, vec!["RUST BROWSER", "linux download"]);
        assert!(!store.push_search_query("   "));
    }

    #[test]
    fn marks_missing_completed_downloads_deleted() {
        let mut list = vec![DownloadEntry {
            id: 1,
            filename: "gone.zip".to_string(),
            url: "https://example.org/gone.zip".to_string(),
            path: "C:\\nonexistent\\gone_obstruct_test_12345.zip".to_string(),
            status: "Concluído".to_string(),
            is_dangerous: false,
            bytes: 1200,
            timestamp: "07/12/2026 17:00".to_string(),
            epoch_secs: 100,
        }];
        sync_downloads_disk_state(&mut list);
        assert_eq!(list[0].status, "Excluído");
        assert!(list[0].id <= 0x000F_FFFF_FFFF_FFFF);
    }
}
