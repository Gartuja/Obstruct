use crate::security::{self, CookiePolicy, ShieldMode};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};
use tao::event_loop::EventLoopProxy;

#[derive(Debug, Clone)]
pub struct ShieldPolicy {
    pub shield_mode: ShieldMode,
    pub block_scripts: bool,
    pub block_fingerprinting: bool,
    pub block_lang_fingerprint: bool,
    pub send_dnt: bool,
    pub cookie_policy: CookiePolicy,
    pub filter_br: bool,
    pub filter_cmp: bool,
    pub filter_malware: bool,
    pub allow_fb_embeds: bool,
    pub allow_x_embeds: bool,
    pub allow_linkedin_embeds: bool,
    pub custom_blocked_domains: Vec<String>,
    pub preferred_languages: Vec<String>,
    pub focus_highlight: bool,
    pub caret_browsing: bool,
    pub swipe_navigation: bool,
    pub autofill_enabled: bool,
    pub autofill_in_private: bool,
    pub block_external_uri: bool,
    pub paused_hosts: HashSet<String>,
    pub site_script_blocks: HashSet<String>,
    pub script_ids: Arc<Mutex<HashMap<u64, String>>>,
}

impl Default for ShieldPolicy {
    fn default() -> Self {
        Self {
            shield_mode: ShieldMode::Aggressive,
            block_scripts: false,
            block_fingerprinting: true,
            block_lang_fingerprint: true,
            send_dnt: true,
            cookie_policy: CookiePolicy::BlockThirdParty,
            filter_br: true,
            filter_cmp: true,
            filter_malware: true,
            allow_fb_embeds: false,
            allow_x_embeds: false,
            allow_linkedin_embeds: false,
            custom_blocked_domains: Vec::new(),
            preferred_languages: vec!["pt-BR".into(), "pt".into(), "en-US".into(), "en".into()],
            focus_highlight: false,
            caret_browsing: false,
            swipe_navigation: true,
            autofill_enabled: false,
            autofill_in_private: false,
            block_external_uri: true,
            paused_hosts: HashSet::new(),
            site_script_blocks: HashSet::new(),
            script_ids: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

#[derive(Debug, Clone)]
pub enum ShortcutAction {
    NewTab,
    NewPrivateTab,
    NewTorTab,
    CloseTab,
    FocusOmnibox,
    NextTab,
    PrevTab,
    Reload,
    GoBack,
    GoForward,
    ToggleBookmark,
    OpenHistory,
    OpenDownloads,
    OpenSettings,
    ToggleFullscreen,
    ToggleDevtools,
    HibernateInactive,
    ToggleCaretBrowsing,
}

#[derive(Debug, Clone)]
pub enum BrowserEvent {
    IpcChrome(String),
    IpcInternal(String),
    TitleChanged {
        tab_id: u64,
        title: String,
    },
    PageLoadStarted {
        tab_id: u64,
        url: String,
    },
    PageLoadFinished {
        tab_id: u64,
        url: String,
    },
    HistoryChanged {
        tab_id: u64,
        url: String,
        can_back: bool,
        can_forward: bool,
    },
    FaviconChanged {
        tab_id: u64,
        favicon_url: String,
    },
    ResourceBlocked {
        tab_id: u64,
        domain: String,
    },
    CertificateBlocked {
        tab_id: u64,
        url: String,
    },
    NavigationFailed {
        tab_id: u64,
        url: String,
    },
    NavigationRedirect {
        tab_id: u64,
        target_url: String,
        upgraded_from_http: bool,
        punycode_warning: bool,
    },
    NavigationUpgradedHttps {
        tab_id: u64,
        punycode_warning: bool,
    },
    ExternalSchemeBlocked {
        uri: String,
    },
    NewTabRequested {
        url: String,
        is_private: bool,
        is_tor: bool,
    },
    PopupBlocked {
        tab_id: u64,
        url: String,
    },
    PermissionRequested {
        tab_id: u64,
        kind: wry::PermissionKind,
        url: String,
    },
    DownloadStarted {
        id: u64,
        tab_id: u64,
        url: String,
        filename: String,
        path: String,
        is_dangerous: bool,
    },
    DownloadCompleted {
        id: u64,
        success: bool,
        path: Option<String>,
    },
    SecurityNavigationBlocked {
        tab_id: u64,
        target_url: String,
        reason_code: String,
        title: String,
        detail: String,
        allow_override: bool,
    },
    Shortcut(ShortcutAction),
    SpeedTestUpdated(crate::speedtest::SpeedTestState),
    TorInstallUpdated(crate::tor::TorInstallState),
    TabAudioChanged {
        tab_id: u64,
        is_playing: bool,
        is_muted: bool,
    },
    WallpaperPicked(Option<std::path::PathBuf>),
    DownloadDirPicked(Option<std::path::PathBuf>),
    ChromeLoaded,
    InternalLoaded,
    PanelLoaded,
    Tick,
}

pub fn build_protection_init_script(policy: &ShieldPolicy, is_private: bool) -> String {
    let anti_fp = policy.block_fingerprinting;
    let lang_fp = policy.block_lang_fingerprint;
    let send_dnt = policy.send_dnt;
    let block_all_cookies = policy.cookie_policy == CookiePolicy::BlockAll;
    let cosmetic = policy.shield_mode != ShieldMode::Off;
    let focus_ring = policy.focus_highlight;
    let caret = policy.caret_browsing;
    let paused_json = serde_json::to_string(&policy.paused_hosts).unwrap_or_else(|_| "[]".into());
    let langs_json = if lang_fp {
        "[\"en-US\",\"en\"]".to_string()
    } else if policy.preferred_languages.is_empty() {
        "[\"pt-BR\",\"pt\"]".to_string()
    } else {
        serde_json::to_string(&policy.preferred_languages).unwrap_or_else(|_| "[\"pt-BR\"]".into())
    };
    let primary_lang = if lang_fp {
        "en-US".to_string()
    } else {
        policy
            .preferred_languages
            .first()
            .cloned()
            .unwrap_or_else(|| "pt-BR".into())
    };
    let session_seed = if is_private { 3 } else { 1 };

    format!(
        r#"(function() {{
  try {{
    const FLAGS = {{
      antiFp: {anti_fp},
      langFp: {lang_fp},
      sendDnt: {send_dnt},
      blockAllCookies: {block_all_cookies},
      cosmetic: {cosmetic},
      focusRing: {focus_ring},
      caret: {caret},
      pausedHosts: {paused_json},
      seed: {session_seed}
    }};

    const isPausedHost = (() => {{
      try {{
        const h = (location.hostname || '').toLowerCase();
        return Array.isArray(FLAGS.pausedHosts) && FLAGS.pausedHosts.some(p => h === p || h.endsWith('.' + p));
      }} catch (_) {{ return false; }}
    }})();

    const isYoutubeHost = (() => {{
      try {{
        const h = (location.hostname || '').toLowerCase();
        return h === 'youtube.com' || h.endsWith('.youtube.com') || h === 'youtube-nocookie.com' || h.endsWith('.youtube-nocookie.com');
      }} catch (_) {{ return false; }}
    }})();

    if (FLAGS.cosmetic && !isPausedHost && isYoutubeHost) {{
      const pruneYtPayload = (root) => {{
        if (!root || typeof root !== 'object') return root;
        const cleanObj = (o) => {{
          if (!o || typeof o !== 'object') return;
          if ('adPlacements' in o) delete o.adPlacements;
          if ('playerAds' in o) delete o.playerAds;
          if ('adSlots' in o) delete o.adSlots;
          if ('adBreakHeartbeatParams' in o) delete o.adBreakHeartbeatParams;
        }};
        if (Array.isArray(root)) {{
          if (root.length <= 16) {{
            for (const item of root) {{
              if (item && typeof item === 'object') {{
                cleanObj(item);
                if (item.playerResponse) cleanObj(item.playerResponse);
                if (item.response) cleanObj(item.response);
              }}
            }}
          }}
          return root;
        }}
        cleanObj(root);
        if (root.playerResponse) cleanObj(root.playerResponse);
        if (root.response) cleanObj(root.response);
        return root;
      }};

      try {{
        let cachedPlayerResp = undefined;
        if (typeof window.ytInitialPlayerResponse === 'object' && window.ytInitialPlayerResponse) {{
          cachedPlayerResp = pruneYtPayload(window.ytInitialPlayerResponse);
        }}
        Object.defineProperty(window, 'ytInitialPlayerResponse', {{
          configurable: true,
          get() {{ return cachedPlayerResp; }},
          set(val) {{ cachedPlayerResp = pruneYtPayload(val); }}
        }});
      }} catch (_) {{}}

      try {{
        const origJsonParse = JSON.parse;
        JSON.parse = function(text, reviver) {{
          const parsed = origJsonParse.call(this, text, reviver);
          if (typeof text === 'string' && text.length > 512 && parsed && typeof parsed === 'object') {{
            pruneYtPayload(parsed);
          }}
          return parsed;
        }};
      }} catch (_) {{}}

      try {{
        const origRespJson = Response.prototype.json;
        Response.prototype.json = function() {{
          return origRespJson.apply(this, arguments).then((res) => pruneYtPayload(res));
        }};
      }} catch (_) {{}}
    }}

    if (FLAGS.sendDnt) {{
      try {{
        Object.defineProperty(Navigator.prototype, 'doNotTrack', {{ get: () => '1', configurable: true }});
        Object.defineProperty(Navigator.prototype, 'globalPrivacyControl', {{ get: () => true, configurable: true }});
      }} catch (_) {{}}
    }}

    if (FLAGS.langFp) {{
      try {{
        Object.defineProperty(Navigator.prototype, 'language', {{ get: () => '{primary_lang}', configurable: true }});
        Object.defineProperty(Navigator.prototype, 'languages', {{ get: () => Object.freeze({langs_json}), configurable: true }});
      }} catch (_) {{}}
    }}

    if (FLAGS.blockAllCookies) {{
      try {{
        Object.defineProperty(Document.prototype, 'cookie', {{
          get: () => '',
          set: () => true,
          configurable: true
        }});
      }} catch (_) {{}}
    }}

    if (FLAGS.antiFp) {{
      try {{
        const origConc = Object.getOwnPropertyDescriptor(Navigator.prototype, 'hardwareConcurrency');
        Object.defineProperty(Navigator.prototype, 'hardwareConcurrency', {{
          get: () => Math.min((origConc && origConc.get ? origConc.get.call(navigator) : 4), 4),
          configurable: true
        }});
        if ('deviceMemory' in navigator) {{
          Object.defineProperty(Navigator.prototype, 'deviceMemory', {{ get: () => 8, configurable: true }});
        }}
        if ('getBattery' in navigator) {{
          Navigator.prototype.getBattery = () => Promise.reject(new DOMException('Blocked by Obstruct', 'NotAllowedError'));
        }}
        const origGetImageData = CanvasRenderingContext2D.prototype.getImageData;
        CanvasRenderingContext2D.prototype.getImageData = function(sx, sy, sw, sh) {{
          const img = origGetImageData.apply(this, arguments);
          if (img && img.data && img.data.length > 4) {{
            img.data[0] = img.data[0] ^ FLAGS.seed;
          }}
          return img;
        }};
        const origToDataUrl = HTMLCanvasElement.prototype.toDataURL;
        HTMLCanvasElement.prototype.toDataURL = function() {{
          try {{
            const ctx = this.getContext('2d');
            if (ctx && this.width > 0 && this.height > 0) {{
              const p = origGetImageData.call(ctx, 0, 0, 1, 1);
              p.data[0] = p.data[0] ^ FLAGS.seed;
              ctx.putImageData(p, 0, 0);
            }}
          }} catch (_) {{}}
          return origToDataUrl.apply(this, arguments);
        }};
        if (window.WebGLRenderingContext) {{
          const origGetParam = WebGLRenderingContext.prototype.getParameter;
          WebGLRenderingContext.prototype.getParameter = function(p) {{
            if (p === 37445) return 'Obstruct Generic GPU';
            if (p === 37446) return 'Obstruct Angle Graphics';
            return origGetParam.apply(this, arguments);
          }};
        }}
      }} catch (_) {{}}
    }}

    const applyDomStyles = () => {{
      const root = document.head || document.documentElement;
      if (!root) return;
      if (FLAGS.cosmetic && !isPausedHost && !document.getElementById('obstruct-cosmetic')) {{
        const st = document.createElement('style');
        st.id = 'obstruct-cosmetic';
        st.textContent = [
          'ins.adsbygoogle, .adsbygoogle, [id^="google_ads_iframe"], .taboola-widget, .outbrain-widget, .OUTBRAIN, [data-ad-slot]',
          'ytd-ad-slot-renderer, ytd-in-feed-ad-layout-renderer, ytd-banner-promo-renderer, ytd-statement-banner-renderer',
          '#masthead-ad, ytd-companion-slot-renderer, ytd-action-companion-ad-renderer, ytd-promoted-sparkles-web-renderer',
          'ytd-promoted-sparkles-text-search-renderer, ytd-display-ad-renderer, ytd-video-masthead-ad-v3-renderer',
          'ytd-search-pyv-renderer, ytd-rich-item-renderer:has(ytd-ad-slot-renderer), #player-ads',
          '.video-ads.ytp-ad-module, .ytp-ad-module, .ytp-ad-overlay-container, .ytp-ad-text-overlay, .ytp-ad-action-interstitial',
          'tp-yt-paper-dialog:has(ytd-enforcement-message-view-model)'
        ].join(', ') + ' {{ display: none !important; }}';
        root.appendChild(st);
      }}
      if (FLAGS.focusRing && !document.getElementById('obstruct-focus')) {{
        const st = document.createElement('style');
        st.id = 'obstruct-focus';
        st.textContent = ':focus-visible {{ outline: 2.5px solid #10b981 !important; outline-offset: 2px !important; box-shadow: 0 0 0 4px rgba(16,185,129,0.22) !important; }}';
        root.appendChild(st);
      }}
      if (FLAGS.caret && document.body) {{
        document.body.setAttribute('data-obstruct-caret', '1');
      }}
    }};

    let savedMuteState = null;
    const handleYtFallbackAd = () => {{
      if (!FLAGS.cosmetic || isPausedHost || !isYoutubeHost) return;
      const player = document.getElementById('movie_player') || document.querySelector('.html5-video-player');
      if (!player) return;
      const isAd = player.classList.contains('ad-showing') || player.classList.contains('ad-interrupting');
      const video = player.querySelector('video.html5-main-video') || player.querySelector('video');
      if (isAd) {{
        const skipBtn = player.querySelector('.ytp-skip-ad-button, .ytp-ad-skip-button, .ytp-ad-skip-button-modern');
        if (skipBtn && typeof skipBtn.click === 'function') skipBtn.click();
        if (video) {{
          if (savedMuteState === null) savedMuteState = !!video.muted;
          video.muted = true;
          if (isFinite(video.duration) && video.duration > 0.25 && video.currentTime < video.duration - 0.15) {{
            try {{ video.currentTime = video.duration - 0.1; }} catch (_) {{}}
          }}
          try {{ video.playbackRate = 16; }} catch (_) {{}}
        }}
      }} else if (savedMuteState !== null) {{
        if (video) {{
          video.muted = savedMuteState;
          if (video.playbackRate > 4) video.playbackRate = 1;
        }}
        savedMuteState = null;
      }}
    }};

    let observedPlayer = null;
    const attachYtPlayerGuard = () => {{
      if (!FLAGS.cosmetic || isPausedHost || !isYoutubeHost) return;
      const player = document.getElementById('movie_player') || document.querySelector('.html5-video-player');
      if (!player || player === observedPlayer) return;
      observedPlayer = player;
      try {{
        const mo = new MutationObserver(() => handleYtFallbackAd());
        mo.observe(player, {{ attributes: true, attributeFilter: ['class'] }});
      }} catch (_) {{}}
      handleYtFallbackAd();
    }};

    const onDocReady = () => {{
      applyDomStyles();
      attachYtPlayerGuard();
    }};

    if (document.readyState === 'loading') {{
      document.addEventListener('DOMContentLoaded', onDocReady, {{ once: true }});
    }} else {{
      onDocReady();
    }}

    if (FLAGS.cosmetic && !isPausedHost) {{
      const matchBlockedJsUrl = (raw) => {{
        try {{
          const s = String(raw || '');
          const u = new URL(s, location.href);
          const h = u.hostname.toLowerCase();
          const p = u.pathname.toLowerCase();
          const blockHosts = [
            'doubleclick.net', 'googlesyndication.com', 'googleadservices.com',
            'imasdk.googleapis.com', '2mdn.net', 'adservice.google.com',
            'google-analytics.com', 'googletagmanager.com', 'hotjar.com',
            'taboola.com', 'outbrain.com', 'criteo.com'
          ];
          if (blockHosts.some(b => h === b || h.endsWith('.' + b))) return h;
          if ((h === 'youtube.com' || h.endsWith('.youtube.com') || h.endsWith('.youtube-nocookie.com'))
              && (p.includes('/pagead/') || p.startsWith('/ptracking') || p.startsWith('/api/stats/ads')
                  || p.startsWith('/api/stats/atr') || p.startsWith('/get_midroll_info')
                  || p.startsWith('/pcs/activeview') || p.includes('/player/ad_break'))) {{
            return 'youtube.com (ads)';
          }}
          if ((h === 'googlevideo.com' || h.endsWith('.googlevideo.com')) && p.includes('/videoplayback')) {{
            const sp = u.searchParams;
            if (sp.has('oad') || sp.has('adformat') || (sp.get('ctier') || '').toLowerCase() === 'l') {{
              return 'googlevideo.com (ads)';
            }}
          }}
        }} catch (_) {{}}
        return null;
      }};
      const reportJsBlock = (dom) => {{
        try {{
          if (dom && window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.obstructShield) {{
            window.webkit.messageHandlers.obstructShield.postMessage(dom);
          }}
        }} catch (_) {{}}
      }};
      try {{
        const origFetch = window.fetch;
        if (typeof origFetch === 'function') {{
          window.fetch = function(input, init) {{
            const url = (input && typeof input === 'object' && 'url' in input) ? input.url : input;
            const hit = matchBlockedJsUrl(url);
            if (hit) {{
              reportJsBlock(hit);
              return Promise.resolve(new Response('{{}}', {{ status: 200, headers: {{ 'Content-Type': 'application/json' }} }}));
            }}
            return origFetch.apply(this, arguments);
          }};
        }}
      }} catch (_) {{}}
      try {{
        const origOpen = XMLHttpRequest.prototype.open;
        XMLHttpRequest.prototype.open = function(method, url) {{
          const hit = matchBlockedJsUrl(url);
          if (hit) {{
            this.__obstructBlocked = hit;
            reportJsBlock(hit);
            return;
          }}
          return origOpen.apply(this, arguments);
        }};
        const origSend = XMLHttpRequest.prototype.send;
        XMLHttpRequest.prototype.send = function() {{
          if (this.__obstructBlocked) {{
            try {{
              Object.defineProperty(this, 'status', {{ value: 200, configurable: true }});
              Object.defineProperty(this, 'readyState', {{ value: 4, configurable: true }});
              Object.defineProperty(this, 'responseText', {{ value: '{{}}', configurable: true }});
            }} catch (_) {{}}
            return;
          }}
          return origSend.apply(this, arguments);
        }};
      }} catch (_) {{}}
      try {{
        if (typeof navigator.sendBeacon === 'function') {{
          const origBeacon = navigator.sendBeacon.bind(navigator);
          navigator.sendBeacon = function(url, data) {{
            const hit = matchBlockedJsUrl(url);
            if (hit) {{
              reportJsBlock(hit);
              return true;
            }}
            return origBeacon(url, data);
          }};
        }}
      }} catch (_) {{}}
    }}

    if (FLAGS.cosmetic && !isPausedHost && isYoutubeHost) {{
      window.addEventListener('yt-navigate-finish', () => {{
        applyDomStyles();
        attachYtPlayerGuard();
      }});
      document.addEventListener('durationchange', handleYtFallbackAd, true);
      document.addEventListener('playing', handleYtFallbackAd, true);
    }}
  }} catch (_) {{}}
}})();"#
    )
}

pub fn format_accept_language(policy: &ShieldPolicy) -> String {
    if policy.block_lang_fingerprint {
        return "en-US,en;q=0.9".to_string();
    }
    if policy.preferred_languages.is_empty() {
        return "pt-BR,pt;q=0.9,en-US;q=0.8,en;q=0.7".to_string();
    }
    let mut parts = Vec::with_capacity(policy.preferred_languages.len());
    for (idx, lang) in policy.preferred_languages.iter().enumerate() {
        if idx == 0 {
            parts.push(lang.clone());
        } else {
            let q = (10usize.saturating_sub(idx)).max(1) as f32 / 10.0;
            parts.push(format!("{lang};q={q:.1}"));
        }
    }
    parts.join(",")
}

#[cfg(target_os = "windows")]
mod platform {
    use super::*;
    use crate::security::ResourceEvalConfig;
    use webview2_com::Microsoft::Web::WebView2::Win32::*;
    use webview2_com::{
        AcceleratorKeyPressedEventHandler, AddScriptToExecuteOnDocumentCreatedCompletedHandler,
        CoreWebView2EnvironmentOptions, CreateCoreWebView2EnvironmentCompletedHandler,
        FaviconChangedEventHandler, HistoryChangedEventHandler,
        IsDocumentPlayingAudioChangedEventHandler, IsMutedChangedEventHandler,
        LaunchingExternalUriSchemeEventHandler, NavigationCompletedEventHandler,
        ServerCertificateErrorDetectedEventHandler, TrySuspendCompletedHandler,
        WebResourceRequestedEventHandler, take_pwstr, wait_with_pump,
    };
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
    };
    use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
    use windows::Win32::UI::Input::KeyboardAndMouse::{GetKeyState, VK_CONTROL, VK_MENU, VK_SHIFT};
    use windows::Win32::UI::Shell::SHCreateMemStream;
    use windows::core::{BOOL, HSTRING, Interface, PCWSTR, PWSTR, w};
    use wry::WebViewExtWindows;

    pub fn open_downloaded_file(path: &str) {
        if std::path::Path::new(path).exists() {
            let _ = std::process::Command::new("explorer.exe").arg(path).spawn();
        }
    }

    pub fn reveal_download_in_folder(path: &str) {
        let arg = format!("/select,{path}");
        let _ = std::process::Command::new("explorer.exe").arg(arg).spawn();
    }

    pub fn copy_text_to_clipboard(text: &str) -> bool {
        const CF_UNICODETEXT_ID: u32 = 13;
        let utf16: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        let byte_len = utf16.len() * std::mem::size_of::<u16>();
        unsafe {
            if OpenClipboard(None).is_err() {
                return false;
            }
            let _ = EmptyClipboard();
            let Ok(hmem) = GlobalAlloc(GMEM_MOVEABLE, byte_len) else {
                let _ = CloseClipboard();
                return false;
            };
            let ptr = GlobalLock(hmem) as *mut u16;
            if ptr.is_null() {
                let _ = CloseClipboard();
                return false;
            }
            std::ptr::copy_nonoverlapping(utf16.as_ptr(), ptr, utf16.len());
            let _ = GlobalUnlock(hmem);
            let ok = SetClipboardData(CF_UNICODETEXT_ID, Some(HANDLE(hmem.0))).is_ok();
            let _ = CloseClipboard();
            ok
        }
    }

    pub fn suspend_webview(webview: &wry::WebView) {
    let icore = webview.webview();
    unsafe {
        if let Ok(wv3) = icore.cast::<ICoreWebView2_3>() {
            let mut suspended = BOOL::default();
            if wv3.IsSuspended(&mut suspended).is_ok() && !suspended.as_bool() {
                let _ = wv3.TrySuspend(&TrySuspendCompletedHandler::create(Box::new(|_, _| {
                    Ok(())
                })));
            }
        }
    }
}

pub fn resume_webview(webview: &wry::WebView) {
    let icore = webview.webview();
    unsafe {
        if let Ok(wv3) = icore.cast::<ICoreWebView2_3>() {
            let mut suspended = BOOL::default();
            if wv3.IsSuspended(&mut suspended).is_ok() && suspended.as_bool() {
                let _ = wv3.Resume();
            }
        }
    }
}

pub fn is_webview_playing_audio(webview: &wry::WebView) -> bool {
    let icore = webview.webview();
    unsafe {
        if let Ok(wv8) = icore.cast::<ICoreWebView2_8>() {
            let mut playing = BOOL::default();
            if wv8.IsDocumentPlayingAudio(&mut playing).is_ok() {
                return playing.as_bool();
            }
        }
    }
    false
}

pub fn set_webview_muted(webview: &wry::WebView, muted: bool) {
    let icore = webview.webview();
    unsafe {
        if let Ok(wv8) = icore.cast::<ICoreWebView2_8>() {
            let _ = wv8.SetIsMuted(muted);
        }
    }
}

pub fn create_tor_environment(
    tor_dir: &std::path::Path,
    socks_addr: &str,
) -> Option<ICoreWebView2Environment> {
    let args = format!(
        "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection,SpareRendererForSitePerProcess,BackForwardCache,HttpsUpgrades,AsyncDns,DnsOverHttps,UseDnsHttpsSvcb,EncryptedClientHello --disable-background-networking --disable-sync --no-pings --webrtc-ip-handling-policy=disable_non_proxied_udp --proxy-server=socks5://{socks_addr} --host-resolver-rules=\"MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE localhost\""
    );
    let _ = std::fs::create_dir_all(tor_dir);
    let data_dir = HSTRING::from(tor_dir.as_os_str());
    let options = CoreWebView2EnvironmentOptions::default();
    let (tx, rx) = std::sync::mpsc::channel::<Option<ICoreWebView2Environment>>();
    unsafe {
        options.set_additional_browser_arguments(args);
        options.set_are_browser_extensions_enabled(false);
        let res = CreateCoreWebView2EnvironmentWithOptions(
            PCWSTR::null(),
            &data_dir,
            &ICoreWebView2EnvironmentOptions::from(options),
            &CreateCoreWebView2EnvironmentCompletedHandler::create(Box::new(move |hr, env| {
                let _ = tx.send(if hr.is_ok() { env } else { None });
                Ok(())
            })),
        );
        if res.is_err() {
            return None;
        }
    }
    wait_with_pump(rx).ok().flatten()
}

pub fn configure_shell_webview(webview: &wry::WebView, proxy: EventLoopProxy<BrowserEvent>) {
    let controller = webview.controller();
    attach_shortcuts(&controller, proxy);
    let icore = webview.webview();
    unsafe {
        if let Ok(settings) = icore.Settings() {
            let _ = settings.SetIsStatusBarEnabled(false);
            if let Ok(s4) = settings.cast::<ICoreWebView2Settings4>() {
                let _ = s4.SetIsPasswordAutosaveEnabled(false);
                let _ = s4.SetIsGeneralAutofillEnabled(false);
            }
        }
    }
}

pub fn refresh_tab_init_script(
    tab_id: u64,
    webview: &wry::WebView,
    policy: &ShieldPolicy,
    is_private: bool,
) {
    let icore = webview.webview();
    if let Ok(mut map) = policy.script_ids.lock() {
        if let Some(old_id) = map.remove(&tab_id) {
            unsafe {
                let _ = icore.RemoveScriptToExecuteOnDocumentCreated(&HSTRING::from(old_id));
            }
        }
    }
    let init_js = HSTRING::from(build_protection_init_script(policy, is_private));
    let ids_arc = policy.script_ids.clone();
    unsafe {
        let _ = icore.AddScriptToExecuteOnDocumentCreated(
            &init_js,
            &AddScriptToExecuteOnDocumentCreatedCompletedHandler::create(Box::new(
                move |hr, id| {
                    if hr.is_ok() && !id.is_empty() {
                        if let Ok(mut map) = ids_arc.lock() {
                            map.insert(tab_id, id);
                        }
                    }
                    Ok(())
                },
            )),
        );
    }
}

pub fn apply_dynamic_settings_to_tab(
    tab_id: u64,
    webview: &wry::WebView,
    policy: &ShieldPolicy,
    is_private: bool,
) {
    let icore = webview.webview();
    unsafe {
        if let Ok(settings) = icore.Settings() {
            let allow_autofill = if is_private {
                policy.autofill_enabled && policy.autofill_in_private
            } else {
                policy.autofill_enabled
            };
            if let Ok(s4) = settings.cast::<ICoreWebView2Settings4>() {
                let _ = s4.SetIsPasswordAutosaveEnabled(allow_autofill);
                let _ = s4.SetIsGeneralAutofillEnabled(allow_autofill);
            }
            if let Ok(s6) = settings.cast::<ICoreWebView2Settings6>() {
                let _ = s6.SetIsSwipeNavigationEnabled(policy.swipe_navigation);
            }
        }
    }
    refresh_tab_init_script(tab_id, webview, policy, is_private);
}

pub fn configure_tab_webview(
    tab_id: u64,
    is_private: bool,
    webview: &wry::WebView,
    policy: Arc<RwLock<ShieldPolicy>>,
    proxy: EventLoopProxy<BrowserEvent>,
) {
    let icore = webview.webview();
    let controller = webview.controller();
    let env = webview.environment();

    attach_shortcuts(&controller, proxy.clone());

    let policy_snap = policy.read().map(|p| p.clone()).unwrap_or_default();
    apply_dynamic_settings_to_tab(tab_id, webview, &policy_snap, is_private);

    unsafe {
        if let Ok(settings) = icore.Settings() {
            let _ = settings.SetIsStatusBarEnabled(false);
            let _ = settings.SetIsBuiltInErrorPageEnabled(true);
        }

        // Strict tracking prevention on WebView2 profile
        if let Ok(wv13) = icore.cast::<ICoreWebView2_13>() {
            if let Ok(profile) = wv13.Profile() {
                if let Ok(p3) = profile.cast::<ICoreWebView2Profile3>() {
                    let _ = p3.SetPreferredTrackingPreventionLevel(
                        COREWEBVIEW2_TRACKING_PREVENTION_LEVEL_STRICT,
                    );
                }
                if let Ok(p6) = profile.cast::<ICoreWebView2Profile6>() {
                    let allow_autofill = if is_private {
                        policy_snap.autofill_enabled && policy_snap.autofill_in_private
                    } else {
                        policy_snap.autofill_enabled
                    };
                    let _ = p6.SetIsPasswordAutosaveEnabled(allow_autofill);
                    let _ = p6.SetIsGeneralAutofillEnabled(allow_autofill);
                }
            }
        }

        // Network-level blocker + DNT + Accept-Language + Cookie + Script blocking
        let filter_ok = if let Ok(wv22) = icore.cast::<ICoreWebView2_22>() {
            wv22.AddWebResourceRequestedFilterWithRequestSourceKinds(
                w!("*"),
                COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL,
                COREWEBVIEW2_WEB_RESOURCE_REQUEST_SOURCE_KINDS_ALL,
            )
            .is_ok()
        } else {
            icore
                .AddWebResourceRequestedFilter(w!("*"), COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL)
                .is_ok()
        };

        if filter_ok {
            let mut token = 0i64;
            let proxy_res = proxy.clone();
            let env_res = env.clone();
            let policy_res = policy.clone();
            let _ = icore.add_WebResourceRequested(
                &WebResourceRequestedEventHandler::create(Box::new(move |wv, args| {
                    let Some(args) = args else { return Ok(()) };
                    let Ok(req) = args.Request() else {
                        return Ok(());
                    };
                    let mut uri_ptr = PWSTR::null();
                    if req.Uri(&mut uri_ptr).is_err() {
                        return Ok(());
                    }
                    let req_uri = take_pwstr(uri_ptr);

                    let top_host = wv.as_ref().and_then(|w| {
                        let mut src_ptr = PWSTR::null();
                        w.Source(&mut src_ptr).ok()?;
                        let src = take_pwstr(src_ptr);
                        security::extract_host(&src)
                    });

                    let snap = policy_res.read().map(|g| g.clone()).unwrap_or_default();
                    let site_paused = top_host
                        .as_deref()
                        .map(|h| snap.paused_hosts.contains(h))
                        .unwrap_or(false);
                    let site_block_scripts = snap.block_scripts
                        || top_host
                            .as_deref()
                            .map(|h| snap.site_script_blocks.contains(h))
                            .unwrap_or(false);

                    // Script blocking when active
                    if site_block_scripts && !site_paused {
                        let mut ctx = COREWEBVIEW2_WEB_RESOURCE_CONTEXT::default();
                        if args.ResourceContext(&mut ctx).is_ok()
                            && ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_SCRIPT
                        {
                            if let Ok(resp) = env_res.CreateWebResourceResponse(
                                None,
                                403,
                                w!("Script Blocked by Obstruct"),
                                w!("Content-Type: application/javascript"),
                            ) {
                                let _ = args.SetResponse(&resp);
                            }
                            let host_lbl = security::extract_host(&req_uri)
                                .unwrap_or_else(|| "script".into());
                            let _ = proxy_res.send_event(BrowserEvent::ResourceBlocked {
                                tab_id,
                                domain: format!("{host_lbl} (script)"),
                            });
                            return Ok(());
                        }
                    }

                    let eval_cfg = ResourceEvalConfig {
                        shield_mode: snap.shield_mode,
                        site_paused,
                        filter_br: snap.filter_br,
                        filter_cmp: snap.filter_cmp,
                        filter_malware: snap.filter_malware,
                        allow_fb_embeds: snap.allow_fb_embeds,
                        allow_x_embeds: snap.allow_x_embeds,
                        allow_linkedin_embeds: snap.allow_linkedin_embeds,
                        custom_domains: &snap.custom_blocked_domains,
                    };

                    if let Some(blocked_domain) =
                        security::should_block_resource(&req_uri, top_host.as_deref(), &eval_cfg)
                    {
                        let resp_res = if security::is_youtube_silent_ad_endpoint(&req_uri) {
                            let stream = SHCreateMemStream(Some(b"{}"));
                            env_res.CreateWebResourceResponse(
                                stream.as_ref(),
                                200,
                                w!("OK"),
                                w!("Content-Type: application/json\r\nAccess-Control-Allow-Origin: *"),
                            )
                        } else {
                            env_res.CreateWebResourceResponse(
                                None,
                                403,
                                w!("Blocked by Obstruct"),
                                w!("Content-Type: text/plain\r\nAccess-Control-Allow-Origin: *"),
                            )
                        };
                        if let Ok(resp) = resp_res {
                            let _ = args.SetResponse(&resp);
                        }
                        let _ = proxy_res.send_event(BrowserEvent::ResourceBlocked {
                            tab_id,
                            domain: blocked_domain,
                        });
                        return Ok(());
                    }

                    // Apply DNT, Accept-Language, and Cookie stripping headers
                    if let Ok(headers) = req.Headers() {
                        if snap.send_dnt {
                            let _ = headers.SetHeader(w!("DNT"), w!("1"));
                            let _ = headers.SetHeader(w!("Sec-GPC"), w!("1"));
                        }
                        let accept_lang = HSTRING::from(format_accept_language(&snap));
                        let _ = headers.SetHeader(w!("Accept-Language"), &accept_lang);

                        if !site_paused {
                            let req_host = security::extract_host(&req_uri);
                            let is_third = match (req_host.as_deref(), top_host.as_deref()) {
                                (Some(rh), Some(th)) => !security::is_same_site(rh, th),
                                _ => false,
                            };
                            if snap.cookie_policy == CookiePolicy::BlockAll
                                || (snap.cookie_policy == CookiePolicy::BlockThirdParty
                                    && is_third)
                            {
                                let _ = headers.RemoveHeader(w!("Cookie"));
                            }
                        }
                    }

                    Ok(())
                })),
                &mut token,
            );
        }

        // Strict TLS Certificate validation
        if let Ok(wv14) = icore.cast::<ICoreWebView2_14>() {
            let mut token = 0i64;
            let proxy_cert = proxy.clone();
            let _ = wv14.add_ServerCertificateErrorDetected(
                &ServerCertificateErrorDetectedEventHandler::create(Box::new(move |_, args| {
                    let Some(args) = args else { return Ok(()) };
                    let _ = args.SetAction(COREWEBVIEW2_SERVER_CERTIFICATE_ERROR_ACTION_CANCEL);
                    let mut uri_ptr = PWSTR::null();
                    let url = if args.RequestUri(&mut uri_ptr).is_ok() {
                        take_pwstr(uri_ptr)
                    } else {
                        String::new()
                    };
                    let _ = proxy_cert.send_event(BrowserEvent::CertificateBlocked { tab_id, url });
                    Ok(())
                })),
                &mut token,
            );
        }

        // Block silent external URI scheme launches
        if let Ok(wv18) = icore.cast::<ICoreWebView2_18>() {
            let mut token = 0i64;
            let proxy_ext = proxy.clone();
            let policy_ext = policy.clone();
            let _ = wv18.add_LaunchingExternalUriScheme(
                &LaunchingExternalUriSchemeEventHandler::create(Box::new(move |_, args| {
                    let Some(args) = args else { return Ok(()) };
                    let block = policy_ext
                        .read()
                        .map(|p| p.block_external_uri)
                        .unwrap_or(true);
                    if block {
                        let _ = args.SetCancel(true);
                        let mut uri_ptr = PWSTR::null();
                        let uri = if args.Uri(&mut uri_ptr).is_ok() {
                            take_pwstr(uri_ptr)
                        } else {
                            String::new()
                        };
                        let _ = proxy_ext.send_event(BrowserEvent::ExternalSchemeBlocked { uri });
                    }
                    Ok(())
                })),
                &mut token,
            );
        }

        // HistoryChanged keeps SPA URLs & navigation buttons synced
        {
            let mut token = 0i64;
            let proxy_hist = proxy.clone();
            let _ = icore.add_HistoryChanged(
                &HistoryChangedEventHandler::create(Box::new(move |wv, _| {
                    let Some(wv) = wv else { return Ok(()) };
                    let mut src_ptr = PWSTR::null();
                    let url = if wv.Source(&mut src_ptr).is_ok() {
                        take_pwstr(src_ptr)
                    } else {
                        String::new()
                    };
                    let mut can_back = BOOL::default();
                    let mut can_forward = BOOL::default();
                    let _ = wv.CanGoBack(&mut can_back);
                    let _ = wv.CanGoForward(&mut can_forward);
                    let _ = proxy_hist.send_event(BrowserEvent::HistoryChanged {
                        tab_id,
                        url,
                        can_back: can_back.as_bool(),
                        can_forward: can_forward.as_bool(),
                    });
                    Ok(())
                })),
                &mut token,
            );
        }

        // FaviconChanged
        if let Ok(wv15) = icore.cast::<ICoreWebView2_15>() {
            let mut token = 0i64;
            let proxy_fav = proxy.clone();
            let _ = wv15.add_FaviconChanged(
                &FaviconChangedEventHandler::create(Box::new(move |wv, _| {
                    let Some(wv) = wv else { return Ok(()) };
                    if let Ok(wv15_inner) = wv.cast::<ICoreWebView2_15>() {
                        let mut fav_ptr = PWSTR::null();
                        if wv15_inner.FaviconUri(&mut fav_ptr).is_ok() {
                            let favicon_url = take_pwstr(fav_ptr);
                            let _ = proxy_fav.send_event(BrowserEvent::FaviconChanged {
                                tab_id,
                                favicon_url,
                            });
                        }
                    }
                    Ok(())
                })),
                &mut token,
            );
        }

        // NavigationCompleted failure detection (HTTPS upgrade fallback)
        {
            let mut token = 0i64;
            let proxy_nav = proxy.clone();
            let _ = icore.add_NavigationCompleted(
                &NavigationCompletedEventHandler::create(Box::new(move |wv, args| {
                    let (Some(wv), Some(args)) = (wv, args) else {
                        return Ok(());
                    };
                    let mut ok = BOOL::default();
                    if args.IsSuccess(&mut ok).is_ok() && !ok.as_bool() {
                        let mut status = COREWEBVIEW2_WEB_ERROR_STATUS::default();
                        let _ = args.WebErrorStatus(&mut status);
                        if status != COREWEBVIEW2_WEB_ERROR_STATUS_OPERATION_CANCELED
                            && status != COREWEBVIEW2_WEB_ERROR_STATUS_CONNECTION_ABORTED
                        {
                            let mut src_ptr = PWSTR::null();
                            let url = if wv.Source(&mut src_ptr).is_ok() {
                                take_pwstr(src_ptr)
                            } else {
                                String::new()
                            };
                            let _ = proxy_nav
                                .send_event(BrowserEvent::NavigationFailed { tab_id, url });
                        }
                    }
                    Ok(())
                })),
                &mut token,
            );
        }

        // Audio playback and mute status tracking (protects background audio from suspension)
        if let Ok(wv8) = icore.cast::<ICoreWebView2_8>() {
            let mut tok1 = 0i64;
            let proxy_aud = proxy.clone();
            let _ = wv8.add_IsDocumentPlayingAudioChanged(
                &IsDocumentPlayingAudioChangedEventHandler::create(Box::new(move |wv, _| {
                    let Some(wv) = wv else { return Ok(()) };
                    if let Ok(w8) = wv.cast::<ICoreWebView2_8>() {
                        let mut playing = BOOL::default();
                        let mut muted = BOOL::default();
                        let _ = w8.IsDocumentPlayingAudio(&mut playing);
                        let _ = w8.IsMuted(&mut muted);
                        let _ = proxy_aud.send_event(BrowserEvent::TabAudioChanged {
                            tab_id,
                            is_playing: playing.as_bool(),
                            is_muted: muted.as_bool(),
                        });
                    }
                    Ok(())
                })),
                &mut tok1,
            );

            let mut tok2 = 0i64;
            let proxy_mut = proxy.clone();
            let _ = wv8.add_IsMutedChanged(
                &IsMutedChangedEventHandler::create(Box::new(move |wv, _| {
                    let Some(wv) = wv else { return Ok(()) };
                    if let Ok(w8) = wv.cast::<ICoreWebView2_8>() {
                        let mut playing = BOOL::default();
                        let mut muted = BOOL::default();
                        let _ = w8.IsDocumentPlayingAudio(&mut playing);
                        let _ = w8.IsMuted(&mut muted);
                        let _ = proxy_mut.send_event(BrowserEvent::TabAudioChanged {
                            tab_id,
                            is_playing: playing.as_bool(),
                            is_muted: muted.as_bool(),
                        });
                    }
                    Ok(())
                })),
                &mut tok2,
            );
        }
    }
}

fn attach_shortcuts(controller: &ICoreWebView2Controller, proxy: EventLoopProxy<BrowserEvent>) {
    unsafe {
        let mut token = 0i64;
        let _ = controller.add_AcceleratorKeyPressed(
            &AcceleratorKeyPressedEventHandler::create(Box::new(move |_, args| {
                let Some(args) = args else { return Ok(()) };
                let mut kind = COREWEBVIEW2_KEY_EVENT_KIND::default();
                if args.KeyEventKind(&mut kind).is_err() {
                    return Ok(());
                }
                if kind != COREWEBVIEW2_KEY_EVENT_KIND_KEY_DOWN
                    && kind != COREWEBVIEW2_KEY_EVENT_KIND_SYSTEM_KEY_DOWN
                {
                    return Ok(());
                }

                let mut vk = 0u32;
                if args.VirtualKey(&mut vk).is_err() {
                    return Ok(());
                }

                let ctrl = GetKeyState(VK_CONTROL.0 as i32) < 0;
                let shift = GetKeyState(VK_SHIFT.0 as i32) < 0;
                let alt = GetKeyState(VK_MENU.0 as i32) < 0;

                let action = match (ctrl, shift, alt, vk) {
                    (true, false, false, 0x54) => Some(ShortcutAction::NewTab), // Ctrl+T
                    (true, true, false, 0x4E) => Some(ShortcutAction::NewPrivateTab), // Ctrl+Shift+N
                    (true, true, false, 0x4F) => Some(ShortcutAction::NewTorTab), // Ctrl+Shift+O (Tor)
                    (true, false, false, 0x57) => Some(ShortcutAction::CloseTab), // Ctrl+W
                    (true, false, false, 0x4C) => Some(ShortcutAction::FocusOmnibox), // Ctrl+L
                    (false, false, true, 0x44) => Some(ShortcutAction::FocusOmnibox), // Alt+D
                    (true, false, false, 0x09) => Some(ShortcutAction::NextTab), // Ctrl+Tab
                    (true, true, false, 0x09) => Some(ShortcutAction::PrevTab),  // Ctrl+Shift+Tab
                    (true, false, false, 0x52) => Some(ShortcutAction::Reload),  // Ctrl+R
                    (false, false, false, 0x74) => Some(ShortcutAction::Reload), // F5
                    (false, false, true, 0x25) => Some(ShortcutAction::GoBack),  // Alt+Left
                    (false, false, true, 0x27) => Some(ShortcutAction::GoForward), // Alt+Right
                    (true, false, false, 0x44) => Some(ShortcutAction::ToggleBookmark), // Ctrl+D
                    (true, false, false, 0x48) => Some(ShortcutAction::OpenHistory), // Ctrl+H
                    (true, false, false, 0x4A) => Some(ShortcutAction::OpenDownloads), // Ctrl+J
                    (true, false, false, 0xBC) => Some(ShortcutAction::OpenSettings), // Ctrl+,
                    (true, true, false, 0x45) => Some(ShortcutAction::HibernateInactive), // Ctrl+Shift+E
                    (false, false, false, 0x76) => Some(ShortcutAction::ToggleCaretBrowsing), // F7
                    (false, false, false, 0x7A) => Some(ShortcutAction::ToggleFullscreen), // F11
                    (false, false, false, 0x7B) => Some(ShortcutAction::ToggleDevtools), // F12
                    _ => None,
                };

                if let Some(act) = action {
                    let _ = args.SetHandled(true);
                    let _ = proxy.send_event(BrowserEvent::Shortcut(act));
                }

                Ok(())
            })),
            &mut token,
        );
    }
}
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use std::cell::RefCell;
    use std::path::Path;
    use webkit2gtk::{
        CookieAcceptPolicy, CookieManagerExt, LoadEvent, SettingsExt,
        UserContentInjectedFrames, UserContentManagerExt, UserScript, UserScriptInjectionTime,
        WebViewExt, WebsiteDataManagerExt,
    };
    use wry::WebViewExtUnix;

    thread_local! {
        static LINUX_TAB_SCRIPTS: RefCell<HashMap<u64, UserScript>> = RefCell::new(HashMap::new());
    }

    pub fn open_downloaded_file(path: &str) {
        if Path::new(path).exists() {
            let _ = std::process::Command::new("xdg-open").arg(path).spawn();
        }
    }

    pub fn reveal_download_in_folder(path: &str) {
        let target = Path::new(path)
            .parent()
            .filter(|p| p.exists())
            .unwrap_or_else(|| Path::new("."));
        let _ = std::process::Command::new("xdg-open").arg(target).spawn();
    }

    pub fn copy_text_to_clipboard(text: &str) -> bool {
        let cb = gtk::Clipboard::get(&gdk::SELECTION_CLIPBOARD);
        cb.set_text(text);
        true
    }

    pub fn suspend_webview(_webview: &wry::WebView) {}
    pub fn resume_webview(_webview: &wry::WebView) {}

    pub fn is_webview_playing_audio(webview: &wry::WebView) -> bool {
        webview.webview().is_playing_audio()
    }

    pub fn set_webview_muted(webview: &wry::WebView, muted: bool) {
        webview.webview().set_is_muted(muted);
    }

    pub fn configure_shell_webview(_webview: &wry::WebView, _proxy: EventLoopProxy<BrowserEvent>) {}

    pub fn refresh_tab_init_script(
        tab_id: u64,
        webview: &wry::WebView,
        policy: &ShieldPolicy,
        is_private: bool,
    ) {
        let wk = webview.webview();
        let Some(mgr) = wk.user_content_manager() else {
            return;
        };
        LINUX_TAB_SCRIPTS.with(|map| {
            if let Some(old) = map.borrow_mut().remove(&tab_id) {
                mgr.remove_script(&old);
            }
            let src = build_protection_init_script(policy, is_private);
            let script = UserScript::new(
                &src,
                UserContentInjectedFrames::AllFrames,
                UserScriptInjectionTime::Start,
                &[],
                &[],
            );
            mgr.add_script(&script);
            map.borrow_mut().insert(tab_id, script);
        });
    }

    pub fn apply_dynamic_settings_to_tab(
        tab_id: u64,
        webview: &wry::WebView,
        policy: &ShieldPolicy,
        is_private: bool,
    ) {
        let wk = webview.webview();
        if let Some(settings) = WebViewExt::settings(&wk) {
            settings.set_enable_back_forward_navigation_gestures(policy.swipe_navigation);
            let block_js = policy.block_scripts
                || wk
                    .uri()
                    .and_then(|u| security::extract_host(u.as_str()))
                    .is_some_and(|h| policy.site_script_blocks.contains(&h));
            settings.set_enable_javascript(!block_js);
        }
        if let Some(wdm) = wk.website_data_manager() {
            wdm.set_itp_enabled(true);
            if let Some(cm) = wdm.cookie_manager() {
                let pol = match policy.cookie_policy {
                    CookiePolicy::AllowAll => CookieAcceptPolicy::Always,
                    CookiePolicy::BlockThirdParty => CookieAcceptPolicy::NoThirdParty,
                    CookiePolicy::BlockAll => CookieAcceptPolicy::Never,
                };
                cm.set_accept_policy(pol);
            }
        }
        refresh_tab_init_script(tab_id, webview, policy, is_private);
    }

    pub fn configure_tab_webview(
        tab_id: u64,
        is_private: bool,
        webview: &wry::WebView,
        policy: Arc<RwLock<ShieldPolicy>>,
        proxy: EventLoopProxy<BrowserEvent>,
    ) {
        let wk = webview.webview();
        let snap = policy.read().map(|p| p.clone()).unwrap_or_default();
        apply_dynamic_settings_to_tab(tab_id, webview, &snap, is_private);

        if let Some(mgr) = wk.user_content_manager() {
            let proxy_blk = proxy.clone();
            mgr.connect_script_message_received(Some("obstructShield"), move |_, res| {
                if let Some(js) = res.js_value() {
                    let _ = proxy_blk.send_event(BrowserEvent::ResourceBlocked {
                        tab_id,
                        domain: js.to_string(),
                    });
                }
            });
            mgr.register_script_message_handler("obstructShield");
        }

        // Sync SPA/history URL + navigation flags
        let proxy_hist = proxy.clone();
        wk.connect_load_changed(move |wv, ev| {
            if matches!(ev, LoadEvent::Committed | LoadEvent::Finished) {
                let url = wv.uri().map(|u| u.to_string()).unwrap_or_default();
                let _ = proxy_hist.send_event(BrowserEvent::HistoryChanged {
                    tab_id,
                    url,
                    can_back: wv.can_go_back(),
                    can_forward: wv.can_go_forward(),
                });
            }
        });

        let proxy_uri = proxy.clone();
        wk.connect_uri_notify(move |wv| {
            let url = wv.uri().map(|u| u.to_string()).unwrap_or_default();
            let _ = proxy_uri.send_event(BrowserEvent::HistoryChanged {
                tab_id,
                url,
                can_back: wv.can_go_back(),
                can_forward: wv.can_go_forward(),
            });
        });

        let proxy_tls = proxy.clone();
        wk.connect_load_failed_with_tls_errors(move |_wv, failing_uri, _cert, _flags| {
            let _ = proxy_tls.send_event(BrowserEvent::CertificateBlocked {
                tab_id,
                url: failing_uri.to_string(),
            });
            true
        });

        let proxy_fail = proxy.clone();
        wk.connect_load_failed(move |_wv, _ev, failing_uri, err| {
            let msg = err.message();
            if !msg.contains("cancelled") && !msg.contains("canceled") {
                let _ = proxy_fail.send_event(BrowserEvent::NavigationFailed {
                    tab_id,
                    url: failing_uri.to_string(),
                });
            }
            false
        });

        let proxy_aud = proxy.clone();
        wk.connect_is_playing_audio_notify(move |wv| {
            let _ = proxy_aud.send_event(BrowserEvent::TabAudioChanged {
                tab_id,
                is_playing: wv.is_playing_audio(),
                is_muted: wv.is_muted(),
            });
        });

        let proxy_mut = proxy.clone();
        wk.connect_is_muted_notify(move |wv| {
            let _ = proxy_mut.send_event(BrowserEvent::TabAudioChanged {
                tab_id,
                is_playing: wv.is_playing_audio(),
                is_muted: wv.is_muted(),
            });
        });
    }

    pub fn attach_gtk_shortcuts(gtk_win: &gtk::ApplicationWindow, proxy: EventLoopProxy<BrowserEvent>) {
        use gdk::ModifierType;
        use gdk::keys::constants;
        use gtk::prelude::WidgetExt;

        gtk_win.connect_key_press_event(move |_, ev| {
            let mods = ev.state();
            let ctrl = mods.contains(ModifierType::CONTROL_MASK);
            let shift = mods.contains(ModifierType::SHIFT_MASK);
            let alt = mods.contains(ModifierType::MOD1_MASK);
            let key = ev.keyval();

            let act = match (ctrl, shift, alt, key) {
                (true, false, false, constants::t | constants::T) => Some(ShortcutAction::NewTab),
                (true, true, false, constants::N | constants::n) => Some(ShortcutAction::NewPrivateTab),
                (true, true, false, constants::O | constants::o) => Some(ShortcutAction::NewTorTab),
                (true, false, false, constants::w | constants::W) => Some(ShortcutAction::CloseTab),
                (true, false, false, constants::l | constants::L) => Some(ShortcutAction::FocusOmnibox),
                (false, false, true, constants::d | constants::D) => Some(ShortcutAction::FocusOmnibox),
                (true, false, false, constants::Tab) => Some(ShortcutAction::NextTab),
                (true, true, false, constants::ISO_Left_Tab | constants::Tab) => Some(ShortcutAction::PrevTab),
                (true, false, false, constants::r | constants::R) => Some(ShortcutAction::Reload),
                (false, false, false, constants::F5) => Some(ShortcutAction::Reload),
                (false, false, true, constants::Left) => Some(ShortcutAction::GoBack),
                (false, false, true, constants::Right) => Some(ShortcutAction::GoForward),
                (true, false, false, constants::d | constants::D) => Some(ShortcutAction::ToggleBookmark),
                (true, false, false, constants::h | constants::H) => Some(ShortcutAction::OpenHistory),
                (true, false, false, constants::j | constants::J) => Some(ShortcutAction::OpenDownloads),
                (true, false, false, constants::comma) => Some(ShortcutAction::OpenSettings),
                (true, true, false, constants::E | constants::e) => Some(ShortcutAction::HibernateInactive),
                (false, false, false, constants::F7) => Some(ShortcutAction::ToggleCaretBrowsing),
                (false, false, false, constants::F11) => Some(ShortcutAction::ToggleFullscreen),
                (false, false, false, constants::F12) => Some(ShortcutAction::ToggleDevtools),
                _ => None,
            };

            if let Some(a) = act {
                let _ = proxy.send_event(BrowserEvent::Shortcut(a));
                glib::Propagation::Stop
            } else {
                glib::Propagation::Proceed
            }
        });
    }

    pub fn sync_gtk_fixed_bounds(fixed: &gtk::Fixed, webview: &wry::WebView, rect: wry::Rect) {
        use gtk::prelude::{FixedExt, WidgetExt};
        let wk = webview.webview();
        let (x, y) = match rect.position {
            wry::dpi::Position::Logical(p) => (p.x as i32, p.y as i32),
            wry::dpi::Position::Physical(p) => {
                let s = (wk.scale_factor() as i32).max(1);
                (p.x / s, p.y / s)
            }
        };
        let (w, h) = match rect.size {
            wry::dpi::Size::Logical(sz) => (sz.width as i32, sz.height as i32),
            wry::dpi::Size::Physical(sz) => {
                let s = (wk.scale_factor() as i32).max(1);
                (sz.width as i32 / s, sz.height as i32 / s)
            }
        };
        wk.set_size_request(w.max(1), h.max(1));
        fixed.move_(&wk, x, y);
        let _ = webview.set_bounds(rect);
    }
}

pub use platform::*;
