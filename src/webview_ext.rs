use crate::security::{self, CookiePolicy, ShieldMode};
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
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
    pub block_webrtc_js: bool,
    pub strict_referrer: bool,
    pub paused_hosts: HashSet<String>,
    pub site_script_blocks: HashSet<String>,
    pub script_ids: Arc<Mutex<HashMap<u64, String>>>,
    pub script_sigs: Arc<Mutex<HashMap<u64, u64>>>,
    pub bg_click_tabs: Arc<Mutex<HashMap<u64, Instant>>>,
}

impl Default for ShieldPolicy {
    fn default() -> Self {
        Self {
            shield_mode: ShieldMode::Aggressive,
            block_scripts: false,
            block_fingerprinting: true,
            block_lang_fingerprint: false,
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
            block_webrtc_js: true,
            strict_referrer: true,
            paused_hosts: HashSet::new(),
            site_script_blocks: HashSet::new(),
            script_ids: Arc::new(Mutex::new(HashMap::new())),
            script_sigs: Arc::new(Mutex::new(HashMap::new())),
            bg_click_tabs: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

fn hash_script_sig(src: &str) -> u64 {
    let mut h = DefaultHasher::new();
    src.hash(&mut h);
    h.finish()
}

pub fn mark_tab_bg_click(policy: &Arc<RwLock<ShieldPolicy>>, tab_id: u64) {
    if let Ok(p) = policy.read() {
        if let Ok(mut map) = p.bg_click_tabs.lock() {
            map.insert(tab_id, Instant::now());
        }
    }
}

pub fn consume_tab_bg_open(policy: &Arc<RwLock<ShieldPolicy>>, tab_id: u64) -> bool {
    let from_js = policy
        .read()
        .ok()
        .and_then(|p| {
            p.bg_click_tabs.lock().ok().and_then(|mut map| {
                let ts = map.remove(&tab_id)?;
                Some(ts.elapsed() <= Duration::from_millis(1200))
            })
        })
        .unwrap_or(false);
    from_js || platform::is_bg_modifier_or_middle_down()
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
    TakeScreenshot,
    ExportPdf,
    ToggleScreenRecord,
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
        focus: bool,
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
    PopoverLoaded,
    ContentFocused,
    FullscreenChanged {
        tab_id: u64,
        fullscreen: bool,
    },
    ExtensionInstallFinished {
        ext_id: String,
        result: Result<crate::state::ExtensionRecord, String>,
    },
    ExtensionsSynced {
        items: Vec<(String, String, bool)>,
    },
    ExtensionSyncError {
        ext_id: String,
        detail: String,
    },
    ExtensionFolderPicked(Option<std::path::PathBuf>),
    ExtensionPackagePicked(Option<std::path::PathBuf>),
    WebstoreInstallRequested {
        tab_id: u64,
        ext_id: String,
    },
    UpdateStatusChanged(crate::updater::UpdateState),
    UpdateReadyRestart,
    CaptureCompleted {
        tab_id: u64,
        kind: String,
        path: String,
        success: bool,
        error: Option<String>,
        request_id: Option<u64>,
    },
    AgentEvalCompleted {
        request_id: u64,
        result: Result<String, String>,
    },
    AgentCommand(crate::mcp::AgentInvocation),
    Tick,
}

pub fn build_protection_init_script(policy: &ShieldPolicy, is_private: bool) -> String {
    let anti_fp = policy.block_fingerprinting;
    let lang_fp = policy.block_lang_fingerprint;
    let send_dnt = policy.send_dnt;
    let block_all_cookies = policy.cookie_policy == CookiePolicy::BlockAll;
    let block_webrtc = policy.block_webrtc_js;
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
    let js_net_fallback = !cfg!(target_os = "windows");

    format!(
        r#"(function() {{
  try {{
    const proto = (location.protocol || '').toLowerCase();
    if (proto === 'chrome-extension:' || proto === 'extension:') return;

    // Middle-click / Ctrl+click signal so links open in background without leaving the current tab
    try {{
      const signalBgOpen = () => {{
        try {{
          if (window.chrome && window.chrome.webview && typeof window.chrome.webview.postMessage === 'function') {{
            window.chrome.webview.postMessage('__obstruct_bg_open__');
          }} else if (window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.obstructBgClick) {{
            window.webkit.messageHandlers.obstructBgClick.postMessage('1');
          }}
        }} catch (_) {{}}
      }};
      const isBgLinkTarget = (ev) => {{
        const t = ev && ev.target;
        return !!(t && t.closest && t.closest('a[href], area[href]'));
      }};
      document.addEventListener('mousedown', (ev) => {{
        if (ev.button === 1 && isBgLinkTarget(ev)) signalBgOpen();
      }}, {{ capture: true, passive: true }});
      document.addEventListener('auxclick', (ev) => {{
        if (ev.button === 1 && isBgLinkTarget(ev)) signalBgOpen();
      }}, {{ capture: true, passive: true }});
      document.addEventListener('click', (ev) => {{
        if ((ev.ctrlKey || ev.metaKey) && ev.button === 0 && isBgLinkTarget(ev)) signalBgOpen();
      }}, {{ capture: true, passive: true }});
    }} catch (_) {{}}

    const isChallengeCtx = (() => {{
      try {{
        const h = (location.hostname || '').toLowerCase();
        const p = (location.pathname || '').toLowerCase();
        const q = (location.search || '').toLowerCase();
        if (
          h === 'challenges.cloudflare.com' || h.endsWith('.challenges.cloudflare.com') ||
          h === 'turnstile.com' || h.endsWith('.turnstile.com') ||
          h === 'cf-assets.com' || h.endsWith('.cf-assets.com') ||
          h === 'hcaptcha.com' || h.endsWith('.hcaptcha.com') ||
          h === 'recaptcha.net' || h.endsWith('.recaptcha.net') ||
          h === 'ddos-guard.net' || h.endsWith('.ddos-guard.net') ||
          h === 'arkoselabs.com' || h.endsWith('.arkoselabs.com') ||
          h === 'funcaptcha.com' || h.endsWith('.funcaptcha.com') ||
          h === 'geetest.com' || h.endsWith('.geetest.com') ||
          h === 'datadome.co' || h.endsWith('.datadome.co') ||
          h === 'captcha-delivery.com' || h.endsWith('.captcha-delivery.com')
        ) return true;
        if (p.includes('/cdn-cgi/challenge-platform') || p.includes('/cdn-cgi/l/chk_') || q.includes('__cf_chl_')) return true;
        if ((h === 'www.google.com' || h === 'google.com' || h === 'www.gstatic.com') && p.includes('/recaptcha/')) return true;
      }} catch (_) {{}}
      return false;
    }})();
    if (isChallengeCtx) return;

    const FLAGS = {{
      antiFp: {anti_fp},
      langFp: {lang_fp},
      sendDnt: {send_dnt},
      blockAllCookies: {block_all_cookies},
      blockWebrtc: {block_webrtc},
      cosmetic: {cosmetic},
      jsNetFallback: {js_net_fallback},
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

    const pruneYtInitial = () => {{
      if (!FLAGS.cosmetic || isPausedHost || !isYoutubeHost) return;
      try {{
        const pr = window.ytInitialPlayerResponse;
        if (pr && typeof pr === 'object') {{
          if ('adPlacements' in pr) delete pr.adPlacements;
          if ('playerAds' in pr) delete pr.playerAds;
          if ('adSlots' in pr) delete pr.adSlots;
        }}
      }} catch (_) {{}}
    }};
    pruneYtInitial();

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

    if (FLAGS.blockWebrtc) {{
      try {{
        const rejectRtc = () => Promise.reject(new DOMException('WebRTC disabled by Obstruct Privacy Shield', 'NotAllowedError'));
        for (const k of ['RTCPeerConnection', 'webkitRTCPeerConnection', 'mozRTCPeerConnection']) {{
          const ctor = window[k];
          if (ctor && ctor.prototype) {{
            try {{
              ctor.prototype.createOffer = rejectRtc;
              ctor.prototype.createAnswer = rejectRtc;
              ctor.prototype.setLocalDescription = rejectRtc;
              ctor.prototype.addIceCandidate = rejectRtc;
              ctor.generateCertificate = rejectRtc;
            }} catch (_) {{}}
          }}
        }}
      }} catch (_) {{}}
    }}

    if (FLAGS.antiFp && !isPausedHost) {{
      try {{
        // Window-only fingerprint hardening (never diverges from WebWorkers on Cloudflare)
        if ('getBattery' in navigator) {{
          Navigator.prototype.getBattery = () => Promise.reject(new DOMException('Blocked by Obstruct', 'NotAllowedError'));
        }}
        if (window.speechSynthesis && typeof window.speechSynthesis.getVoices === 'function') {{
          window.speechSynthesis.getVoices = () => [];
        }}
        if (navigator.mediaDevices && typeof navigator.mediaDevices.enumerateDevices === 'function') {{
          const origEnum = navigator.mediaDevices.enumerateDevices.bind(navigator.mediaDevices);
          navigator.mediaDevices.enumerateDevices = () => origEnum().then((list) =>
            Array.isArray(list) ? list.map((d, idx) => ({{
              deviceId: d.label ? d.deviceId : ('obstruct-' + FLAGS.seed + '-' + idx),
              groupId: '',
              kind: d.kind || 'audioinput',
              label: d.label || ''
            }})) : []
          );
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
          'ins.adsbygoogle, .adsbygoogle, [id^="google_ads_iframe"], [id^="div-gpt-ad"], .taboola-widget, .outbrain-widget, .OUTBRAIN, [data-ad-slot], [data-ad-unit]',
          'amp-ad, amp-embed, .ad-banner, .ad-container, .ad-wrapper, .advertisement, .sponsored-post, [aria-label="Advertisement"], [aria-label="Anúncio"]',
          'ytd-ad-slot-renderer, ytd-in-feed-ad-layout-renderer, ytd-banner-promo-renderer, ytd-statement-banner-renderer, ytd-promoted-video-renderer',
          '#masthead-ad, ytd-companion-slot-renderer, ytd-action-companion-ad-renderer, ytd-promoted-sparkles-web-renderer, ytd-merch-shelf-renderer',
          'ytd-promoted-sparkles-text-search-renderer, ytd-display-ad-renderer, ytd-video-masthead-ad-v3-renderer, .ytd-mealbar-promo-renderer',
          'ytd-search-pyv-renderer, ytd-rich-item-renderer:has(ytd-ad-slot-renderer), #player-ads, .ytp-paid-content-overlay',
          '.video-ads.ytp-ad-module, .ytp-ad-module, .ytp-ad-overlay-container, .ytp-ad-text-overlay, .ytp-ad-action-interstitial',
          '#cinematics, ytd-watch-flexy #cinematics, #cinematics-canvas',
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
      try {{
        if (window.HTMLAnchorElement && 'ping' in HTMLAnchorElement.prototype) {{
          Object.defineProperty(HTMLAnchorElement.prototype, 'ping', {{ get: () => '', set: () => {{}}, configurable: true }});
        }}
      }} catch (_) {{}}
      if (FLAGS.jsNetFallback) {{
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
            'taboola.com', 'outbrain.com', 'criteo.com', 'clarity.ms',
            'bat.bing.com', 'mc.yandex.ru', 'sentry.io', 'datadoghq.com',
            'adsterra.com', 'hilltopads.com', 'monetag.com', 'ads.yahoo.com'
          ];
          if (blockHosts.some(b => h === b || h.endsWith('.' + b))) return h;
          if (p.includes('/gtag/js') || p.includes('/fbevents.js') || p.ends_with('/analytics.js')
              || p.includes('/telemetry') || p.includes('/pagead/') || p.ends_with('/prebid.js')) {{
            return h;
          }}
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
              Object.defineProperty(this, 'response', {{ value: '{{}}', configurable: true }});
            }} catch (_) {{}}
            const self = this;
            setTimeout(() => {{
              try {{
                self.dispatchEvent(new Event('readystatechange'));
                self.dispatchEvent(new Event('load'));
                self.dispatchEvent(new Event('loadend'));
              }} catch (_) {{}}
            }}, 0);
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
    }}

    if (FLAGS.cosmetic && !isPausedHost && isYoutubeHost) {{
      window.addEventListener('yt-navigate-finish', () => {{
        pruneYtInitial();
        applyDomStyles();
        attachYtPlayerGuard();
      }});
      document.addEventListener('durationchange', handleYtFallbackAd, true);
      document.addEventListener('playing', handleYtFallbackAd, true);
    }}

    // Chrome Web Store bridge: lets users install extensions directly into Obstruct
    const curHost = (location.hostname || '').toLowerCase();
    if (
      curHost === 'chromewebstore.google.com' ||
      (curHost === 'chrome.google.com' && location.pathname.startsWith('/webstore'))
    ) {{
      const extractId = () => {{
        const m = location.pathname.match(/\/detail\/[^/]+\/([a-p]{{32}})/i)
          || location.pathname.match(/\/([a-p]{{32}})(?:[/?#]|$)/i);
        return m ? m[1].toLowerCase() : null;
      }};
      const triggerInstall = (id) => {{
        if (!id) return;
        location.href = 'https://obstruct.install/' + id;
      }};
      let lastId = '';
      const syncCwsButton = () => {{
        const id = extractId();
        let pill = document.getElementById('obstruct-cws-pill');
        if (!id) {{
          if (pill) pill.remove();
          lastId = '';
          return;
        }}
        if (id === lastId && pill) return;
        lastId = id;
        if (!pill) {{
          pill = document.createElement('button');
          pill.id = 'obstruct-cws-pill';
          pill.type = 'button';
          pill.style.cssText = 'position:fixed;right:20px;bottom:20px;z-index:2147483647;background:#10b981;color:#052e23;border:1px solid rgba(255,255,255,0.28);border-radius:10px;padding:10px 16px;font:600 13.5px/1.2 "Segoe UI",system-ui,sans-serif;cursor:pointer;box-shadow:0 10px 26px rgba(0,0,0,0.45);';
          pill.textContent = 'Adicionar extensão ao Obstruct';
          pill.onclick = (ev) => {{
            ev.preventDefault();
            ev.stopPropagation();
            const cur = extractId();
            if (cur) triggerInstall(cur);
          }};
          document.documentElement.appendChild(pill);
        }}
      }};
      document.addEventListener('click', (ev) => {{
        const id = extractId();
        if (!id || !ev.target || !ev.target.closest) return;
        const btn = ev.target.closest('button, [role="button"], a');
        if (!btn) return;
        const txt = (btn.innerText || btn.textContent || '').trim().toLowerCase();
        if (
          txt === 'add to chrome' ||
          txt === 'adicionar ao chrome' ||
          txt === 'usar no chrome' ||
          txt === 'instalar'
        ) {{
          ev.preventDefault();
          ev.stopPropagation();
          triggerInstall(id);
        }}
      }}, true);
      if (document.readyState === 'loading') {{
        document.addEventListener('DOMContentLoaded', syncCwsButton, {{ once: true }});
      }} else {{
        syncCwsButton();
      }}
      window.addEventListener('popstate', syncCwsButton);
      setInterval(syncCwsButton, 900);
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
        BrowserExtensionEnableCompletedHandler, BrowserExtensionRemoveCompletedHandler,
        CapturePreviewCompletedHandler, ContainsFullScreenElementChangedEventHandler,
        CoreWebView2EnvironmentOptions, CreateCoreWebView2EnvironmentCompletedHandler,
        ExecuteScriptCompletedHandler, FaviconChangedEventHandler, FocusChangedEventHandler,
        HistoryChangedEventHandler, IsDocumentPlayingAudioChangedEventHandler,
        IsMutedChangedEventHandler, LaunchingExternalUriSchemeEventHandler,
        NavigationCompletedEventHandler, PrintToPdfCompletedHandler,
        ProfileAddBrowserExtensionCompletedHandler, ProfileGetBrowserExtensionsCompletedHandler,
        ServerCertificateErrorDetectedEventHandler, SourceChangedEventHandler,
        TrySuspendCompletedHandler, WebMessageReceivedEventHandler,
        WebResourceRequestedEventHandler, take_pwstr, wait_with_pump,
    };
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Com::{STGM_CREATE, STGM_READWRITE};
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
    };
    use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        GetKeyState, VK_CONTROL, VK_MBUTTON, VK_MENU, VK_SHIFT,
    };
    use windows::Win32::UI::Shell::{SHCreateMemStream, SHCreateStreamOnFileEx};
    use windows::Win32::UI::WindowsAndMessaging::{
        HWND_TOP, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SetWindowPos,
    };
    use windows::core::{BOOL, HSTRING, Interface, PCWSTR, PWSTR, w};
    use wry::WebViewExtWindows;

    pub fn is_bg_modifier_or_middle_down() -> bool {
        unsafe { GetKeyState(VK_MBUTTON.0 as i32) < 0 || GetKeyState(VK_CONTROL.0 as i32) < 0 }
    }

    pub fn capture_webview_screenshot(
        tab_id: u64,
        webview: &wry::WebView,
        dest: std::path::PathBuf,
        proxy: EventLoopProxy<BrowserEvent>,
        request_id: Option<u64>,
    ) {
        if let Some(parent) = dest.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let dest_s = dest.to_string_lossy().to_string();
        let icore = webview.webview();
        let path_h = HSTRING::from(dest_s.as_str());
        unsafe {
            match SHCreateStreamOnFileEx(
                &path_h,
                STGM_CREATE.0 | STGM_READWRITE.0,
                0x80,
                true,
                None,
            ) {
                Ok(stream) => {
                    let stream_hold = stream.clone();
                    let proxy_done = proxy.clone();
                    let dest_done = dest_s.clone();
                    let res = icore.CapturePreview(
                        COREWEBVIEW2_CAPTURE_PREVIEW_IMAGE_FORMAT_PNG,
                        &stream,
                        &CapturePreviewCompletedHandler::create(Box::new(move |hr| {
                            drop(stream_hold);
                            let _ = proxy_done.send_event(BrowserEvent::CaptureCompleted {
                                tab_id,
                                kind: "screenshot".to_string(),
                                path: dest_done,
                                success: hr.is_ok(),
                                error: hr.err().map(|e| format!("{e}")),
                                request_id,
                            });
                            Ok(())
                        })),
                    );
                    if let Err(e) = res {
                        let _ = proxy.send_event(BrowserEvent::CaptureCompleted {
                            tab_id,
                            kind: "screenshot".to_string(),
                            path: dest_s,
                            success: false,
                            error: Some(format!("{e}")),
                            request_id,
                        });
                    }
                }
                Err(e) => {
                    let _ = proxy.send_event(BrowserEvent::CaptureCompleted {
                        tab_id,
                        kind: "screenshot".to_string(),
                        path: dest_s,
                        success: false,
                        error: Some(format!("{e}")),
                        request_id,
                    });
                }
            }
        }
    }

    pub fn export_webview_pdf(
        tab_id: u64,
        webview: &wry::WebView,
        dest: std::path::PathBuf,
        proxy: EventLoopProxy<BrowserEvent>,
        request_id: Option<u64>,
    ) {
        if let Some(parent) = dest.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let dest_s = dest.to_string_lossy().to_string();
        let icore = webview.webview();
        unsafe {
            let Ok(wv7) = icore.cast::<ICoreWebView2_7>() else {
                let _ = proxy.send_event(BrowserEvent::CaptureCompleted {
                    tab_id,
                    kind: "pdf".to_string(),
                    path: dest_s,
                    success: false,
                    error: Some("WebView2 ICoreWebView2_7 indisponível".into()),
                    request_id,
                });
                return;
            };
            let path_h = HSTRING::from(dest_s.as_str());
            let proxy_done = proxy.clone();
            let dest_done = dest_s.clone();
            let res = wv7.PrintToPdf(
                &path_h,
                None,
                &PrintToPdfCompletedHandler::create(Box::new(move |hr, is_ok| {
                    let ok = hr.is_ok() && is_ok;
                    let error = if ok {
                        None
                    } else {
                        Some(
                            hr.err()
                                .map(|e| format!("{e}"))
                                .unwrap_or_else(|| "Falha ao gerar PDF".to_string()),
                        )
                    };
                    let _ = proxy_done.send_event(BrowserEvent::CaptureCompleted {
                        tab_id,
                        kind: "pdf".to_string(),
                        path: dest_done,
                        success: ok,
                        error,
                        request_id,
                    });
                    Ok(())
                })),
            );
            if let Err(e) = res {
                let _ = proxy.send_event(BrowserEvent::CaptureCompleted {
                    tab_id,
                    kind: "pdf".to_string(),
                    path: dest_s,
                    success: false,
                    error: Some(format!("{e}")),
                    request_id,
                });
            }
        }
    }

    pub fn eval_webview_json(
        webview: &wry::WebView,
        script: &str,
        request_id: u64,
        proxy: EventLoopProxy<BrowserEvent>,
    ) {
        let icore = webview.webview();
        let js_h = HSTRING::from(script);
        unsafe {
            let proxy_done = proxy.clone();
            let res = icore.ExecuteScript(
                &js_h,
                &ExecuteScriptCompletedHandler::create(Box::new(move |hr, json_str| {
                    let out = if hr.is_ok() {
                        Ok(json_str)
                    } else {
                        Err(hr
                            .err()
                            .map(|e| format!("{e}"))
                            .unwrap_or_else(|| "ExecuteScript failed".into()))
                    };
                    let _ = proxy_done.send_event(BrowserEvent::AgentEvalCompleted {
                        request_id,
                        result: out,
                    });
                    Ok(())
                })),
            );
            if let Err(e) = res {
                let _ = proxy.send_event(BrowserEvent::AgentEvalCompleted {
                    request_id,
                    result: Err(format!("{e}")),
                });
            }
        }
    }

    pub fn bring_webview_to_front(webview: &wry::WebView) {
        unsafe {
            let hwnd = webview.hwnd();
            let _ = SetWindowPos(
                hwnd,
                Some(HWND_TOP),
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
            );
        }
    }

    pub fn focus_webview(webview: &wry::WebView) {
        unsafe {
            let _ = webview
                .controller()
                .MoveFocus(COREWEBVIEW2_MOVE_FOCUS_REASON_PROGRAMMATIC);
        }
    }

    pub fn attach_content_focus_listener(
        webview: &wry::WebView,
        proxy: EventLoopProxy<BrowserEvent>,
    ) {
        let controller = webview.controller();
        unsafe {
            let mut token = 0i64;
            let _ = controller.add_GotFocus(
                &FocusChangedEventHandler::create(Box::new(move |_, _| {
                    let _ = proxy.send_event(BrowserEvent::ContentFocused);
                    Ok(())
                })),
                &mut token,
            );
        }
    }

    pub fn sync_profile_extensions(
        webview: &wry::WebView,
        desired: &[crate::state::ExtensionRecord],
        is_private: bool,
        proxy: EventLoopProxy<BrowserEvent>,
    ) {
        let icore = webview.webview();
        let desired_list: Vec<crate::state::ExtensionRecord> = desired.to_vec();
        unsafe {
            let Ok(wv13) = icore.cast::<ICoreWebView2_13>() else {
                return;
            };
            let Ok(profile) = wv13.Profile() else {
                return;
            };
            let Ok(profile7) = profile.cast::<ICoreWebView2Profile7>() else {
                return;
            };
            let profile7_add = profile7.clone();
            let _ = profile7.GetBrowserExtensions(&ProfileGetBrowserExtensionsCompletedHandler::create(
                Box::new(move |hr, list_opt| {
                    if hr.is_err() {
                        return Ok(());
                    }
                    let mut existing: Vec<(String, String, bool)> = Vec::new();
                    let mut loaded_handles: Vec<(String, String, bool, ICoreWebView2BrowserExtension)> =
                        Vec::new();
                    if let Some(list) = list_opt {
                        let mut count = 0u32;
                        if list.Count(&mut count).is_ok() {
                            for idx in 0..count {
                                if let Ok(ext) = list.GetValueAtIndex(idx) {
                                    let mut id_ptr = PWSTR::null();
                                    let mut nm_ptr = PWSTR::null();
                                    let mut en = BOOL::default();
                                    let id = if ext.Id(&mut id_ptr).is_ok() {
                                        take_pwstr(id_ptr)
                                    } else {
                                        String::new()
                                    };
                                    let name = if ext.Name(&mut nm_ptr).is_ok() {
                                        take_pwstr(nm_ptr)
                                    } else {
                                        String::new()
                                    };
                                    let _ = ext.IsEnabled(&mut en);
                                    loaded_handles.push((id.clone(), name.clone(), en.as_bool(), ext));
                                }
                            }
                        }
                    }

                    // Match existing WebView2 extensions against Obstruct store
                    let mut matched_desired = HashSet::new();
                    for (rt_id, rt_name, was_en, handle) in loaded_handles {
                        let found = desired_list.iter().find(|d| {
                            d.runtime_id == rt_id
                                || d.id == rt_id
                                || (!rt_name.is_empty() && d.name.eq_ignore_ascii_case(&rt_name))
                        });
                        if let Some(rec) = found {
                            matched_desired.insert(rec.id.clone());
                            let want_en = rec.enabled && (!is_private || rec.allow_incognito);
                            if was_en != want_en {
                                let _ = handle.Enable(
                                    want_en,
                                    &BrowserExtensionEnableCompletedHandler::create(Box::new(
                                        |_| Ok(()),
                                    )),
                                );
                            }
                            existing.push((rec.id.clone(), rt_id, want_en));
                        } else {
                            let _ = handle.Remove(&BrowserExtensionRemoveCompletedHandler::create(
                                Box::new(|_| Ok(())),
                            ));
                        }
                    }

                    for rec in &desired_list {
                        let want_en = rec.enabled && (!is_private || rec.allow_incognito);
                        if matched_desired.contains(&rec.id) || !want_en {
                            continue;
                        }
                        if !std::path::Path::new(&rec.path).is_dir() {
                            continue;
                        }
                        let folder_h = HSTRING::from(rec.path.as_str());
                        let proxy_add = proxy.clone();
                        let rec_id = rec.id.clone();
                        let _ = profile7_add.AddBrowserExtension(
                            &folder_h,
                            &ProfileAddBrowserExtensionCompletedHandler::create(Box::new(
                                move |err, ext_opt| {
                                    if err.is_ok() {
                                        if let Some(ext) = ext_opt {
                                            let mut id_ptr = PWSTR::null();
                                            let rt_id = if ext.Id(&mut id_ptr).is_ok() {
                                                take_pwstr(id_ptr)
                                            } else {
                                                rec_id.clone()
                                            };
                                            let _ = proxy_add.send_event(
                                                BrowserEvent::ExtensionsSynced {
                                                    items: vec![(rec_id.clone(), rt_id, true)],
                                                },
                                            );
                                        }
                                    } else {
                                        let _ = proxy_add.send_event(
                                            BrowserEvent::ExtensionSyncError {
                                                ext_id: rec_id,
                                                detail: format!("{:?}", err),
                                            },
                                        );
                                    }
                                    Ok(())
                                },
                            )),
                        );
                    }

                    let _ = proxy.send_event(BrowserEvent::ExtensionsSynced { items: existing });
                    Ok(())
                }),
            ));
        }
    }

    pub fn enable_profile_extension(
        webview: &wry::WebView,
        runtime_id: &str,
        folder_id: &str,
        name: &str,
        enabled: bool,
    ) {
        let icore = webview.webview();
        let rt_id_t = runtime_id.to_string();
        let fid_t = folder_id.to_string();
        let name_t = name.to_string();
        unsafe {
            let Ok(wv13) = icore.cast::<ICoreWebView2_13>() else {
                return;
            };
            let Ok(profile) = wv13.Profile() else {
                return;
            };
            let Ok(profile7) = profile.cast::<ICoreWebView2Profile7>() else {
                return;
            };
            let _ = profile7.GetBrowserExtensions(&ProfileGetBrowserExtensionsCompletedHandler::create(
                Box::new(move |hr, list_opt| {
                    if hr.is_err() {
                        return Ok(());
                    }
                    if let Some(list) = list_opt {
                        let mut count = 0u32;
                        if list.Count(&mut count).is_ok() {
                            for idx in 0..count {
                                if let Ok(ext) = list.GetValueAtIndex(idx) {
                                    let mut id_ptr = PWSTR::null();
                                    let mut nm_ptr = PWSTR::null();
                                    let id = if ext.Id(&mut id_ptr).is_ok() {
                                        take_pwstr(id_ptr)
                                    } else {
                                        String::new()
                                    };
                                    let nm = if ext.Name(&mut nm_ptr).is_ok() {
                                        take_pwstr(nm_ptr)
                                    } else {
                                        String::new()
                                    };
                                    if id == rt_id_t
                                        || id == fid_t
                                        || (!name_t.is_empty() && nm.eq_ignore_ascii_case(&name_t))
                                    {
                                        let _ = ext.Enable(
                                            enabled,
                                            &BrowserExtensionEnableCompletedHandler::create(
                                                Box::new(|_| Ok(())),
                                            ),
                                        );
                                    }
                                }
                            }
                        }
                    }
                    Ok(())
                }),
            ));
        }
    }

    pub fn remove_profile_extension(
        webview: &wry::WebView,
        runtime_id: &str,
        folder_id: &str,
        name: &str,
    ) {
        let icore = webview.webview();
        let rt_id_t = runtime_id.to_string();
        let fid_t = folder_id.to_string();
        let name_t = name.to_string();
        unsafe {
            let Ok(wv13) = icore.cast::<ICoreWebView2_13>() else {
                return;
            };
            let Ok(profile) = wv13.Profile() else {
                return;
            };
            let Ok(profile7) = profile.cast::<ICoreWebView2Profile7>() else {
                return;
            };
            let _ = profile7.GetBrowserExtensions(&ProfileGetBrowserExtensionsCompletedHandler::create(
                Box::new(move |hr, list_opt| {
                    if hr.is_err() {
                        return Ok(());
                    }
                    if let Some(list) = list_opt {
                        let mut count = 0u32;
                        if list.Count(&mut count).is_ok() {
                            for idx in 0..count {
                                if let Ok(ext) = list.GetValueAtIndex(idx) {
                                    let mut id_ptr = PWSTR::null();
                                    let mut nm_ptr = PWSTR::null();
                                    let id = if ext.Id(&mut id_ptr).is_ok() {
                                        take_pwstr(id_ptr)
                                    } else {
                                        String::new()
                                    };
                                    let nm = if ext.Name(&mut nm_ptr).is_ok() {
                                        take_pwstr(nm_ptr)
                                    } else {
                                        String::new()
                                    };
                                    if id == rt_id_t
                                        || id == fid_t
                                        || (!name_t.is_empty() && nm.eq_ignore_ascii_case(&name_t))
                                    {
                                        let _ = ext.Remove(
                                            &BrowserExtensionRemoveCompletedHandler::create(
                                                Box::new(|_| Ok(())),
                                            ),
                                        );
                                    }
                                }
                            }
                        }
                    }
                    Ok(())
                }),
            ));
        }
    }

    pub fn apply_linux_extension_scripts(
        _tab_id: u64,
        _webview: &wry::WebView,
        _extensions: &[crate::state::ExtensionRecord],
        _is_private: bool,
    ) {
    }

    pub fn prepare_linux_memory_limits() {}

    #[cfg_attr(target_os = "windows", allow(dead_code))]
    pub fn optimize_linux_web_context(_webview: &wry::WebView, _conservative: bool) {}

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
        "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection,msEdgeShopping,msEdgeFollowableWebsites,msEdgeCollections,msEdgeSidePane,msEdgeWorkspaces,msEdgeWallet,HardwareMediaKeyHandling,WebBluetooth,WebUSB,WebSerial,WebHID,WebXR,Payments,SharedStorageAPI,FencedFrames,InterestCohort,Floc,PrivacySandboxAdsAPIs,BrowsingTopics,Fledge,AttributionReportingCrossAppWeb,ProtectedAudiences,Reporting,NetworkErrorLogging,FirstPartySets,RelatedWebsiteSets,OptimizationHints,OptimizationHintsFetching,NavigationPredictor,LoadingPredictor,MetricsReporting,HeavyAdIntervention,AutofillServerCommunication,SpareRendererForSitePerProcess,BackForwardCache,Prerender2,HttpsUpgrades,AsyncDns,DnsOverHttps,UseDnsHttpsSvcb,EncryptedClientHello --disable-background-networking --disable-component-update --disable-domain-reliability --disable-client-side-phishing-detection --disable-breakpad --disable-sync --no-pings --disk-cache-size=33554432 --media-cache-size=16777216 --num-raster-threads=2 --renderer-process-limit=3 --js-flags=--max-old-space-size=224 --process-per-site --webrtc-ip-handling-policy=disable_non_proxied_udp --proxy-server=socks5://{socks_addr} --host-resolver-rules=\"MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE localhost\""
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
    let raw_js = build_protection_init_script(policy, is_private);
    let sig = hash_script_sig(&raw_js);
    if let Ok(mut sigs) = policy.script_sigs.lock() {
        if sigs.get(&tab_id).copied() == Some(sig) {
            return;
        }
        sigs.insert(tab_id, sig);
    }
    let icore = webview.webview();
    if let Ok(mut map) = policy.script_ids.lock() {
        if let Some(old_id) = map.remove(&tab_id) {
            unsafe {
                let _ = icore.RemoveScriptToExecuteOnDocumentCreated(&HSTRING::from(old_id));
            }
        }
    }
    let init_js = HSTRING::from(raw_js);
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

        // Keep Edge's redundant tracking DB disabled when Obstruct Shield handles blocking in Rust
        if let Ok(wv13) = icore.cast::<ICoreWebView2_13>() {
            if let Ok(profile) = wv13.Profile() {
                if let Ok(p3) = profile.cast::<ICoreWebView2Profile3>() {
                    let level = if policy_snap.shield_mode != ShieldMode::Off {
                        COREWEBVIEW2_TRACKING_PREVENTION_LEVEL_NONE
                    } else {
                        COREWEBVIEW2_TRACKING_PREVENTION_LEVEL_BALANCED
                    };
                    let _ = p3.SetPreferredTrackingPreventionLevel(level);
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

        let top_host_cache: Arc<RwLock<Option<String>>> = Arc::new(RwLock::new(None));
        {
            let mut token = 0i64;
            let top_src = top_host_cache.clone();
            let _ = icore.add_SourceChanged(
                &SourceChangedEventHandler::create(Box::new(move |wv, _| {
                    if let Some(w) = wv {
                        let mut src_ptr = PWSTR::null();
                        if w.Source(&mut src_ptr).is_ok() {
                            let src = take_pwstr(src_ptr);
                            if let Ok(mut g) = top_src.write() {
                                *g = security::extract_host(&src);
                            }
                        }
                    }
                    Ok(())
                })),
                &mut token,
            );
        }

        // Network-level blocker + DNT + Accept-Language + Cookie + Script blocking (http/https/ws/wss only to skip data:/blob:/internal COM roundtrips)
        let filter_ok = if let Ok(wv22) = icore.cast::<ICoreWebView2_22>() {
            let mut ok = true;
            for pat in [w!("http://*"), w!("https://*"), w!("ws://*"), w!("wss://*")] {
                ok &= wv22
                    .AddWebResourceRequestedFilterWithRequestSourceKinds(
                        pat,
                        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL,
                        COREWEBVIEW2_WEB_RESOURCE_REQUEST_SOURCE_KINDS_ALL,
                    )
                    .is_ok();
            }
            ok
        } else {
            let mut ok = true;
            for pat in [w!("http://*"), w!("https://*"), w!("ws://*"), w!("wss://*")] {
                ok &= icore
                    .AddWebResourceRequestedFilter(pat, COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL)
                    .is_ok();
            }
            ok
        };

        if filter_ok {
            let mut token = 0i64;
            let proxy_res = proxy.clone();
            let env_res = env.clone();
            let policy_res = policy.clone();
            let top_res = top_host_cache.clone();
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
                    if !(req_uri.starts_with("https://")
                        || req_uri.starts_with("http://")
                        || req_uri.starts_with("wss://")
                        || req_uri.starts_with("ws://"))
                    {
                        return Ok(());
                    }

                    let mut top_host = top_res.read().ok().and_then(|g| g.clone());
                    if top_host.is_none() {
                        top_host = wv.as_ref().and_then(|w| {
                            let mut src_ptr = PWSTR::null();
                            w.Source(&mut src_ptr).ok()?;
                            let src = take_pwstr(src_ptr);
                            let h = security::extract_host(&src);
                            if let Ok(mut g) = top_res.write() {
                                *g = h.clone();
                            }
                            h
                        });
                    }

                    let mut ctx = COREWEBVIEW2_WEB_RESOURCE_CONTEXT::default();
                    let _ = args.ResourceContext(&mut ctx);

                    let Ok(snap) = policy_res.read() else {
                        return Ok(());
                    };
                    let site_paused = top_host
                        .as_deref()
                        .map(|h| snap.paused_hosts.contains(h))
                        .unwrap_or(false);

                    // Drop <a ping> and CSP violation telemetry reports
                    if snap.shield_mode != ShieldMode::Off
                        && !site_paused
                        && (ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_PING
                            || ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_CSP_VIOLATION_REPORT)
                    {
                        drop(snap);
                        if let Ok(resp) = env_res.CreateWebResourceResponse(
                            None,
                            204,
                            w!("Blocked by Obstruct"),
                            w!("Content-Type: text/plain"),
                        ) {
                            let _ = args.SetResponse(&resp);
                        }
                        return Ok(());
                    }

                    let site_block_scripts = snap.block_scripts
                        || top_host
                            .as_deref()
                            .map(|h| snap.site_script_blocks.contains(h))
                            .unwrap_or(false);

                    // Script blocking when active
                    if site_block_scripts
                        && !site_paused
                        && ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_SCRIPT
                    {
                        drop(snap);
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
                        drop(snap);
                        let resp_res = if security::is_youtube_or_ad_stub_target(&req_uri, top_host.as_deref()) {
                            let (status, reason, ctype, body): (i32, _, _, Option<&[u8]>) =
                                if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_SCRIPT {
                                    (
                                        200,
                                        w!("OK"),
                                        w!("Content-Type: application/javascript; charset=utf-8\r\nAccess-Control-Allow-Origin: *"),
                                        Some(b"/* */window.google_ad_status=1;"),
                                    )
                                } else if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_IMAGE {
                                    static GIF_1X1: [u8; 43] = [
                                        0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00,
                                        0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0x21,
                                        0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00,
                                        0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44,
                                        0x01, 0x00, 0x3b,
                                    ];
                                    (
                                        200,
                                        w!("OK"),
                                        w!("Content-Type: image/gif\r\nAccess-Control-Allow-Origin: *"),
                                        Some(GIF_1X1.as_slice()),
                                    )
                                } else if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_STYLESHEET {
                                    (
                                        200,
                                        w!("OK"),
                                        w!("Content-Type: text/css; charset=utf-8\r\nAccess-Control-Allow-Origin: *"),
                                        None,
                                    )
                                } else {
                                    (
                                        200,
                                        w!("OK"),
                                        w!("Content-Type: application/json; charset=utf-8\r\nAccess-Control-Allow-Origin: *"),
                                        Some(b"{}"),
                                    )
                                };
                            let stream = body.and_then(|bytes| SHCreateMemStream(Some(bytes)));
                            env_res.CreateWebResourceResponse(stream.as_ref(), status, reason, ctype)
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

                    let send_dnt = snap.send_dnt;
                    let strict_referrer = snap.strict_referrer;
                    let cookie_policy = snap.cookie_policy;
                    let lang_fp = snap.block_lang_fingerprint;
                    let is_media_or_static = matches!(
                        ctx,
                        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_MEDIA
                            | COREWEBVIEW2_WEB_RESOURCE_CONTEXT_IMAGE
                            | COREWEBVIEW2_WEB_RESOURCE_CONTEXT_FONT
                            | COREWEBVIEW2_WEB_RESOURCE_CONTEXT_STYLESHEET
                            | COREWEBVIEW2_WEB_RESOURCE_CONTEXT_TEXT_TRACK
                            | COREWEBVIEW2_WEB_RESOURCE_CONTEXT_SCRIPT
                    );
                    let accept_lang_opt = if !is_media_or_static && lang_fp {
                        Some(format_accept_language(&snap))
                    } else {
                        None
                    };
                    drop(snap);

                    let is_challenge_req =
                        security::is_cloudflare_or_challenge_url(&req_uri, top_host.as_deref());
                    let strip_cookie_all =
                        !site_paused && !is_challenge_req && cookie_policy == CookiePolicy::BlockAll;
                    let need_third_party_check = !site_paused
                        && !is_challenge_req
                        && (strict_referrer || cookie_policy == CookiePolicy::BlockThirdParty);
                    let is_third = if need_third_party_check {
                        let req_host = security::extract_host(&req_uri);
                        match (req_host.as_deref(), top_host.as_deref()) {
                            (Some(rh), Some(th)) => !security::is_same_site(rh, th),
                            _ => false,
                        }
                    } else {
                        false
                    };
                    let sanitize_ref = !site_paused && !is_challenge_req && strict_referrer && is_third;
                    let strip_cookie = strip_cookie_all
                        || (!site_paused
                            && !is_challenge_req
                            && cookie_policy == CookiePolicy::BlockThirdParty
                            && is_third);

                    if (!is_media_or_static && !is_challenge_req) || sanitize_ref || strip_cookie {
                        if let Ok(headers) = req.Headers() {
                            if !is_media_or_static && !is_challenge_req {
                                if send_dnt {
                                    let _ = headers.SetHeader(w!("DNT"), w!("1"));
                                    let _ = headers.SetHeader(w!("Sec-GPC"), w!("1"));
                                }
                                if let Some(lang) = accept_lang_opt {
                                    let accept_lang = HSTRING::from(lang);
                                    let _ = headers.SetHeader(w!("Accept-Language"), &accept_lang);
                                }
                                for hdr in [w!("X-Client-Data"), w!("Save-Data")] {
                                    let _ = headers.RemoveHeader(hdr);
                                }
                                if ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_DOCUMENT {
                                    for hdr in [
                                        w!("X-Forwarded-For"),
                                        w!("Forwarded"),
                                        w!("X-Real-IP"),
                                        w!("Client-IP"),
                                        w!("X-Client-IP"),
                                        w!("True-Client-IP"),
                                        w!("Via"),
                                    ] {
                                        let _ = headers.RemoveHeader(hdr);
                                    }
                                }
                            }
                            if sanitize_ref {
                                let mut ref_ptr = PWSTR::null();
                                if headers.GetHeader(w!("Referer"), &mut ref_ptr).is_ok() {
                                    let raw_ref = take_pwstr(ref_ptr);
                                    if let Some(orig) = security::origin_only_referer(&raw_ref) {
                                        let h_orig = HSTRING::from(orig);
                                        let _ = headers.SetHeader(w!("Referer"), &h_orig);
                                    } else {
                                        let _ = headers.RemoveHeader(w!("Referer"));
                                    }
                                }
                            }
                            if strip_cookie {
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

        // HistoryChanged keeps SPA URLs, top_host cache & navigation buttons synced
        {
            let mut token = 0i64;
            let proxy_hist = proxy.clone();
            let top_hist = top_host_cache;
            let _ = icore.add_HistoryChanged(
                &HistoryChangedEventHandler::create(Box::new(move |wv, _| {
                    let Some(wv) = wv else { return Ok(()) };
                    let mut src_ptr = PWSTR::null();
                    let url = if wv.Source(&mut src_ptr).is_ok() {
                        take_pwstr(src_ptr)
                    } else {
                        String::new()
                    };
                    if let Ok(mut g) = top_hist.write() {
                        *g = security::extract_host(&url);
                    }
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

        // HTML5 element / video fullscreen state sync
        {
            let mut tok_fs = 0i64;
            let proxy_fs = proxy.clone();
            let _ = icore.add_ContainsFullScreenElementChanged(
                &ContainsFullScreenElementChangedEventHandler::create(Box::new(move |wv, _| {
                    let Some(wv) = wv else { return Ok(()) };
                    let mut fs = BOOL::default();
                    if wv.ContainsFullScreenElement(&mut fs).is_ok() {
                        let _ = proxy_fs.send_event(BrowserEvent::FullscreenChanged {
                            tab_id,
                            fullscreen: fs.as_bool(),
                        });
                    }
                    Ok(())
                })),
                &mut tok_fs,
            );
        }

        // Background link open detector (middle-click / Ctrl+click)
        {
            let mut tok_msg = 0i64;
            let policy_msg = policy.clone();
            let _ = icore.add_WebMessageReceived(
                &WebMessageReceivedEventHandler::create(Box::new(move |_, args| {
                    let Some(args) = args else { return Ok(()) };
                    let mut msg_ptr = PWSTR::null();
                    if args.TryGetWebMessageAsString(&mut msg_ptr).is_ok() {
                        let msg = take_pwstr(msg_ptr);
                        if msg == "__obstruct_bg_open__" {
                            mark_tab_bg_click(&policy_msg, tab_id);
                        }
                    }
                    Ok(())
                })),
                &mut tok_msg,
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
                    (true, true, false, 0x53) => Some(ShortcutAction::TakeScreenshot), // Ctrl+Shift+S
                    (true, true, false, 0x50) => Some(ShortcutAction::ExportPdf), // Ctrl+Shift+P
                    (true, true, false, 0x52) => Some(ShortcutAction::ToggleScreenRecord), // Ctrl+Shift+R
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
        CacheModel, CookieAcceptPolicy, CookieManagerExt, LoadEvent, MemoryPressureSettings,
        SettingsExt, UserContentInjectedFrames, UserContentManagerExt, UserScript,
        UserScriptInjectionTime, UserStyleLevel, UserStyleSheet, WebContextExt as WkWebContextExt,
        WebViewExt, WebsiteDataManager, WebsiteDataManagerExt,
    };
    use wry::WebViewExtUnix;

    thread_local! {
        static LINUX_TAB_SCRIPTS: RefCell<HashMap<u64, UserScript>> = RefCell::new(HashMap::new());
        static LINUX_EXT_SCRIPTS: RefCell<HashMap<u64, (Vec<UserScript>, Vec<UserStyleSheet>)>> = RefCell::new(HashMap::new());
    }

    pub fn is_bg_modifier_or_middle_down() -> bool {
        false
    }

    pub fn capture_webview_screenshot(
        tab_id: u64,
        webview: &wry::WebView,
        dest: std::path::PathBuf,
        proxy: EventLoopProxy<BrowserEvent>,
        request_id: Option<u64>,
    ) {
        use gtk::prelude::WidgetExt;
        if let Some(parent) = dest.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let wk = webview.webview();
        let w = wk.allocated_width().max(1);
        let h = wk.allocated_height().max(1);
        let dest_c = dest.clone();
        wk.snapshot(
            webkit2gtk::SnapshotRegion::Visible,
            webkit2gtk::SnapshotOptions::NONE,
            None::<&webkit2gtk::gio::Cancellable>,
            move |res| {
                let outcome = match res {
                    Ok(surface) => gdk::pixbuf_get_from_surface(&surface, 0, 0, w, h)
                        .ok_or_else(|| "Falha ao converter superfície WebKit para imagem".to_string())
                        .and_then(|pb| {
                            pb.savev(&dest_c, "png", &[])
                                .map_err(|e| format!("PNG write: {e}"))
                        }),
                    Err(e) => Err(format!("Snapshot WebKit: {e}")),
                };
                let _ = proxy.send_event(BrowserEvent::CaptureCompleted {
                    tab_id,
                    kind: "screenshot".to_string(),
                    path: dest_c.to_string_lossy().to_string(),
                    success: outcome.is_ok(),
                    error: outcome.err(),
                    request_id,
                });
            },
        );
    }

    pub fn export_webview_pdf(
        tab_id: u64,
        webview: &wry::WebView,
        dest: std::path::PathBuf,
        proxy: EventLoopProxy<BrowserEvent>,
        request_id: Option<u64>,
    ) {
        use webkit2gtk::PrintOperationExt;
        if let Some(parent) = dest.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let wk = webview.webview();
        let settings = gtk::PrintSettings::new();
        settings.set_printer("Print to File");
        settings.set("output-file-format", Some("pdf"));
        let abs = std::fs::canonicalize(dest.parent().unwrap_or(Path::new(".")))
            .unwrap_or_else(|_| dest.parent().unwrap_or(Path::new(".")).to_path_buf())
            .join(dest.file_name().unwrap_or_default());
        let uri = format!("file://{}", abs.to_string_lossy());
        settings.set("output-uri", Some(&uri));
        let op = webkit2gtk::PrintOperation::new(&wk);
        op.set_print_settings(&settings);
        let dest_s = dest.to_string_lossy().to_string();
        let failed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let err_msg = std::sync::Arc::new(std::sync::Mutex::new(None::<String>));
        let failed_w = failed.clone();
        let err_w = err_msg.clone();
        op.connect_failed(move |_, err| {
            failed_w.store(true, std::sync::atomic::Ordering::SeqCst);
            if let Ok(mut g) = err_w.lock() {
                *g = Some(err.to_string());
            }
        });
        op.connect_finished(move |_| {
            let ok = !failed.load(std::sync::atomic::Ordering::SeqCst);
            let error = err_msg.lock().ok().and_then(|g| g.clone());
            let _ = proxy.send_event(BrowserEvent::CaptureCompleted {
                tab_id,
                kind: "pdf".to_string(),
                path: dest_s.clone(),
                success: ok,
                error,
                request_id,
            });
        });
        op.print();
    }

    pub fn eval_webview_json(
        webview: &wry::WebView,
        script: &str,
        request_id: u64,
        proxy: EventLoopProxy<BrowserEvent>,
    ) {
        let wrapped = format!(
            "(function(){{ try {{ var __r = (function(){{ return ({script}); }})(); window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.obstructEval && window.webkit.messageHandlers.obstructEval.postMessage(JSON.stringify({{id:{request_id}, ok:true, data: __r === undefined ? null : __r}})); }} catch(e) {{ window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.obstructEval && window.webkit.messageHandlers.obstructEval.postMessage(JSON.stringify({{id:{request_id}, ok:false, err:String(e)}})); }} }})();"
        );
        if let Err(e) = webview.evaluate_script(&wrapped) {
            let _ = proxy.send_event(BrowserEvent::AgentEvalCompleted {
                request_id,
                result: Err(format!("{e}")),
            });
        }
    }

    pub fn prepare_linux_memory_limits() {
        if !gtk::is_initialized() {
            return;
        }
        let mut mps = MemoryPressureSettings::new();
        mps.set_memory_limit(224);
        mps.set_conservative_threshold(0.45);
        mps.set_strict_threshold(0.70);
        mps.set_kill_threshold(0.95);
        mps.set_poll_interval(5.0);
        WebsiteDataManager::set_memory_pressure_settings(&mut mps);
    }

    pub fn optimize_linux_web_context(webview: &wry::WebView, conservative: bool) {
        if let Some(ctx) = WebViewExt::context(&webview.webview()) {
            ctx.set_cache_model(if conservative {
                CacheModel::DocumentViewer
            } else {
                CacheModel::DocumentBrowser
            });
        }
    }

    pub fn bring_webview_to_front(webview: &wry::WebView) {
        use gtk::prelude::WidgetExt;
        if let Some(win) = webview.webview().window() {
            win.raise();
        }
    }

    pub fn focus_webview(webview: &wry::WebView) {
        use gtk::prelude::WidgetExt;
        webview.webview().grab_focus();
    }

    pub fn attach_content_focus_listener(
        webview: &wry::WebView,
        proxy: EventLoopProxy<BrowserEvent>,
    ) {
        use gtk::prelude::WidgetExt;
        webview.webview().connect_focus_in_event(move |_, _| {
            let _ = proxy.send_event(BrowserEvent::ContentFocused);
            glib::Propagation::Proceed
        });
    }

    pub fn sync_profile_extensions(
        _webview: &wry::WebView,
        _desired: &[crate::state::ExtensionRecord],
        _is_private: bool,
        _proxy: EventLoopProxy<BrowserEvent>,
    ) {
    }

    pub fn enable_profile_extension(
        _webview: &wry::WebView,
        _runtime_id: &str,
        _folder_id: &str,
        _name: &str,
        _enabled: bool,
    ) {
    }

    pub fn remove_profile_extension(
        _webview: &wry::WebView,
        _runtime_id: &str,
        _folder_id: &str,
        _name: &str,
    ) {
    }

    fn pattern_to_webkit_match(pat: &str) -> String {
        if pat == "<all_urls>" {
            "https://*/*".to_string()
        } else {
            pat.to_string()
        }
    }

    pub fn apply_linux_extension_scripts(
        tab_id: u64,
        webview: &wry::WebView,
        extensions: &[crate::state::ExtensionRecord],
        is_private: bool,
    ) {
        let wk = webview.webview();
        let Some(mgr) = wk.user_content_manager() else {
            return;
        };
        LINUX_EXT_SCRIPTS.with(|map| {
            if let Some((old_js, old_css)) = map.borrow_mut().remove(&tab_id) {
                for s in old_js {
                    mgr.remove_script(&s);
                }
                for st in old_css {
                    mgr.remove_style_sheet(&st);
                }
            }
            let active: Vec<crate::state::ExtensionRecord> = extensions
                .iter()
                .filter(|e| e.enabled && (!is_private || e.allow_incognito))
                .cloned()
                .collect();
            if active.is_empty() {
                return;
            }
            let rules = crate::extensions::collect_content_scripts(&active);
            let mut added_js = Vec::new();
            let mut added_css = Vec::new();

            // Lightweight chrome.runtime / chrome.storage compatibility shim for WebKit content scripts
            let shim = r#"(function(){
  if (!window.chrome) window.chrome = {};
  if (!window.chrome.runtime) {
    window.chrome.runtime = {
      id: 'obstruct-webkit-compat',
      getManifest: function(){ return {}; },
      getURL: function(p){ return String(p || ''); },
      sendMessage: function(_, cb){ if (typeof cb === 'function') cb(); return Promise.resolve(); },
      onMessage: { addListener: function(){}, removeListener: function(){} }
    };
  }
  if (!window.chrome.storage) {
    const mk = () => ({
      get: function(k, cb){ if (typeof cb === 'function') cb({}); return Promise.resolve({}); },
      set: function(o, cb){ if (typeof cb === 'function') cb(); return Promise.resolve(); }
    });
    window.chrome.storage = { local: mk(), sync: mk(), session: mk() };
  }
})();"#;
            let shim_script = UserScript::new(
                shim,
                UserContentInjectedFrames::AllFrames,
                UserScriptInjectionTime::Start,
                &[],
                &[],
            );
            mgr.add_script(&shim_script);
            added_js.push(shim_script);

            for rule in rules {
                let mut allow_buf: Vec<String> = Vec::new();
                for m in &rule.matches {
                    if m == "<all_urls>" {
                        allow_buf.push("https://*/*".to_string());
                        allow_buf.push("http://*/*".to_string());
                    } else {
                        allow_buf.push(pattern_to_webkit_match(m));
                    }
                }
                let allow_refs: Vec<&str> = allow_buf.iter().map(String::as_str).collect();
                let block_refs: Vec<&str> = rule.exclude_matches.iter().map(String::as_str).collect();
                let frames = if rule.all_frames {
                    UserContentInjectedFrames::AllFrames
                } else {
                    UserContentInjectedFrames::TopFrame
                };
                let when = if rule.run_at_start {
                    UserScriptInjectionTime::Start
                } else {
                    UserScriptInjectionTime::End
                };

                for css_p in &rule.css_paths {
                    if let Ok(css_src) = std::fs::read_to_string(css_p) {
                        let sheet = UserStyleSheet::new(
                            &css_src,
                            frames,
                            UserStyleLevel::Author,
                            &allow_refs,
                            &block_refs,
                        );
                        mgr.add_style_sheet(&sheet);
                        added_css.push(sheet);
                    }
                }
                for js_p in &rule.js_paths {
                    if let Ok(js_src) = std::fs::read_to_string(js_p) {
                        let us = UserScript::new(&js_src, frames, when, &allow_refs, &block_refs);
                        mgr.add_script(&us);
                        added_js.push(us);
                    }
                }
            }

            map.borrow_mut().insert(tab_id, (added_js, added_css));
        });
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

    pub fn configure_shell_webview(webview: &wry::WebView, proxy: EventLoopProxy<BrowserEvent>) {
        use gtk::prelude::WidgetExt;
        let wk = webview.webview();
        let act_proxy = proxy.clone();
        wk.connect_key_press_event(move |_, ev| {
            use gdk::ModifierType;
            use gdk::keys::constants;
            let mods = ev.state();
            let ctrl = mods.contains(ModifierType::CONTROL_MASK);
            let shift = mods.contains(ModifierType::SHIFT_MASK);
            let alt = mods.contains(ModifierType::MOD1_MASK);
            let key = ev.keyval();
            if let Some(a) = map_gdk_shortcut(ctrl, shift, alt, key) {
                let _ = act_proxy.send_event(BrowserEvent::Shortcut(a));
                glib::Propagation::Stop
            } else {
                glib::Propagation::Proceed
            }
        });
        let _ = proxy;
    }

    pub fn refresh_tab_init_script(
        tab_id: u64,
        webview: &wry::WebView,
        policy: &ShieldPolicy,
        is_private: bool,
    ) {
        let src = build_protection_init_script(policy, is_private);
        let sig = hash_script_sig(&src);
        if let Ok(mut sigs) = policy.script_sigs.lock() {
            if sigs.get(&tab_id).copied() == Some(sig) {
                return;
            }
            sigs.insert(tab_id, sig);
        }
        let wk = webview.webview();
        let Some(mgr) = wk.user_content_manager() else {
            return;
        };
        LINUX_TAB_SCRIPTS.with(|map| {
            if let Some(old) = map.borrow_mut().remove(&tab_id) {
                mgr.remove_script(&old);
            }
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
            settings.set_enable_hyperlink_auditing(false);
            settings.set_enable_webrtc(!policy.block_webrtc_js);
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

            let policy_bg = policy.clone();
            mgr.connect_script_message_received(Some("obstructBgClick"), move |_, _| {
                mark_tab_bg_click(&policy_bg, tab_id);
            });
            mgr.register_script_message_handler("obstructBgClick");

            let proxy_eval = proxy.clone();
            mgr.connect_script_message_received(Some("obstructEval"), move |_, res| {
                if let Some(js) = res.js_value() {
                    let s = js.to_string();
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&s) {
                        let req_id = val.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
                        let ok = val.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
                        let result = if ok {
                            Ok(val
                                .get("data")
                                .map(|d| d.to_string())
                                .unwrap_or_else(|| "null".into()))
                        } else {
                            Err(val
                                .get("err")
                                .and_then(|e| e.as_str())
                                .unwrap_or("Eval error")
                                .to_string())
                        };
                        let _ = proxy_eval.send_event(BrowserEvent::AgentEvalCompleted {
                            request_id: req_id,
                            result,
                        });
                    }
                }
            });
            mgr.register_script_message_handler("obstructEval");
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

        let proxy_enter_fs = proxy.clone();
        wk.connect_enter_fullscreen(move |_| {
            let _ = proxy_enter_fs.send_event(BrowserEvent::FullscreenChanged {
                tab_id,
                fullscreen: true,
            });
            false
        });

        let proxy_leave_fs = proxy.clone();
        wk.connect_leave_fullscreen(move |_| {
            let _ = proxy_leave_fs.send_event(BrowserEvent::FullscreenChanged {
                tab_id,
                fullscreen: false,
            });
            false
        });
    }

    fn map_gdk_shortcut(
        ctrl: bool,
        shift: bool,
        alt: bool,
        key: gdk::keys::Key,
    ) -> Option<ShortcutAction> {
        use gdk::keys::constants;
        match (ctrl, shift, alt, key) {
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
            (true, true, false, constants::S | constants::s) => Some(ShortcutAction::TakeScreenshot),
            (true, true, false, constants::P | constants::p) => Some(ShortcutAction::ExportPdf),
            (true, true, false, constants::R | constants::r) => Some(ShortcutAction::ToggleScreenRecord),
            (false, false, false, constants::F7) => Some(ShortcutAction::ToggleCaretBrowsing),
            (false, false, false, constants::F11) => Some(ShortcutAction::ToggleFullscreen),
            (false, false, false, constants::F12) => Some(ShortcutAction::ToggleDevtools),
            _ => None,
        }
    }

    pub fn attach_gtk_shortcuts(gtk_win: &gtk::ApplicationWindow, proxy: EventLoopProxy<BrowserEvent>) {
        use gdk::ModifierType;
        use gtk::prelude::WidgetExt;

        gtk_win.connect_key_press_event(move |_, ev| {
            let mods = ev.state();
            let ctrl = mods.contains(ModifierType::CONTROL_MASK);
            let shift = mods.contains(ModifierType::SHIFT_MASK);
            let alt = mods.contains(ModifierType::MOD1_MASK);
            let key = ev.keyval();

            if let Some(a) = map_gdk_shortcut(ctrl, shift, alt, key) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protection_script_blocks_webrtc_and_anchor_ping_by_default() {
        let mut policy = ShieldPolicy::default();
        assert!(policy.block_webrtc_js);
        assert!(policy.strict_referrer);

        let js = build_protection_init_script(&policy, false);
        assert!(js.contains("blockWebrtc: true"));
        assert!(js.contains("RTCPeerConnection"));
        assert!(js.contains("HTMLAnchorElement"));
        assert!(js.contains("isChallengeCtx"));
        assert!(js.contains("signalBgOpen"));
        assert!(!js.contains("Obstruct Generic GPU"));
        assert!(!js.contains("navigator.connection"));

        policy.block_webrtc_js = false;
        let js_no_webrtc = build_protection_init_script(&policy, false);
        assert!(js_no_webrtc.contains("blockWebrtc: false"));
        assert!(js_no_webrtc.contains("HTMLAnchorElement"));
    }
}
