use std::collections::HashSet;
use std::sync::LazyLock;
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchEngine {
    DuckDuckGo,
    Startpage,
    Brave,
    Qwant,
    Google,
}

impl SearchEngine {
    pub fn search_url(self, query: &str) -> String {
        let encoded: String = url::form_urlencoded::byte_serialize(query.as_bytes()).collect();
        match self {
            SearchEngine::DuckDuckGo => format!("https://duckduckgo.com/?q={encoded}"),
            SearchEngine::Startpage => format!("https://www.startpage.com/do/search?q={encoded}"),
            SearchEngine::Brave => format!("https://search.brave.com/search?q={encoded}"),
            SearchEngine::Qwant => format!("https://www.qwant.com/?q={encoded}"),
            SearchEngine::Google => format!("https://www.google.com/search?q={encoded}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShieldMode {
    Off,
    Standard,
    Aggressive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CookiePolicy {
    AllowAll,
    BlockThirdParty,
    BlockAll,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebRtcPolicy {
    Default,
    DefaultPublicInterfaceOnly,
    DisableNonProxiedUdp,
}

impl WebRtcPolicy {
    pub fn flag_value(self) -> &'static str {
        match self {
            WebRtcPolicy::Default => "default",
            WebRtcPolicy::DefaultPublicInterfaceOnly => "default_public_interface_only",
            WebRtcPolicy::DisableNonProxiedUdp => "disable_non_proxied_udp",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryRetention {
    Never,
    Days7,
    Days30,
    ThreeMonths,
    Always,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityLevel {
    Internal,
    Private,
    Secure,
    Warning,
    Danger,
}

#[derive(Debug, Clone)]
pub enum NavigationDecision {
    Internal(String),
    Allow {
        url: String,
        upgraded_from_http: bool,
        punycode_warning: bool,
    },
    BlockWithWarning {
        target_url: String,
        reason_code: &'static str,
        title: String,
        detail: String,
        allow_override: bool,
    },
}

static BLOCKED_TRACKER_DOMAINS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    let mut set = HashSet::from([
        "doubleclick.net",
        "googlesyndication.com",
        "googleadservices.com",
        "google-analytics.com",
        "googletagmanager.com",
        "googletagservices.com",
        "adservice.google.com",
        "pagead2.googlesyndication.com",
        "analytics.google.com",
        "fundingchoicesmessages.google.com",
        "pixel.facebook.com",
        "an.facebook.com",
        "bat.bing.com",
        "c.bing.com",
        "clarity.ms",
        "vortex.data.microsoft.com",
        "watson.telemetry.microsoft.com",
        "events.data.microsoft.com",
        "settings-win.data.microsoft.com",
        "browser.events.data.msn.com",
        "ads.linkedin.com",
        "px.ads.linkedin.com",
        "ads-twitter.com",
        "analytics.twitter.com",
        "ads-api.twitter.com",
        "analytics.tiktok.com",
        "ads.tiktok.com",
        "business-api.tiktok.com",
        "ct.pinterest.com",
        "log.pinterest.com",
        "tr.snapchat.com",
        "sc-static.net",
        "alb.reddit.com",
        "events.redditmedia.com",
        "criteo.com",
        "criteo.net",
        "taboola.com",
        "outbrain.com",
        "pubmatic.com",
        "rubiconproject.com",
        "openx.net",
        "adnxs.com",
        "adsrvr.org",
        "casalemedia.com",
        "indexexchange.com",
        "bidswitch.net",
        "smartadserver.com",
        "spotxchange.com",
        "teads.tv",
        "sharethrough.com",
        "revcontent.com",
        "mgid.com",
        "yieldmo.com",
        "sovrn.com",
        "lijit.com",
        "mediavine.com",
        "adthrive.com",
        "ezoic.net",
        "amazon-adsystem.com",
        "media.net",
        "zedo.com",
        "adform.net",
        "adroll.com",
        "33across.com",
        "triplelift.com",
        "contextweb.com",
        "sonobi.com",
        "gumgum.com",
        "kargo.com",
        "undertone.com",
        "advertising.com",
        "quantserve.com",
        "scorecardresearch.com",
        "comscore.com",
        "omtrdc.net",
        "2o7.net",
        "demdex.net",
        "bluekai.com",
        "krxd.net",
        "rlcdn.com",
        "tapad.com",
        "addthis.com",
        "sharethis.com",
        "skimresources.com",
        "viglink.com",
        "hotjar.com",
        "hotjar.io",
        "mouseflow.com",
        "luckyorange.com",
        "crazyegg.com",
        "fullstory.com",
        "logrocket.com",
        "mixpanel.com",
        "mxpnl.com",
        "segment.io",
        "segment.com",
        "amplitude.com",
        "heapanalytics.com",
        "kissmetrics.com",
        "optimizely.com",
        "chartbeat.com",
        "newrelic.com",
        "nr-data.net",
        "fingerprintjs.com",
        "fpjs.io",
        "fpnpmcdn.net",
        "moatads.com",
        "doubleverify.com",
        "adsafeprotected.com",
        "app-measurement.com",
        "adjust.com",
        "appsflyer.com",
        "branch.io",
        "kochava.com",
        "singular.net",
        "flurry.com",
        "telemetry.mozilla.org",
        "incoming.telemetry.mozilla.org",
        "crashlytics.com",
        "adcolony.com",
        "applovin.com",
        "chartboost.com",
        "popads.net",
        "popcash.net",
        "propellerads.com",
        "exoclick.com",
        "juicyads.com",
        "trafficjunky.net",
        "coinhive.com",
        "coin-hive.com",
        "authedmine.com",
        "cryptoloot.pro",
        "crypto-loot.com",
        "jsecoin.com",
        "minero.cc",
        "webminepool.com",
        "monerominer.rocks",
        "ads.yahoo.com",
        "gemini.yahoo.com",
        "analytics.yahoo.com",
        "bingads.microsoft.com",
        "mc.yandex.ru",
        "mc.yandex.com",
        "sentry.io",
        "ingest.sentry.io",
        "browser.sentry-cdn.com",
        "bugsnag.com",
        "datadoghq.com",
        "browser-intake-datadoghq.com",
        "js.hs-scripts.com",
        "js.hs-analytics.net",
        "track.hubspot.com",
        "marketo.net",
        "mktoresp.com",
        "pardot.com",
        "intercom.io",
        "widget.intercom.io",
        "drift.com",
        "onesignal.com",
        "pushengage.com",
        "adsterra.com",
        "effectivegatecpm.com",
        "profitablecpmrate.com",
        "clickadu.com",
        "hilltopads.com",
        "monetag.com",
        "admaven.com",
        "adskeeper.com",
        "bidvertiser.com",
        "infolinks.com",
        "buysellads.com",
        "exosrv.com",
        "realsrv.com",
        "tsyndicate.com",
        "trafficstars.com",
        "adition.com",
        "yieldlab.net",
        "id5-sync.com",
        "sharedid.org",
        "pubcid.org",
        "liveramp.com",
        "permutive.com",
        "crwdcntrl.net",
        "confiant-integrations.net",
        "stats.wp.com",
        "pixel.wp.com",
        "us.i.posthog.com",
        "eu.i.posthog.com",
        "edge.fullstory.com",
        "rs.fullstory.com",
        "pendo.io",
        "cdn.pendo.io",
        "ads.reddit.com",
        "pixel-config.reddit.com",
        "r2d2-cdn.tiktokv.com",
        "browser-intake-us5-datadoghq.com",
    ]);
    set.extend(crate::blocklist::EXTENDED_TRACKER_DOMAINS.iter().copied());
    set
});

pub fn total_blocked_domains_count() -> usize {
    BLOCKED_TRACKER_DOMAINS.len()
        + BR_REGIONAL_FILTERS.len()
        + YOUTUBE_AD_DOMAINS.len()
        + CMP_ANNOYANCE_DOMAINS.len()
        + EXTRA_MALWARE_DOMAINS.len()
}

static BR_REGIONAL_FILTERS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    HashSet::from([
        "tail.digital",
        "tailtarget.com",
        "navegg.com",
        "ad.uol.com.br",
        "tm.uol.com.br",
        "clicklogger.com.br",
        "rdstation.com.br",
        "dinamize.com",
        "lomadee.com",
        "afilio.com.br",
    ])
});

static YOUTUBE_AD_DOMAINS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    HashSet::from([
        "googleads.g.doubleclick.net",
        "static.doubleclick.net",
        "pubads.g.doubleclick.net",
        "securepubads.g.doubleclick.net",
        "stats.g.doubleclick.net",
        "cm.g.doubleclick.net",
        "m.doubleclick.net",
        "ad.doubleclick.net",
        "mediavisor.doubleclick.net",
        "adclick.g.doubleclick.net",
        "doubleclick.net",
        "2mdn.net",
        "s0.2mdn.net",
        "tpc.googlesyndication.com",
        "pagead2.googlesyndication.com",
        "ade.googlesyndication.com",
        "partner.googleadservices.com",
        "googlesyndication.com",
        "imasdk.googleapis.com",
        "ads.youtube.com",
        "innovid.com",
        "serving-sys.com",
        "googleadservices.com",
        "adservice.google.com",
        "adservice.google.com.br",
    ])
});

static CMP_ANNOYANCE_DOMAINS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    HashSet::from([
        "cookielaw.org",
        "onetrust.com",
        "cookiebot.com",
        "consent.cookiebot.com",
        "trustarc.com",
        "quantcast.mgr.consensu.org",
        "didomi.io",
        "usercentrics.eu",
        "osano.com",
        "iubenda.com",
        "termly.io",
        "adopt.com.br",
    ])
});

static EXTRA_MALWARE_DOMAINS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    HashSet::from([
        "malware-test.example",
        "iplogger.org",
        "iplogger.com",
        "iplogger.ru",
        "ezstat.ru",
        "iplis.ru",
        "02ip.ru",
        "grabify.link",
        "blasze.com",
        "2no.co",
        "yip.su",
        "bmwforum.co",
        "lovebird.guru",
        "trulove.guru",
        "dateing.club",
        "otherhalf.life",
    ])
});

static FACEBOOK_EMBED_DOMAINS: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| HashSet::from(["connect.facebook.net", "fbcdn.net"]));

static X_EMBED_DOMAINS: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| HashSet::from(["platform.twitter.com", "syndication.twitter.com", "platform.x.com"]));

static LINKEDIN_EMBED_DOMAINS: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| HashSet::from(["platform.linkedin.com", "snap.licdn.com"]));

static TRACKING_PARAMS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    HashSet::from([
        "utm_source",
        "utm_medium",
        "utm_campaign",
        "utm_term",
        "utm_content",
        "utm_id",
        "utm_source_platform",
        "utm_creative_format",
        "utm_marketing_tactic",
        "fbclid",
        "gclid",
        "gclsrc",
        "dclid",
        "msclkid",
        "yclid",
        "mc_cid",
        "mc_eid",
        "igshid",
        "_hsenc",
        "_hsmi",
        "mkt_tok",
        "vero_id",
        "wickedid",
        "oly_enc_id",
        "oly_anon_id",
        "rb_clickid",
        "s_cid",
        "_ga",
        "_gl",
        "twclid",
        "ttclid",
        "li_fat_id",
        "igsh",
        "ref_src",
        "ref_url",
        "spm",
        "scm",
        "sc_channel",
        "sc_campaign",
        "sc_content",
        "sc_medium",
        "sc_outcome",
        "s_kwcid",
        "ef_id",
        "gad_source",
        "gbraid",
        "wbraid",
        "trk",
        "fb_action_ids",
        "fb_action_types",
        "fb_source",
        "epik",
        "irclickid",
        "utm_reader",
        "utm_name",
    ])
});

pub fn is_youtube_host(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    h == "youtube.com"
        || h.ends_with(".youtube.com")
        || h == "youtube-nocookie.com"
        || h.ends_with(".youtube-nocookie.com")
}

fn match_youtube_or_ad_path(req_host: &str, parsed: &Url) -> Option<String> {
    if let Some(matched) = match_host_in_set(req_host, &YOUTUBE_AD_DOMAINS) {
        return Some(matched.to_string());
    }

    let path = parsed.path().to_ascii_lowercase();
    if is_youtube_host(req_host)
        && (path.contains("/pagead/")
            || path.starts_with("/ptracking")
            || path.starts_with("/api/stats/ads")
            || path.starts_with("/api/stats/atr")
            || path.starts_with("/get_midroll_info")
            || path.starts_with("/pcs/activeview")
            || path.contains("/player/ad_break"))
    {
        return Some("youtube.com (ads)".to_string());
    }

    if (req_host == "googlevideo.com" || req_host.ends_with(".googlevideo.com"))
        && path.contains("/videoplayback")
    {
        let is_ad_stream = parsed.query_pairs().any(|(k, v)| {
            k == "oad" || k == "adformat" || (k == "ctier" && v.eq_ignore_ascii_case("l"))
        });
        if is_ad_stream {
            return Some("googlevideo.com (ads)".to_string());
        }
    }

    if (req_host == "google.com" || req_host.contains(".google."))
        && (path.contains("/pagead/") || path.starts_with("/aclk"))
    {
        return Some("google.com (ads)".to_string());
    }

    None
}

pub fn is_youtube_silent_ad_endpoint(raw_url: &str) -> bool {
    let Ok(parsed) = Url::parse(raw_url) else {
        return false;
    };
    let req_host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    let path = parsed.path().to_ascii_lowercase();
    (is_youtube_host(&req_host) || req_host.contains("doubleclick.net") || req_host.contains("googlesyndication.com"))
        && (path.contains("/pagead/")
            || path.starts_with("/ptracking")
            || path.starts_with("/api/stats/ads")
            || path.starts_with("/api/stats/atr")
            || path.starts_with("/get_midroll_info")
            || path.starts_with("/pcs/activeview")
            || path.contains("/player/ad_break"))
}

pub fn is_youtube_or_ad_stub_target(raw_url: &str, top_host: Option<&str>) -> bool {
    if is_youtube_silent_ad_endpoint(raw_url) {
        return true;
    }
    let Ok(parsed) = Url::parse(raw_url) else {
        return false;
    };
    let req_host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    if match_host_in_set(&req_host, &YOUTUBE_AD_DOMAINS).is_some() {
        return true;
    }
    top_host.is_some_and(is_youtube_host)
        && req_host != "googlevideo.com"
        && !req_host.ends_with(".googlevideo.com")
}

static ANTIBOT_CHALLENGE_DOMAINS: &[&str] = &[
    "challenges.cloudflare.com",
    "turnstile.com",
    "cf-assets.com",
    "hcaptcha.com",
    "recaptcha.net",
    "ddos-guard.net",
    "arkoselabs.com",
    "funcaptcha.com",
    "geetest.com",
    "captcha-delivery.com",
    "datadome.co",
];

pub fn is_antibot_challenge_host(host: &str) -> bool {
    let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    ANTIBOT_CHALLENGE_DOMAINS
        .iter()
        .any(|d| norm == *d || (norm.ends_with(d) && norm.as_bytes().get(norm.len() - d.len() - 1) == Some(&b'.')))
}

pub fn is_cloudflare_or_challenge_url(raw_url: &str, top_host: Option<&str>) -> bool {
    let Ok(parsed) = Url::parse(raw_url) else {
        return false;
    };
    let req_host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    if is_antibot_challenge_host(&req_host) || top_host.is_some_and(is_antibot_challenge_host) {
        return true;
    }
    let path = parsed.path().to_ascii_lowercase();
    if path.contains("/cdn-cgi/challenge-platform") || path.contains("/cdn-cgi/l/chk_") {
        return true;
    }
    if parsed
        .query()
        .is_some_and(|q| q.to_ascii_lowercase().contains("__cf_chl_"))
    {
        return true;
    }
    (req_host == "www.google.com"
        || req_host == "google.com"
        || req_host == "www.gstatic.com")
        && path.contains("/recaptcha/")
}

pub fn origin_only_referer(raw_referer: &str) -> Option<String> {
    let parsed = Url::parse(raw_referer.trim()).ok()?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let host = parsed.host_str()?;
    let mut out = format!("{scheme}://{host}");
    if let Some(port) = parsed.port() {
        out.push(':');
        out.push_str(&port.to_string());
    }
    out.push('/');
    Some(out)
}

static DANGEROUS_EXTENSIONS: &[&str] = &[
    "exe", "msi", "msp", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh",
    "scr", "hta", "jar", "com", "pif", "reg", "lnk", "cpl", "dll", "sys", "iso", "img", "vhd",
    "vhdx", "appx", "msix",
];

pub fn is_dangerous_download(filename: &str) -> bool {
    let lower = filename.trim().to_ascii_lowercase();
    if let Some((_, ext)) = lower.rsplit_once('.') {
        return DANGEROUS_EXTENSIONS.contains(&ext);
    }
    false
}

fn match_host_in_set<'a>(host: &str, set: &HashSet<&'a str>) -> Option<&'a str> {
    let mut current = host;
    loop {
        if let Some(&matched) = set.get(current) {
            return Some(matched);
        }
        match current.find('.') {
            Some(pos) => current = &current[pos + 1..],
            None => break,
        }
    }
    None
}

fn match_custom_domain(host: &str, custom: &[String]) -> Option<String> {
    for rule in custom {
        let r = rule.trim().trim_start_matches("*.").to_ascii_lowercase();
        if r.is_empty() {
            continue;
        }
        if host == r || host.ends_with(&format!(".{r}")) {
            return Some(r);
        }
    }
    None
}

fn ends_with_ignore_ascii_case(haystack: &str, suffix: &str) -> bool {
    let hb = haystack.as_bytes();
    let sb = suffix.as_bytes();
    hb.len() >= sb.len() && hb[hb.len() - sb.len()..].eq_ignore_ascii_case(sb)
}

#[derive(Debug, Clone)]
pub struct ResourceEvalConfig<'a> {
    pub shield_mode: ShieldMode,
    pub site_paused: bool,
    pub filter_br: bool,
    pub filter_cmp: bool,
    pub filter_malware: bool,
    pub allow_fb_embeds: bool,
    pub allow_x_embeds: bool,
    pub allow_linkedin_embeds: bool,
    pub custom_domains: &'a [String],
}

/// Evaluates whether a subresource request should be blocked by Obstruct Shield.
pub fn should_block_resource(
    request_uri: &str,
    top_document_host: Option<&str>,
    cfg: &ResourceEvalConfig<'_>,
) -> Option<String> {
    let parsed = Url::parse(request_uri).ok()?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" && scheme != "ws" && scheme != "wss" {
        return None;
    }

    let req_host = parsed.host_str()?.trim_end_matches('.').to_ascii_lowercase();

    // Always enforce extra malware/IP-grabber domain protection unless site paused
    if cfg.filter_malware && !cfg.site_paused {
        if let Some(m) = match_host_in_set(&req_host, &EXTRA_MALWARE_DOMAINS) {
            return Some(m.to_string());
        }
    }

    // Social embed blocking (third-party only — never blocks visiting facebook.com/x.com/linkedin.com directly)
    let is_third_party = top_document_host
        .map(|top| !is_same_site(&req_host, top))
        .unwrap_or(false);

    if !cfg.site_paused && is_third_party {
        let on_meta = top_document_host
            .map(|t| {
                ends_with_ignore_ascii_case(t, "facebook.com")
                    || ends_with_ignore_ascii_case(t, "instagram.com")
                    || ends_with_ignore_ascii_case(t, "messenger.com")
            })
            .unwrap_or(false);
        let on_x = top_document_host
            .map(|t| {
                ends_with_ignore_ascii_case(t, "twitter.com") || ends_with_ignore_ascii_case(t, "x.com")
            })
            .unwrap_or(false);
        let on_linkedin = top_document_host
            .map(|t| ends_with_ignore_ascii_case(t, "linkedin.com"))
            .unwrap_or(false);

        if !cfg.allow_fb_embeds && !on_meta {
            if let Some(m) = match_host_in_set(&req_host, &FACEBOOK_EMBED_DOMAINS) {
                return Some(format!("{m} (social)"));
            }
            if req_host.ends_with("facebook.com") && parsed.path().contains("/plugins") {
                return Some("facebook.com/plugins".to_string());
            }
        }
        if !cfg.allow_x_embeds && !on_x {
            if let Some(m) = match_host_in_set(&req_host, &X_EMBED_DOMAINS) {
                return Some(format!("{m} (social)"));
            }
        }
        if !cfg.allow_linkedin_embeds && !on_linkedin {
            if let Some(m) = match_host_in_set(&req_host, &LINKEDIN_EMBED_DOMAINS) {
                return Some(format!("{m} (social)"));
            }
        }
    }

    if cfg.shield_mode == ShieldMode::Off || cfg.site_paused {
        return None;
    }

    if let Some(custom_hit) = match_custom_domain(&req_host, cfg.custom_domains) {
        return Some(custom_hit);
    }

    // Never interfere with Cloudflare Turnstile / anti-bot challenge widgets or scripts
    if is_cloudflare_or_challenge_url(request_uri, top_document_host) {
        return None;
    }

    if let Some(ad_hit) = match_youtube_or_ad_path(&req_host, &parsed) {
        return Some(ad_hit);
    }

    // Exact same first-party host is allowed unless matched by custom/ad rule above
    if let Some(top) = top_document_host {
        if req_host.eq_ignore_ascii_case(top) {
            return None;
        }
    }

    if let Some(matched) = match_host_in_set(&req_host, &BLOCKED_TRACKER_DOMAINS) {
        return Some(matched.to_string());
    }

    if cfg.filter_br {
        if let Some(matched) = match_host_in_set(&req_host, &BR_REGIONAL_FILTERS) {
            return Some(matched.to_string());
        }
    }

    if cfg.filter_cmp && is_third_party {
        if let Some(matched) = match_host_in_set(&req_host, &CMP_ANNOYANCE_DOMAINS) {
            return Some(matched.to_string());
        }
    }

    // Aggressive heuristics for third-party beacons, ad frames and telemetry scripts
    if cfg.shield_mode == ShieldMode::Aggressive && is_third_party {
        let path = parsed.path().to_ascii_lowercase();
        if path.contains("/fbevents.js")
            || path.contains("/gtag/js")
            || path.contains("/gtm.js")
            || path.contains("/analytics.js")
            || path.contains("/telemetry")
            || path.contains("/pagead/")
            || path.contains("/doubleclick/")
            || path.ends_with("/pixel.gif")
            || path.ends_with("/beacon")
            || path.ends_with("/beacon.js")
            || path.ends_with("/ads.js")
            || path.ends_with("/prebid.js")
            || path.ends_with("/collect")
        {
            return Some(format!("{req_host} (agressivo)"));
        }
    }

    None
}

fn registrable_pair(host: &str) -> Option<(&str, &str)> {
    let h = host.trim_end_matches('.');
    let dot2 = h.rfind('.')?;
    let tld = &h[dot2 + 1..];
    let prefix = &h[..dot2];
    let sld = match prefix.rfind('.') {
        Some(dot1) => &prefix[dot1 + 1..],
        None => prefix,
    };
    if sld.is_empty() || tld.is_empty() {
        None
    } else {
        Some((sld, tld))
    }
}

pub fn is_same_site(a: &str, b: &str) -> bool {
    let a = a.trim_end_matches('.');
    let b = b.trim_end_matches('.');
    if a.eq_ignore_ascii_case(b) {
        return true;
    }
    match (registrable_pair(a), registrable_pair(b)) {
        (Some((sa, ta)), Some((sb, tb))) => {
            sa.eq_ignore_ascii_case(sb) && ta.eq_ignore_ascii_case(tb)
        }
        _ => false,
    }
}

/// Unwraps common bounce/redirect tracking URLs (google.com/url, l.facebook.com/l.php, safelinks, etc.).
pub fn unwrap_tracking_redirect(raw_url: &str) -> String {
    let Ok(parsed) = Url::parse(raw_url) else {
        return raw_url.to_string();
    };
    let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    let path = parsed.path().to_ascii_lowercase();

    let target_param = if host.ends_with("google.com") && path == "/url" {
        Some(&["q", "url"][..])
    } else if (host == "l.facebook.com"
        || host == "lm.facebook.com"
        || host == "l.instagram.com"
        || host == "l.messenger.com")
        && (path == "/l.php" || path == "/")
    {
        Some(&["u"][..])
    } else if host == "out.reddit.com" {
        Some(&["url"][..])
    } else if host == "vk.com" && path == "/away.php" {
        Some(&["to"][..])
    } else if host == "steamcommunity.com" && path.starts_with("/linkfilter") {
        Some(&["url", "u"][..])
    } else if host.ends_with("safelinks.protection.outlook.com") {
        Some(&["url"][..])
    } else {
        None
    };

    if let Some(keys) = target_param {
        for (k, v) in parsed.query_pairs() {
            if keys.contains(&k.as_ref())
                && (v.starts_with("https://") || v.starts_with("http://"))
            {
                return v.into_owned();
            }
        }
    }

    raw_url.to_string()
}

/// Redirects common Google/Cloudflare AMP wrapper URLs to the canonical publisher URL.
pub fn de_amp_url(raw_url: &str) -> String {
    let Ok(mut parsed) = Url::parse(raw_url) else {
        return raw_url.to_string();
    };
    let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    let path = parsed.path().to_string();

    // https://www.google.com/amp/s/example.com/article -> https://example.com/article
    if host.contains("google.") && (path.starts_with("/amp/s/") || path.starts_with("/amp/")) {
        let rest = if let Some(r) = path.strip_prefix("/amp/s/") {
            format!("https://{r}")
        } else if let Some(r) = path.strip_prefix("/amp/") {
            format!("https://{r}")
        } else {
            return raw_url.to_string();
        };
        if Url::parse(&rest).is_ok() {
            return rest;
        }
    }

    // https://cdn.ampproject.org/c/s/example.com/article
    if host.ends_with("cdn.ampproject.org") && path.starts_with("/c/") {
        let rest = if let Some(r) = path.strip_prefix("/c/s/") {
            format!("https://{r}")
        } else if let Some(r) = path.strip_prefix("/c/") {
            format!("http://{r}")
        } else {
            return raw_url.to_string();
        };
        if Url::parse(&rest).is_ok() {
            return rest;
        }
    }

    // Strip ?amp=1 or ?amp
    if parsed.query().is_some() {
        let filtered: Vec<(String, String)> = parsed
            .query_pairs()
            .filter(|(k, _)| k != "amp")
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        if filtered.len() != parsed.query_pairs().count() {
            if filtered.is_empty() {
                parsed.set_query(None);
            } else {
                let mut ser = url::form_urlencoded::Serializer::new(String::new());
                for (k, v) in filtered {
                    ser.append_pair(&k, &v);
                }
                let q = ser.finish();
                parsed.set_query(Some(&q));
            }
            return parsed.to_string();
        }
    }

    raw_url.to_string()
}

/// Strips known tracking parameters (utm_*, fbclid, gclid, etc.) without touching functional query params.
pub fn strip_tracking_params(raw_url: &str) -> String {
    let Ok(mut parsed) = Url::parse(raw_url) else {
        return raw_url.to_string();
    };
    if parsed.query().is_none() {
        return raw_url.to_string();
    }

    let kept: Vec<(String, String)> = parsed
        .query_pairs()
        .filter(|(k, _)| {
            let kl = k.to_ascii_lowercase();
            !kl.starts_with("utm_") && !TRACKING_PARAMS.contains(kl.as_str())
        })
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    if kept.len() == parsed.query_pairs().count() {
        return raw_url.to_string();
    }

    if kept.is_empty() {
        parsed.set_query(None);
    } else {
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in kept {
            ser.append_pair(&k, &v);
        }
        let new_q = ser.finish();
        parsed.set_query(Some(&new_q));
    }
    parsed.to_string()
}

pub fn is_local_host(host: &str) -> bool {
    let h = host.trim_matches(['[', ']']).to_ascii_lowercase();
    h == "localhost"
        || h == "127.0.0.1"
        || h == "::1"
        || h.ends_with(".localhost")
        || h.starts_with("192.168.")
        || h.starts_with("10.")
}

pub fn has_punycode(host: &str) -> bool {
    host.split('.')
        .any(|label| label.to_ascii_lowercase().starts_with("xn--"))
}

pub fn looks_like_url_host(trimmed: &str) -> bool {
    let no_spaces = !trimmed.contains(char::is_whitespace);
    let host_part = trimmed.split('/').next().unwrap_or("");
    no_spaces
        && (host_part.eq_ignore_ascii_case("localhost")
            || host_part.to_ascii_lowercase().starts_with("localhost:")
            || (host_part.contains('.')
                && !host_part.starts_with('.')
                && !host_part.ends_with('.')))
}

/// Returns true when user input in an omnibox or search bar represents a web search query
/// rather than a direct URL or internal page.
pub fn is_search_query(input: &str) -> bool {
    let trimmed = input.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("obstruct://")
        || trimmed.starts_with("tor://")
        || trimmed.starts_with("about:")
    {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("javascript:")
        || lower.starts_with("vbscript:")
        || lower.starts_with("data:")
    {
        return false;
    }
    !looks_like_url_host(trimmed)
}

pub fn resolve_omnibox_input(input: &str, engine: SearchEngine) -> String {
    let mut trimmed = input.trim();
    if trimmed.is_empty() {
        return "obstruct://newtab".to_string();
    }
    if trimmed.starts_with("obstruct://") {
        return trimmed.to_string();
    }
    if let Some(rest) = trimmed.strip_prefix("tor://") {
        trimmed = rest;
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower == "about:blank"
        || lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("chrome-extension://")
        || lower.starts_with("extension://")
    {
        return trimmed.to_string();
    }

    if lower.starts_with("javascript:") || lower.starts_with("vbscript:") || lower.starts_with("data:") {
        return trimmed.to_string();
    }

    if looks_like_url_host(trimmed) {
        let host_part = trimmed.split('/').next().unwrap_or("");
        let base_host = host_part
            .split(':')
            .next()
            .unwrap_or(host_part)
            .to_ascii_lowercase();
        if is_local_host(&base_host) || base_host.ends_with(".onion") {
            return format!("http://{trimmed}");
        }
        return format!("https://{trimmed}");
    }

    engine.search_url(trimmed)
}

pub fn is_onion_url(raw_url: &str) -> bool {
    extract_host(raw_url)
        .map(|h| h.ends_with(".onion"))
        .unwrap_or(false)
}

pub struct NavigationEvalOpts<'a> {
    pub https_only: bool,
    pub strip_tracking_params: bool,
    pub de_amp: bool,
    pub unwrap_redirects: bool,
    pub tor_only_onion: bool,
    pub is_tor_tab: bool,
    pub http_exceptions: &'a HashSet<String>,
}

pub fn evaluate_navigation(raw_url: &str, opts: &NavigationEvalOpts<'_>) -> NavigationDecision {
    let trimmed = raw_url.trim();
    if trimmed.starts_with("obstruct://") {
        return NavigationDecision::Internal(trimmed.to_string());
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower == "about:blank"
        || lower.starts_with("chrome-extension://")
        || lower.starts_with("extension://")
    {
        return NavigationDecision::Allow {
            url: trimmed.to_string(),
            upgraded_from_http: false,
            punycode_warning: false,
        };
    }
    if lower.starts_with("javascript:")
        || lower.starts_with("vbscript:")
        || lower.starts_with("data:text/html")
    {
        return NavigationDecision::BlockWithWarning {
            target_url: trimmed.to_string(),
            reason_code: "dangerous_scheme",
            title: "Ação bloqueada por segurança".to_string(),
            detail: "O Obstruct bloqueou um endereço potencialmente perigoso (execução direta de script)."
                .to_string(),
            allow_override: false,
        };
    }

    let mut current = trimmed.to_string();
    if opts.unwrap_redirects {
        current = unwrap_tracking_redirect(&current);
    }
    if opts.de_amp {
        current = de_amp_url(&current);
    }
    if opts.strip_tracking_params {
        current = strip_tracking_params(&current);
    }

    let Ok(mut parsed) = Url::parse(&current) else {
        return NavigationDecision::BlockWithWarning {
            target_url: trimmed.to_string(),
            reason_code: "invalid_url",
            title: "Endereço inválido".to_string(),
            detail: "Não foi possível interpretar este endereço com segurança.".to_string(),
            allow_override: false,
        };
    };

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return NavigationDecision::BlockWithWarning {
            target_url: current,
            reason_code: "credential_url",
            title: "Possível tentativa de golpe (URL enganosa)".to_string(),
            detail: "Este endereço inclui usuário ou senha antes do domínio real — técnica comum em golpes de phishing."
                .to_string(),
            allow_override: false,
        };
    }

    let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    let puny = has_punycode(&host);

    if host.ends_with(".onion") && opts.tor_only_onion && !opts.is_tor_tab {
        return NavigationDecision::BlockWithWarning {
            target_url: current,
            reason_code: "onion_requires_tor",
            title: "Endereço .onion bloqueado fora de janela Tor".to_string(),
            detail: "Por segurança e privacidade de DNS, endereços .onion só podem ser resolvidos em uma aba Tor/SOCKS5."
                .to_string(),
            allow_override: false,
        };
    }

    if parsed.scheme() == "http" && !is_local_host(&host) && !host.ends_with(".onion") {
        if opts.https_only && !opts.http_exceptions.contains(&host) {
            let _ = parsed.set_scheme("https");
            return NavigationDecision::Allow {
                url: parsed.to_string(),
                upgraded_from_http: true,
                punycode_warning: puny,
            };
        }
    }

    NavigationDecision::Allow {
        url: parsed.to_string(),
        upgraded_from_http: false,
        punycode_warning: puny,
    }
}

pub fn extract_host(raw_url: &str) -> Option<String> {
    Url::parse(raw_url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_res_cfg<'a>(custom: &'a [String]) -> ResourceEvalConfig<'a> {
        ResourceEvalConfig {
            shield_mode: ShieldMode::Aggressive,
            site_paused: false,
            filter_br: true,
            filter_cmp: true,
            filter_malware: true,
            allow_fb_embeds: false,
            allow_x_embeds: false,
            allow_linkedin_embeds: false,
            custom_domains: custom,
        }
    }

    #[test]
    fn blocks_trackers_social_embeds_and_custom_rules() {
        let custom = vec!["meu-tracker.test".to_string()];
        let cfg = default_res_cfg(&custom);

        assert!(should_block_resource(
            "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js",
            Some("example.com"),
            &cfg
        )
        .is_some());
        assert!(should_block_resource(
            "https://connect.facebook.net/pt_BR/sdk.js",
            Some("noticias.com.br"),
            &cfg
        )
        .is_some());
        assert!(should_block_resource(
            "https://platform.twitter.com/widgets.js",
            Some("noticias.com.br"),
            &cfg
        )
        .is_some());
        assert!(should_block_resource(
            "https://sub.meu-tracker.test/beacon.js",
            Some("blog.com"),
            &cfg
        )
        .is_some());
        // Direct visit to facebook.com must work
        assert!(should_block_resource(
            "https://static.xx.fbcdn.net/rsrc.php/app.js",
            Some("www.facebook.com"),
            &cfg
        )
        .is_some() == false);
    }

    #[test]
    fn unwraps_tracking_redirects_and_de_amp() {
        assert_eq!(
            unwrap_tracking_redirect("https://www.google.com/url?q=https%3A%2F%2Fexample.org%2Fartigo&sa=U"),
            "https://example.org/artigo"
        );
        assert_eq!(
            unwrap_tracking_redirect("https://l.facebook.com/l.php?u=https%3A%2F%2Fnews.org%2Fok"),
            "https://news.org/ok"
        );
        assert_eq!(
            de_amp_url("https://www.google.com/amp/s/site.com.br/noticia"),
            "https://site.com.br/noticia"
        );
        assert_eq!(
            de_amp_url("https://site.com.br/noticia?amp=1&id=5"),
            "https://site.com.br/noticia?id=5"
        );
    }

    #[test]
    fn enforces_onion_protection_and_https_upgrade() {
        let ex = HashSet::new();
        let opts = NavigationEvalOpts {
            https_only: true,
            strip_tracking_params: true,
            de_amp: true,
            unwrap_redirects: true,
            tor_only_onion: true,
            is_tor_tab: false,
            http_exceptions: &ex,
        };
        assert!(matches!(
            evaluate_navigation("http://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/", &opts),
            NavigationDecision::BlockWithWarning {
                reason_code: "onion_requires_tor",
                ..
            }
        ));
        match evaluate_navigation("http://example.com/login?utm_source=x", &opts) {
            NavigationDecision::Allow {
                url,
                upgraded_from_http,
                ..
            } => {
                assert_eq!(url, "https://example.com/login");
                assert!(upgraded_from_http);
            }
            _ => panic!("expected HTTPS upgrade"),
        }
    }

    #[test]
    fn strips_params_and_detects_phishing_and_dangerous_files() {
        let ex = HashSet::new();
        let opts = NavigationEvalOpts {
            https_only: true,
            strip_tracking_params: true,
            de_amp: true,
            unwrap_redirects: true,
            tor_only_onion: true,
            is_tor_tab: false,
            http_exceptions: &ex,
        };
        assert!(matches!(
            evaluate_navigation("https://banco.com@evil.test/login", &opts),
            NavigationDecision::BlockWithWarning {
                reason_code: "credential_url",
                ..
            }
        ));
        assert!(has_punycode("xn--bnco-7qa.com"));
        assert!(is_dangerous_download("instalador.exe"));
        assert!(!is_dangerous_download("documento.pdf"));
        assert!(is_onion_url("http://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/"));
        assert_eq!(
            resolve_omnibox_input("EXAMPLE.ONION/wiki", SearchEngine::DuckDuckGo),
            "http://EXAMPLE.ONION/wiki"
        );
        assert_eq!(
            resolve_omnibox_input("tor://example.onion", SearchEngine::DuckDuckGo),
            "http://example.onion"
        );
    }

    #[test]
    fn blocks_youtube_and_google_ads_while_keeping_playback() {
        let custom: Vec<String> = Vec::new();
        let cfg = ResourceEvalConfig {
            shield_mode: ShieldMode::Aggressive,
            site_paused: false,
            filter_br: true,
            filter_cmp: true,
            filter_malware: true,
            allow_fb_embeds: false,
            allow_x_embeds: false,
            allow_linkedin_embeds: false,
            custom_domains: &custom,
        };
        // First-party YouTube ad endpoints must be blocked
        assert_eq!(
            should_block_resource(
                "https://www.youtube.com/pagead/adview?ai=123",
                Some("www.youtube.com"),
                &cfg
            )
            .as_deref(),
            Some("youtube.com (ads)")
        );
        assert_eq!(
            should_block_resource(
                "https://www.youtube.com/api/stats/ads?ns=yt",
                Some("www.youtube.com"),
                &cfg
            )
            .as_deref(),
            Some("youtube.com (ads)")
        );
        assert_eq!(
            should_block_resource(
                "https://www.youtube.com/get_midroll_info?v=abc",
                Some("www.youtube.com"),
                &cfg
            )
            .as_deref(),
            Some("youtube.com (ads)")
        );
        assert_eq!(
            should_block_resource(
                "https://www.youtube.com/youtubei/v1/player/ad_break",
                Some("www.youtube.com"),
                &cfg
            )
            .as_deref(),
            Some("youtube.com (ads)")
        );
        // googlevideo ad stream vs real playback
        assert_eq!(
            should_block_resource(
                "https://rr2---sn.googlevideo.com/videoplayback?expire=1&oad=1&ctier=L",
                Some("www.youtube.com"),
                &cfg
            )
            .as_deref(),
            Some("googlevideo.com (ads)")
        );
        assert!(should_block_resource(
            "https://rr2---sn.googlevideo.com/videoplayback?expire=1&itag=251&clen=5000",
            Some("www.youtube.com"),
            &cfg
        )
        .is_none());
        // Normal YouTube watch / player endpoints must remain allowed
        assert!(should_block_resource(
            "https://www.youtube.com/watch?v=e_AZc9e7CUU",
            Some("www.youtube.com"),
            &cfg
        )
        .is_none());
        assert!(should_block_resource(
            "https://www.youtube.com/youtubei/v1/player?prettyPrint=false",
            Some("www.youtube.com"),
            &cfg
        )
        .is_none());
        // DoubleClick / IMASDK blocked even under YouTube
        assert!(should_block_resource(
            "https://googleads.g.doubleclick.net/pagead/id",
            Some("www.youtube.com"),
            &cfg
        )
        .is_some());
    }

    #[test]
    fn blocks_ip_loggers_utm_prefixes_and_aggressive_tracker_paths() {
        let stripped = strip_tracking_params(
            "https://exemplo.com/post?utm_source=x&utm_custom_campaign=y&gbraid=z&id=42",
        );
        assert_eq!(stripped, "https://exemplo.com/post?id=42");

        let custom: Vec<String> = Vec::new();
        let cfg = ResourceEvalConfig {
            shield_mode: ShieldMode::Aggressive,
            site_paused: false,
            filter_br: true,
            filter_cmp: true,
            filter_malware: true,
            allow_fb_embeds: false,
            allow_x_embeds: false,
            allow_linkedin_embeds: false,
            custom_domains: &custom,
        };
        assert!(should_block_resource("https://grabify.link/track123", Some("exemplo.com"), &cfg).is_some());
        assert!(should_block_resource("https://static.ads-twitter.com/uwt.js", Some("exemplo.com"), &cfg).is_some());
        assert!(should_block_resource("https://metrics.exemplo.org/analytics.js", Some("exemplo.com"), &cfg).is_some());
        assert!(should_block_resource("https://exemplo.com/app.js", Some("exemplo.com"), &cfg).is_none());
        assert!(is_same_site("WWW.YouTube.com", "m.youtube.com."));
        assert!(!is_same_site("rr2---sn.googlevideo.com", "www.youtube.com"));

        assert!(is_youtube_or_ad_stub_target(
            "https://imasdk.googleapis.com/js/sdkloader/ima3.js",
            Some("www.youtube.com")
        ));
        assert!(is_youtube_or_ad_stub_target(
            "https://googleads.g.doubleclick.net/pagead/id",
            Some("www.youtube.com")
        ));
        assert!(!is_youtube_or_ad_stub_target(
            "https://rr2---sn.googlevideo.com/videoplayback?expire=1&oad=1",
            Some("www.youtube.com")
        ));

        assert!(is_antibot_challenge_host("challenges.cloudflare.com"));
        assert!(is_antibot_challenge_host("newassets.hcaptcha.com"));
        assert!(!is_antibot_challenge_host("evil-hcaptcha.com"));
        assert!(!is_antibot_challenge_host("sharemania.us"));

        assert_eq!(
            origin_only_referer("https://sharemania.us/threads/music.123/?page=2#top").as_deref(),
            Some("https://sharemania.us/")
        );
        assert_eq!(
            origin_only_referer("http://127.0.0.1:8080/path/test").as_deref(),
            Some("http://127.0.0.1:8080/")
        );
        assert_eq!(origin_only_referer("obstruct://home"), None);

        assert!(is_cloudflare_or_challenge_url(
            "https://example.com/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1",
            Some("example.com")
        ));
        assert!(is_cloudflare_or_challenge_url(
            "https://example.com/?__cf_chl_tk=abc123",
            Some("example.com")
        ));
        assert!(is_cloudflare_or_challenge_url(
            "https://challenges.cloudflare.com/turnstile/v0/api.js",
            Some("example.com")
        ));
        assert!(should_block_resource(
            "https://challenges.cloudflare.com/turnstile/v0/api.js",
            Some("example.com"),
            &cfg
        )
        .is_none());
        assert!(is_dangerous_download("payload.iso"));
        assert!(is_dangerous_download("disk.vhdx"));
        assert_eq!(
            unwrap_tracking_redirect("https://vk.com/away.php?to=https%3A%2F%2Fexample.org%2Fok"),
            "https://example.org/ok"
        );
        assert!(total_blocked_domains_count() >= 3500);
        assert!(should_block_resource("https://stats.doubleclick.net/r/collect", Some("example.com"), &cfg).is_some());
    }
}
