use crate::webview_ext::BrowserEvent;
use flate2::read::GzDecoder;
use std::io::Read;
use std::net::{SocketAddr, TcpStream};
#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tao::event_loop::EventLoopProxy;
#[cfg(target_os = "windows")]
use windows::Win32::Foundation::CloseHandle;
#[cfg(target_os = "windows")]
use windows::Win32::Networking::WinHttp::{
    WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_OPTION_REDIRECT_POLICY,
    WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS, WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders,
    WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption,
};
#[cfg(target_os = "windows")]
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
    TH32CS_SNAPPROCESS,
};
#[cfg(target_os = "windows")]
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    PROCESS_TERMINATE, QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
};
#[cfg(target_os = "windows")]
use windows::core::{HSTRING, PCWSTR, PWSTR, w};

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
#[cfg(target_os = "windows")]
const FALLBACK_TOR_BUNDLE_URL: &str =
    "https://dist.torproject.org/torbrowser/16.0.3/tor-expert-bundle-windows-x86_64-16.0.3.tar.gz";
#[cfg(not(target_os = "windows"))]
const FALLBACK_TOR_BUNDLE_URL: &str =
    "https://dist.torproject.org/torbrowser/16.0.3/tor-expert-bundle-linux-x86_64-16.0.3.tar.gz";

#[derive(Debug, Clone, serde::Serialize, Default)]
pub struct TorInstallState {
    pub running: bool,
    pub progress_msg: String,
    pub ready_addr: Option<String>,
    pub error: Option<String>,
}

pub struct TorProcessGuard {
    child: Option<Child>,
}

impl TorProcessGuard {
    pub fn new() -> Self {
        Self { child: None }
    }

    pub fn is_child_alive(&mut self) -> bool {
        if let Some(c) = &mut self.child {
            matches!(c.try_wait(), Ok(None))
        } else {
            false
        }
    }

    pub fn kill(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for TorProcessGuard {
    fn drop(&mut self) {
        self.kill();
    }
}

pub fn check_socks_port(addr: &str) -> bool {
    let trimmed = addr.trim();
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return TcpStream::connect_timeout(&sock, Duration::from_millis(220)).is_ok();
    }
    false
}

/// Checks user-configured address first, then standard Tor daemon (9050) and Tor Browser (9150).
pub fn find_reachable_tor_proxy(configured: &str) -> Option<String> {
    let mut candidates = Vec::new();
    let cfg = configured.trim();
    if !cfg.is_empty() {
        candidates.push(cfg.to_string());
    }
    for port in ["127.0.0.1:9050", "127.0.0.1:9150"] {
        if !candidates.iter().any(|c| c == port) {
            candidates.push(port.to_string());
        }
    }
    candidates.into_iter().find(|addr| check_socks_port(addr))
}

fn tor_bin_name() -> &'static str {
    if cfg!(target_os = "windows") { "tor.exe" } else { "tor" }
}

fn find_tor_in_subdirs(root: &Path, depth: u8) -> Option<PathBuf> {
    if !root.exists() {
        return None;
    }
    let bin = tor_bin_name();
    let direct = root.join(bin);
    if direct.is_file() {
        return Some(direct);
    }
    let nested = root.join("tor").join(bin);
    if nested.is_file() {
        return Some(nested);
    }
    if depth == 0 {
        return None;
    }
    if let Ok(entries) = std::fs::read_dir(root) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                if let Some(found) = find_tor_in_subdirs(&p, depth - 1) {
                    return Some(found);
                }
            }
        }
    }
    None
}

pub fn locate_tor_binary(data_dir: &Path) -> Option<PathBuf> {
    let mut search_roots = Vec::new();
    search_roots.push(data_dir.join("tor"));
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            search_roots.push(dir.join("tor"));
        }
    }
    #[cfg(target_os = "windows")]
    if let Some(local) = dirs::data_local_dir() {
        search_roots.push(local.join("Obstruct").join("tor"));
        search_roots.push(local.join("BraveSoftware").join("Brave-Browser").join("User Data").join("tor"));
        search_roots.push(local.join("Tor Browser").join("Browser").join("TorBrowser").join("Tor"));
    }
    #[cfg(target_os = "windows")]
    if let Some(desktop) = dirs::desktop_dir() {
        search_roots.push(desktop.join("Tor Browser").join("Browser").join("TorBrowser").join("Tor"));
    }
    #[cfg(target_os = "windows")]
    if let Ok(pf) = std::env::var("ProgramFiles") {
        search_roots.push(PathBuf::from(&pf).join("Tor Browser").join("Browser").join("TorBrowser").join("Tor"));
        search_roots.push(PathBuf::from(&pf).join("Tor"));
    }
    #[cfg(target_os = "windows")]
    search_roots.push(PathBuf::from(r"C:\Tor"));

    #[cfg(not(target_os = "windows"))]
    {
        search_roots.push(PathBuf::from("/usr/bin"));
        search_roots.push(PathBuf::from("/usr/sbin"));
        if let Some(local) = dirs::data_local_dir() {
            search_roots.push(local.join("Obstruct").join("tor"));
        }
    }

    for root in search_roots {
        if let Some(found) = find_tor_in_subdirs(&root, 2) {
            return Some(found);
        }
    }

    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(tor_bin_name());
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

pub fn stop_managed_tor_processes(data_dir: &Path) {
    let tor_root = data_dir.join("tor");
    #[cfg(target_os = "windows")]
    {
        let root_norm = tor_root.to_string_lossy().to_ascii_lowercase();
        unsafe {
            let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
                return;
            };
            let mut entry = PROCESSENTRY32W {
                dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            if Process32FirstW(snap, &mut entry).is_ok() {
                loop {
                    let exe_len = entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    let exe_name = String::from_utf16_lossy(&entry.szExeFile[..exe_len]);
                    if exe_name.eq_ignore_ascii_case("tor.exe") {
                        if let Ok(handle) = OpenProcess(
                            PROCESS_QUERY_LIMITED_INFORMATION
                                | PROCESS_TERMINATE
                                | PROCESS_SYNCHRONIZE,
                            false,
                            entry.th32ProcessID,
                        ) {
                            let mut buf = [0u16; 1024];
                            let mut len = buf.len() as u32;
                            if QueryFullProcessImageNameW(
                                handle,
                                PROCESS_NAME_FORMAT(0),
                                PWSTR(buf.as_mut_ptr()),
                                &mut len,
                            )
                            .is_ok()
                            {
                                let full =
                                    String::from_utf16_lossy(&buf[..len as usize]).to_ascii_lowercase();
                                if full.starts_with(&root_norm) {
                                    let _ = TerminateProcess(handle, 0);
                                    let _ = WaitForSingleObject(handle, 1500);
                                }
                            }
                            let _ = CloseHandle(handle);
                        }
                    }
                    if Process32NextW(snap, &mut entry).is_err() {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snap);
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Ok(entries) = std::fs::read_dir("/proc") {
            for ent in entries.flatten() {
                if let Ok(pid) = ent.file_name().to_string_lossy().parse::<i32>() {
                    if let Ok(target) = std::fs::read_link(ent.path().join("exe")) {
                        if target.starts_with(&tor_root) {
                            unsafe {
                                libc::kill(pid, libc::SIGTERM);
                            }
                        }
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }
    cleanup_old_tor_files(&tor_root);
}

fn cleanup_old_tor_files(dir: &Path) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for ent in entries.flatten() {
            let p = ent.path();
            if p.is_dir() {
                cleanup_old_tor_files(&p);
            } else if p.extension().and_then(|e| e.to_str()) == Some("old") {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
}

/// Ensures a Tor SOCKS5 proxy is listening, launching any locally available tor.exe if needed.
pub fn ensure_tor_proxy_running(
    configured_addr: &str,
    data_dir: &Path,
    guard: &mut TorProcessGuard,
) -> Option<String> {
    cleanup_old_tor_files(&data_dir.join("tor"));
    if let Some(live) = find_reachable_tor_proxy(configured_addr) {
        return Some(live);
    }

    let tor_exe = locate_tor_binary(data_dir)?;
    let target_addr = if configured_addr.trim().parse::<SocketAddr>().is_ok() {
        configured_addr.trim().to_string()
    } else {
        "127.0.0.1:9050".to_string()
    };

    if guard.is_child_alive() {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(5) {
            if check_socks_port(&target_addr) {
                return Some(target_addr);
            }
            if !guard.is_child_alive() {
                break;
            }
            std::thread::sleep(Duration::from_millis(120));
        }
    }

    guard.kill();
    stop_managed_tor_processes(data_dir);

    let state_dir = data_dir.join("tor_state");
    let _ = std::fs::create_dir_all(&state_dir);

    let mut cmd = Command::new(&tor_exe);
    cmd.args([
        "--SocksPort",
        &target_addr,
        "--DataDirectory",
        &state_dir.to_string_lossy(),
        "--CookieAuthentication",
        "0",
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    #[cfg(target_os = "windows")]
    cmd.creation_flags(CREATE_NO_WINDOW);

    if let Some(tor_dir) = tor_exe.parent() {
        cmd.current_dir(tor_dir);
        for candidate in [tor_dir.join("geoip"), tor_dir.join("..").join("data").join("geoip")] {
            if candidate.is_file() {
                cmd.args(["--GeoIPFile", &candidate.to_string_lossy()]);
                break;
            }
        }
        for candidate in [
            tor_dir.join("geoip6"),
            tor_dir.join("..").join("data").join("geoip6"),
        ] {
            if candidate.is_file() {
                cmd.args(["--GeoIPv6File", &candidate.to_string_lossy()]);
                break;
            }
        }
    }

    if let Ok(child) = cmd.spawn() {
        guard.child = Some(child);
        let deadline = Instant::now() + Duration::from_secs(8);
        while Instant::now() < deadline {
            if check_socks_port(&target_addr) {
                return Some(target_addr);
            }
            if !guard.is_child_alive() {
                break;
            }
            std::thread::sleep(Duration::from_millis(120));
        }
    }

    find_reachable_tor_proxy(&target_addr)
}

#[cfg(target_os = "windows")]
fn parse_https_url(url: &str) -> Option<(String, String)> {
    let rest = url.strip_prefix("https://")?;
    let (host, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), path.to_string()))
}

#[cfg(target_os = "windows")]
pub(crate) fn http_get_bytes(url: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    let (host, path) = parse_https_url(url).ok_or_else(|| "URL inválida".to_string())?;
    unsafe {
        let session = WinHttpOpen(
            w!("Obstruct/1.0"),
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        );
        if session.is_null() {
            return Err("Falha ao inicializar WinHTTP.".to_string());
        }

        let policy: u32 = WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS;
        let _ = WinHttpSetOption(
            Some(session as *const _),
            WINHTTP_OPTION_REDIRECT_POLICY,
            Some(std::slice::from_raw_parts(
                &policy as *const u32 as *const u8,
                std::mem::size_of::<u32>(),
            )),
        );

        let host_h = HSTRING::from(host.as_str());
        let path_h = HSTRING::from(path.as_str());
        let conn = WinHttpConnect(session, &host_h, 443, 0);
        if conn.is_null() {
            let _ = WinHttpCloseHandle(session);
            return Err(format!("Falha ao conectar em {host}."));
        }

        let req = WinHttpOpenRequest(
            conn,
            w!("GET"),
            &path_h,
            PCWSTR::null(),
            PCWSTR::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        );
        if req.is_null() {
            let _ = WinHttpCloseHandle(conn);
            let _ = WinHttpCloseHandle(session);
            return Err("Falha ao criar requisição HTTPS.".to_string());
        }

        let ok = WinHttpSendRequest(req, None, None, 0, 0, 0).is_ok()
            && WinHttpReceiveResponse(req, std::ptr::null_mut()).is_ok();
        if !ok {
            let _ = WinHttpCloseHandle(req);
            let _ = WinHttpCloseHandle(conn);
            let _ = WinHttpCloseHandle(session);
            return Err("Falha ao realizar download HTTPS.".to_string());
        }

        let mut status: u32 = 0;
        let mut status_len = std::mem::size_of::<u32>() as u32;
        if WinHttpQueryHeaders(
            req,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            PCWSTR::null(),
            Some(&mut status as *mut u32 as *mut _),
            &mut status_len,
            std::ptr::null_mut(),
        )
        .is_ok()
            && status >= 400
        {
            let _ = WinHttpCloseHandle(req);
            let _ = WinHttpCloseHandle(conn);
            let _ = WinHttpCloseHandle(session);
            return Err(format!("Servidor retornou HTTP {status}."));
        }

        let mut out = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let mut read = 0u32;
            if WinHttpReadData(req, buf.as_mut_ptr() as *mut _, buf.len() as u32, &mut read).is_err()
                || read == 0
            {
                break;
            }
            if out.len() + read as usize > max_bytes {
                let _ = WinHttpCloseHandle(req);
                let _ = WinHttpCloseHandle(conn);
                let _ = WinHttpCloseHandle(session);
                return Err("Arquivo baixado excede o limite de segurança.".to_string());
            }
            out.extend_from_slice(&buf[..read as usize]);
        }

        let _ = WinHttpCloseHandle(req);
        let _ = WinHttpCloseHandle(conn);
        let _ = WinHttpCloseHandle(session);
        Ok(out)
    }
}

#[cfg(target_os = "linux")]
fn parse_chunked_body(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let sz_line = std::str::from_utf8(&raw[pos..pos + crlf]).unwrap_or("").trim();
        let sz_hex = sz_line.split(';').next().unwrap_or("").trim();
        let Ok(len) = usize::from_str_radix(sz_hex, 16) else {
            break;
        };
        pos += crlf + 2;
        if len == 0 || pos + len > raw.len() {
            break;
        }
        out.extend_from_slice(&raw[pos..pos + len]);
        pos += len + 2;
    }
    out
}

#[cfg(target_os = "linux")]
pub(crate) fn http_get_bytes(start_url: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    use std::io::{Read, Write};
    let mut url = start_url.to_string();
    let connector = native_tls::TlsConnector::new().map_err(|e| format!("TLS: {e}"))?;

    for _ in 0..6 {
        let parsed = url::Url::parse(&url).map_err(|_| "URL inválida".to_string())?;
        let host = parsed.host_str().ok_or_else(|| "Host inválido".to_string())?;
        let port = parsed.port_or_known_default().unwrap_or(443);
        let path_q = match parsed.query() {
            Some(q) => format!("{}?{q}", parsed.path()),
            None => parsed.path().to_string(),
        };

        let tcp = TcpStream::connect((host, port))
            .map_err(|e| format!("Falha ao conectar em {host}: {e}"))?;
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(25)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(15)));
        let mut tls = connector
            .connect(host, tcp)
            .map_err(|e| format!("Falha TLS em {host}: {e}"))?;

        let req = format!(
            "GET {path_q} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Obstruct/1.0\r\nAccept: application/vnd.github+json, */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
        );
        tls.write_all(req.as_bytes())
            .map_err(|e| format!("Falha ao enviar requisição: {e}"))?;

        let mut resp = Vec::new();
        let mut buf = [0u8; 32 * 1024];
        loop {
            match tls.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if resp.len() + n > max_bytes + 65536 {
                        return Err("Arquivo baixado excede o limite de segurança.".to_string());
                    }
                    resp.extend_from_slice(&buf[..n]);
                }
                Err(e) => return Err(format!("Falha ao ler resposta de {host}: {e}")),
            }
        }

        let Some(hdr_end) = resp.windows(4).position(|w| w == b"\r\n\r\n") else {
            return Err("Resposta HTTP inválida.".to_string());
        };
        let hdr_str = String::from_utf8_lossy(&resp[..hdr_end]);
        let mut lines = hdr_str.lines();
        let status_line = lines.next().unwrap_or("");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);

        let mut location: Option<String> = None;
        let mut chunked = false;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                if kl == "location" {
                    location = Some(v.trim().to_string());
                } else if kl == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
                    chunked = true;
                }
            }
        }

        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = location {
                url = parsed.join(&loc).map(|u| u.to_string()).unwrap_or(loc);
                continue;
            }
        }
        if status >= 400 || status == 0 {
            return Err(format!("Servidor retornou HTTP {status}."));
        }
        let body = &resp[hdr_end + 4..];
        let out = if chunked { parse_chunked_body(body) } else { body.to_vec() };
        if out.len() > max_bytes {
            return Err("Arquivo baixado excede o limite de segurança.".to_string());
        }
        return Ok(out);
    }

    Err("Muitos redirecionamentos ao baixar pacote Tor.".to_string())
}

fn discover_latest_expert_bundle_url() -> String {
    let arch_needle = if cfg!(target_os = "windows") {
        "tor-expert-bundle-windows-x86_64-"
    } else {
        "tor-expert-bundle-linux-x86_64-"
    };
    if let Ok(bytes) = http_get_bytes("https://www.torproject.org/download/tor/", 2 * 1024 * 1024) {
        let html = String::from_utf8_lossy(&bytes);
        for prefix in [
            "https://dist.torproject.org/torbrowser/",
            "https://archive.torproject.org/tor-package-archive/torbrowser/",
        ] {
            let mut rest = html.as_ref();
            while let Some(pos) = rest.find(prefix) {
                let tail = &rest[pos..];
                if let Some(end) = tail.find('"').or_else(|| tail.find('\'')) {
                    let cand = &tail[..end];
                    if cand.contains(arch_needle) && cand.ends_with(".tar.gz") {
                        return cand.to_string();
                    }
                }
                rest = &rest[pos + prefix.len()..];
            }
        }
    }
    FALLBACK_TOR_BUNDLE_URL.to_string()
}

fn sanitize_rel_path(raw: &str) -> Option<PathBuf> {
    let mut clean = PathBuf::new();
    for comp in Path::new(raw.trim_matches('\0').trim()).components() {
        match comp {
            Component::Normal(s) => clean.push(s),
            Component::CurDir => {}
            _ => return None,
        }
    }
    if clean.as_os_str().is_empty() {
        None
    } else {
        Some(clean)
    }
}

pub(crate) fn extract_tar_gz(bytes: &[u8], dest_dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dest_dir)
        .map_err(|e| format!("Falha ao criar pasta Tor: {e}"))?;
    let mut decoder = GzDecoder::new(bytes);
    let mut tar_data = Vec::new();
    decoder
        .read_to_end(&mut tar_data)
        .map_err(|e| format!("Falha ao descompactar pacote Tor: {e}"))?;

    let mut offset = 0usize;
    let mut gnu_long_name: Option<String> = None;

    while offset + 512 <= tar_data.len() {
        let hdr = &tar_data[offset..offset + 512];
        offset += 512;
        if hdr.iter().all(|&b| b == 0) {
            break;
        }

        let name_end = hdr[0..100].iter().position(|&b| b == 0).unwrap_or(100);
        let base_name = String::from_utf8_lossy(&hdr[0..name_end]).to_string();
        let prefix_end = hdr[345..500].iter().position(|&b| b == 0).unwrap_or(155);
        let prefix = String::from_utf8_lossy(&hdr[345..345 + prefix_end]).to_string();

        let size_end = hdr[124..136].iter().position(|&b| b == 0).unwrap_or(12);
        let size_str = String::from_utf8_lossy(&hdr[124..124 + size_end])
            .trim()
            .trim_matches('\0')
            .to_string();
        let size = usize::from_str_radix(&size_str, 8).unwrap_or(0);
        let typeflag = hdr[156];

        let padded = ((size + 511) / 512) * 512;
        if offset + size > tar_data.len() {
            break;
        }
        let payload = &tar_data[offset..offset + size];
        offset = (offset + padded).min(tar_data.len());

        if typeflag == b'L' {
            let s = String::from_utf8_lossy(payload)
                .trim_end_matches('\0')
                .to_string();
            gnu_long_name = Some(s);
            continue;
        }
        if typeflag == b'x' || typeflag == b'g' {
            continue;
        }

        let full_raw = if let Some(ln) = gnu_long_name.take() {
            ln
        } else if !prefix.is_empty() {
            format!("{prefix}/{base_name}")
        } else {
            base_name
        };

        let Some(rel) = sanitize_rel_path(&full_raw) else {
            continue;
        };
        let out_path = dest_dir.join(&rel);
        if typeflag == b'5' {
            let _ = std::fs::create_dir_all(&out_path);
        } else if typeflag == b'0' || typeflag == 0 {
            if let Some(parent) = out_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Err(first_err) = std::fs::write(&out_path, payload) {
                if out_path.exists() {
                    let old_path = out_path.with_extension("old");
                    let _ = std::fs::remove_file(&old_path);
                    if std::fs::rename(&out_path, &old_path).is_ok() {
                        std::fs::write(&out_path, payload).map_err(|e| {
                            format!("Falha ao gravar arquivo {}: {e}", out_path.display())
                        })?;
                    } else {
                        return Err(format!(
                            "Falha ao gravar arquivo {}: {first_err}",
                            out_path.display()
                        ));
                    }
                } else {
                    return Err(format!(
                        "Falha ao gravar arquivo {}: {first_err}",
                        out_path.display()
                    ));
                }
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if out_path.file_name().and_then(|n| n.to_str()) == Some("tor") {
                    let _ = std::fs::set_permissions(&out_path, std::fs::Permissions::from_mode(0o755));
                }
            }
        }
    }

    Ok(())
}

pub fn spawn_tor_installer(data_dir: PathBuf, proxy: EventLoopProxy<BrowserEvent>) {
    std::thread::spawn(move || {
        let send = |st: TorInstallState| {
            let _ = proxy.send_event(BrowserEvent::TorInstallUpdated(st));
        };

        send(TorInstallState {
            running: true,
            progress_msg: "Localizando pacote oficial Tor Expert Bundle...".to_string(),
            ..Default::default()
        });

        let url = discover_latest_expert_bundle_url();
        send(TorInstallState {
            running: true,
            progress_msg: "Baixando motor oficial Tor (~15 MB)...".to_string(),
            ..Default::default()
        });

        let bytes = match http_get_bytes(&url, 64 * 1024 * 1024) {
            Ok(b) => b,
            Err(e) => {
                send(TorInstallState {
                    running: false,
                    progress_msg: "Falha no download do motor Tor.".to_string(),
                    error: Some(e),
                    ..Default::default()
                });
                return;
            }
        };

        send(TorInstallState {
            running: true,
            progress_msg: "Encerrando instância Tor antiga e extraindo binários...".to_string(),
            ..Default::default()
        });

        stop_managed_tor_processes(&data_dir);
        let tor_dest = data_dir.join("tor");
        if let Err(e) = extract_tar_gz(&bytes, &tor_dest) {
            send(TorInstallState {
                running: false,
                progress_msg: "Falha ao extrair Tor.".to_string(),
                error: Some(e),
                ..Default::default()
            });
            return;
        }

        if locate_tor_binary(&data_dir).is_none() {
            send(TorInstallState {
                running: false,
                progress_msg: "tor.exe não encontrado após extração.".to_string(),
                error: Some("Pacote Tor não continha tor.exe esperado.".to_string()),
                ..Default::default()
            });
            return;
        }

        send(TorInstallState {
            running: false,
            progress_msg: "Motor Tor instalado! Conectando à rede Tor...".to_string(),
            ready_addr: Some("127.0.0.1:9050".to_string()),
            error: None,
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    #[test]
    fn extracts_minimal_ustar_tar_gz_safely() {
        let content = b"tor-binary-stub";
        let mut hdr = [0u8; 512];
        let name = b"tor/tor.exe";
        hdr[..name.len()].copy_from_slice(name);
        let size_oct = format!("{:011o}\0", content.len());
        hdr[124..136].copy_from_slice(size_oct.as_bytes());
        hdr[156] = b'0';

        let mut tar = Vec::new();
        tar.extend_from_slice(&hdr);
        tar.extend_from_slice(content);
        tar.resize(512 + 512, 0);
        tar.extend_from_slice(&[0u8; 1024]);

        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&tar).unwrap();
        let gz = enc.finish().unwrap();

        let tmp = std::env::temp_dir().join("obstruct-tar-test");
        let _ = std::fs::remove_dir_all(&tmp);
        extract_tar_gz(&gz, &tmp).unwrap();
        let extracted = std::fs::read(tmp.join("tor").join("tor.exe")).unwrap();
        assert_eq!(extracted, content);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
