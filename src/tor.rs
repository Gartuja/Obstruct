use crate::webview_ext::BrowserEvent;
use flate2::read::GzDecoder;
use std::io::Read;
use std::net::{SocketAddr, TcpStream};
use std::os::windows::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tao::event_loop::EventLoopProxy;
use windows::Win32::Networking::WinHttp::{
    WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_OPTION_REDIRECT_POLICY,
    WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS, WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders,
    WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption,
};
use windows::core::{HSTRING, PCWSTR, w};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const FALLBACK_TOR_BUNDLE_URL: &str =
    "https://dist.torproject.org/torbrowser/16.0.3/tor-expert-bundle-windows-x86_64-16.0.3.tar.gz";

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

fn find_tor_in_subdirs(root: &Path, depth: u8) -> Option<PathBuf> {
    if !root.exists() {
        return None;
    }
    let direct = root.join("tor.exe");
    if direct.is_file() {
        return Some(direct);
    }
    let nested = root.join("tor").join("tor.exe");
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
    if let Some(local) = dirs::data_local_dir() {
        search_roots.push(local.join("Obstruct").join("tor"));
        search_roots.push(local.join("BraveSoftware").join("Brave-Browser").join("User Data").join("tor"));
        search_roots.push(local.join("Tor Browser").join("Browser").join("TorBrowser").join("Tor"));
    }
    if let Some(desktop) = dirs::desktop_dir() {
        search_roots.push(desktop.join("Tor Browser").join("Browser").join("TorBrowser").join("Tor"));
    }
    if let Ok(pf) = std::env::var("ProgramFiles") {
        search_roots.push(PathBuf::from(&pf).join("Tor Browser").join("Browser").join("TorBrowser").join("Tor"));
        search_roots.push(PathBuf::from(&pf).join("Tor"));
    }
    search_roots.push(PathBuf::from(r"C:\Tor"));

    for root in search_roots {
        if let Some(found) = find_tor_in_subdirs(&root, 2) {
            return Some(found);
        }
    }

    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("tor.exe");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

/// Ensures a Tor SOCKS5 proxy is listening, launching any locally available tor.exe if needed.
pub fn ensure_tor_proxy_running(
    configured_addr: &str,
    data_dir: &Path,
    guard: &mut TorProcessGuard,
) -> Option<String> {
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
        while start.elapsed() < Duration::from_secs(2) {
            if check_socks_port(&target_addr) {
                return Some(target_addr);
            }
            std::thread::sleep(Duration::from_millis(120));
        }
    }

    guard.kill();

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
    .stderr(Stdio::null())
    .creation_flags(CREATE_NO_WINDOW);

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
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline {
            if check_socks_port(&target_addr) {
                return Some(target_addr);
            }
            std::thread::sleep(Duration::from_millis(120));
        }
    }

    find_reachable_tor_proxy(&target_addr)
}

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

fn winhttp_get_bytes(url: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    let (host, path) = parse_https_url(url).ok_or_else(|| "URL inválida".to_string())?;
    unsafe {
        let session = WinHttpOpen(
            w!("ObstructTorFetcher/1.0"),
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
            return Err("Falha ao baixar pacote oficial do Tor Project.".to_string());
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

fn discover_latest_expert_bundle_url() -> String {
    if let Ok(bytes) = winhttp_get_bytes("https://www.torproject.org/download/tor/", 2 * 1024 * 1024) {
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
                    if cand.contains("tor-expert-bundle-windows-x86_64-") && cand.ends_with(".tar.gz")
                    {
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

fn extract_tar_gz(bytes: &[u8], dest_dir: &Path) -> Result<(), String> {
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
            std::fs::write(&out_path, payload)
                .map_err(|e| format!("Falha ao gravar arquivo Tor {}: {e}", out_path.display()))?;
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

        let bytes = match winhttp_get_bytes(&url, 64 * 1024 * 1024) {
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
            progress_msg: "Extraindo binários do Tor...".to_string(),
            ..Default::default()
        });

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
