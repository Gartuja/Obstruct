use crate::tor::http_get_bytes;
use crate::webview_ext::BrowserEvent;
use serde::Serialize;
use serde_json::Value;
use std::fs;
use std::path::Path;
#[cfg(not(target_os = "windows"))]
use std::path::PathBuf;
use std::process::Command;
use tao::event_loop::EventLoopProxy;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const GITHUB_LATEST_RELEASE_URL: &str =
    "https://api.github.com/repos/Gartuja/Obstruct/releases/latest";
const MAX_RELEASE_JSON_BYTES: usize = 2 * 1024 * 1024;
const MAX_UPDATE_PACKAGE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct UpdateState {
    pub checking: bool,
    pub downloading: bool,
    pub current_version: String,
    pub latest_version: Option<String>,
    pub release_name: Option<String>,
    pub release_url: Option<String>,
    pub release_notes: Option<String>,
    pub update_available: bool,
    pub is_portable: bool,
    pub asset_name: Option<String>,
    pub asset_url: Option<String>,
    pub progress_msg: String,
    pub error: Option<String>,
}

impl Default for UpdateState {
    fn default() -> Self {
        Self {
            checking: false,
            downloading: false,
            current_version: CURRENT_VERSION.to_string(),
            latest_version: None,
            release_name: None,
            release_url: None,
            release_notes: None,
            update_available: false,
            is_portable: is_portable_mode(),
            asset_name: None,
            asset_url: None,
            progress_msg: String::new(),
            error: None,
        }
    }
}

pub fn is_portable_mode() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let Some(dir) = exe.parent() else {
        return false;
    };
    if dir.join("portable.flag").is_file() {
        return true;
    }
    #[cfg(not(target_os = "windows"))]
    {
        let p = dir.to_string_lossy();
        !p.starts_with("/usr/") && !p.starts_with("/opt/")
    }
    #[cfg(target_os = "windows")]
    {
        false
    }
}

pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let core = trimmed.split(['-', '+']).next().unwrap_or("");
    let mut nums = core.split('.').map(|s| s.parse::<u64>().ok());
    let major = nums.next()??;
    let minor = nums.next().unwrap_or(Some(0))?;
    let patch = nums.next().unwrap_or(Some(0))?;
    Some((major, minor, patch))
}

pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => false,
    }
}

fn select_asset_for_platform(assets: &[Value], is_win: bool, portable: bool) -> Option<(String, String)> {
    let pairs: Vec<(String, String)> = assets
        .iter()
        .filter_map(|a| {
            let name = a.get("name")?.as_str()?.trim().to_string();
            let url = a
                .get("browser_download_url")?
                .as_str()?
                .trim()
                .to_string();
            if name.is_empty() || url.is_empty() {
                None
            } else {
                Some((name, url))
            }
        })
        .collect();

    if is_win {
        if portable {
            pairs
                .iter()
                .find(|(n, _)| {
                    let low = n.to_ascii_lowercase();
                    low.contains("portable") && low.ends_with(".zip")
                })
                .cloned()
                .or_else(|| {
                    pairs
                        .iter()
                        .find(|(n, _)| n.to_ascii_lowercase().ends_with(".exe"))
                        .cloned()
                })
        } else {
            pairs
                .iter()
                .find(|(n, _)| {
                    let low = n.to_ascii_lowercase();
                    low.contains("setup") && low.ends_with(".exe")
                })
                .cloned()
                .or_else(|| {
                    pairs
                        .iter()
                        .find(|(n, _)| n.to_ascii_lowercase().ends_with(".exe"))
                        .cloned()
                })
                .or_else(|| {
                    pairs
                        .iter()
                        .find(|(n, _)| n.to_ascii_lowercase().ends_with(".zip"))
                        .cloned()
                })
        }
    } else {
        if portable {
            pairs
                .iter()
                .find(|(n, _)| {
                    let low = n.to_ascii_lowercase();
                    low.contains("linux") && low.ends_with(".tar.gz")
                })
                .cloned()
                .or_else(|| {
                    pairs
                        .iter()
                        .find(|(n, _)| n.to_ascii_lowercase().ends_with(".deb"))
                        .cloned()
                })
        } else {
            pairs
                .iter()
                .find(|(n, _)| {
                    let low = n.to_ascii_lowercase();
                    low.ends_with(".deb")
                })
                .cloned()
                .or_else(|| {
                    pairs
                        .iter()
                        .find(|(n, _)| n.to_ascii_lowercase().ends_with(".tar.gz"))
                        .cloned()
                })
        }
    }
}

pub fn parse_release_response(raw: &[u8], portable: bool) -> Result<UpdateState, String> {
    let json: Value =
        serde_json::from_slice(raw).map_err(|e| format!("Resposta inválida do GitHub: {e}"))?;
    let tag = json
        .get("tag_name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if tag.is_empty() {
        return Err("Nenhuma release encontrada no repositório.".to_string());
    }
    let clean_latest = tag.trim_start_matches(['v', 'V']).to_string();
    let release_name = json
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let release_url = json
        .get("html_url")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let release_notes = json
        .get("body")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().chars().take(600).collect::<String>())
        .filter(|s| !s.is_empty());

    let assets = json
        .get("assets")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let selected = select_asset_for_platform(assets, cfg!(target_os = "windows"), portable);
    let avail = is_newer_version(CURRENT_VERSION, &clean_latest);

    let progress_msg = if avail {
        format!("Nova versão v{clean_latest} disponível no GitHub.")
    } else {
        format!("O Obstruct já está atualizado (v{CURRENT_VERSION}).")
    };

    Ok(UpdateState {
        checking: false,
        downloading: false,
        current_version: CURRENT_VERSION.to_string(),
        latest_version: Some(clean_latest),
        release_name,
        release_url,
        release_notes,
        update_available: avail,
        is_portable: portable,
        asset_name: selected.as_ref().map(|(n, _)| n.clone()),
        asset_url: selected.map(|(_, u)| u),
        progress_msg,
        error: None,
    })
}

pub fn spawn_check_updates(proxy: EventLoopProxy<BrowserEvent>) {
    let portable = is_portable_mode();
    std::thread::spawn(move || {
        let send = |st: UpdateState| {
            let _ = proxy.send_event(BrowserEvent::UpdateStatusChanged(st));
        };
        send(UpdateState {
            checking: true,
            is_portable: portable,
            progress_msg: "Consultando GitHub Releases...".to_string(),
            ..Default::default()
        });

        match http_get_bytes(GITHUB_LATEST_RELEASE_URL, MAX_RELEASE_JSON_BYTES)
            .and_then(|bytes| parse_release_response(&bytes, portable))
        {
            Ok(st) => send(st),
            Err(e) => send(UpdateState {
                checking: false,
                is_portable: portable,
                progress_msg: "Não foi possível verificar atualizações.".to_string(),
                error: Some(e),
                ..Default::default()
            }),
        }
    });
}

#[cfg(target_os = "windows")]
fn ps_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

pub fn spawn_apply_update(
    asset_url: String,
    asset_name: String,
    latest_version: String,
    proxy: EventLoopProxy<BrowserEvent>,
) {
    let portable = is_portable_mode();
    std::thread::spawn(move || {
        let send_err = |msg: String| {
            let _ = proxy.send_event(BrowserEvent::UpdateStatusChanged(UpdateState {
                checking: false,
                downloading: false,
                latest_version: Some(latest_version.clone()),
                update_available: true,
                is_portable: portable,
                asset_name: Some(asset_name.clone()),
                asset_url: Some(asset_url.clone()),
                progress_msg: "Falha ao atualizar.".to_string(),
                error: Some(msg),
                ..Default::default()
            }));
        };

        let _ = proxy.send_event(BrowserEvent::UpdateStatusChanged(UpdateState {
            downloading: true,
            latest_version: Some(latest_version.clone()),
            update_available: true,
            is_portable: portable,
            asset_name: Some(asset_name.clone()),
            asset_url: Some(asset_url.clone()),
            progress_msg: format!("Baixando {asset_name}..."),
            ..Default::default()
        }));

        let bytes = match http_get_bytes(&asset_url, MAX_UPDATE_PACKAGE_BYTES) {
            Ok(b) => b,
            Err(e) => {
                send_err(e);
                return;
            }
        };

        let _ = proxy.send_event(BrowserEvent::UpdateStatusChanged(UpdateState {
            downloading: true,
            latest_version: Some(latest_version.clone()),
            update_available: true,
            is_portable: portable,
            asset_name: Some(asset_name.clone()),
            asset_url: Some(asset_url.clone()),
            progress_msg: "Preparando instalação da atualização...".to_string(),
            ..Default::default()
        }));

        if let Err(e) = stage_and_launch_update(&bytes, &asset_name) {
            send_err(e);
            return;
        }

        let _ = proxy.send_event(BrowserEvent::UpdateReadyRestart);
    });
}

#[cfg(target_os = "windows")]
fn stage_and_launch_update(bytes: &[u8], asset_name: &str) -> Result<(), String> {
    use std::io::{Cursor, Read};

    let exe_path = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let exe_dir = exe_path
        .parent()
        .ok_or_else(|| "Pasta do executável não encontrada.".to_string())?;

    let stage = std::env::temp_dir().join(format!("obstruct_update_{}", std::process::id()));
    let _ = fs::remove_dir_all(&stage);
    fs::create_dir_all(&stage).map_err(|e| format!("Erro criando pasta temporária: {e}"))?;

    let pid = std::process::id();
    let script_path = stage.join("apply_update.ps1");

    let script = if asset_name.to_ascii_lowercase().ends_with(".zip") {
        let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
            .map_err(|e| format!("ZIP da atualização inválido: {e}"))?;
        let mut found_exe = false;
        for i in 0..archive.len() {
            let mut file = archive
                .by_index(i)
                .map_err(|e| format!("Erro lendo ZIP: {e}"))?;
            let fname = Path::new(file.name())
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_string();
            if fname.eq_ignore_ascii_case("Obstruct.exe")
                || fname.eq_ignore_ascii_case("WebView2Loader.dll")
            {
                let mut buf = Vec::new();
                file.read_to_end(&mut buf)
                    .map_err(|e| format!("Erro extraindo {fname}: {e}"))?;
                let target_name = if fname.eq_ignore_ascii_case("Obstruct.exe") {
                    found_exe = true;
                    exe_path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("Obstruct.exe")
                        .to_string()
                } else {
                    "WebView2Loader.dll".to_string()
                };
                fs::write(stage.join(target_name), &buf)
                    .map_err(|e| format!("Erro salvando {fname}: {e}"))?;
            }
        }
        if !found_exe {
            return Err("Pacote portátil não continha Obstruct.exe.".to_string());
        }
        format!(
            "$pidToWait = {pid}\r\n\
            for ($i=0; $i -lt 40; $i++) {{\r\n\
              if (-not (Get-Process -Id $pidToWait -ErrorAction SilentlyContinue)) {{ break }}\r\n\
              Start-Sleep -Milliseconds 300\r\n\
            }}\r\n\
            Start-Sleep -Milliseconds 350\r\n\
            $src = {src}\r\n\
            $dst = {dst}\r\n\
            Get-ChildItem -Path $src -File | Where-Object {{ $_.Name -ne 'apply_update.ps1' }} | ForEach-Object {{\r\n\
              Copy-Item $_.FullName (Join-Path $dst $_.Name) -Force\r\n\
            }}\r\n\
            Start-Process -FilePath {exe}\r\n",
            src = ps_single_quote(&stage.to_string_lossy()),
            dst = ps_single_quote(&exe_dir.to_string_lossy()),
            exe = ps_single_quote(&exe_path.to_string_lossy()),
        )
    } else {
        let setup_path = stage.join("Obstruct-Update-Setup.exe");
        fs::write(&setup_path, bytes)
            .map_err(|e| format!("Erro salvando instalador: {e}"))?;
        format!(
            "$pidToWait = {pid}\r\n\
            for ($i=0; $i -lt 40; $i++) {{\r\n\
              if (-not (Get-Process -Id $pidToWait -ErrorAction SilentlyContinue)) {{ break }}\r\n\
              Start-Sleep -Milliseconds 300\r\n\
            }}\r\n\
            Start-Sleep -Milliseconds 350\r\n\
            Start-Process -FilePath {setup} -ArgumentList @('--silent', '--dir', {dst}) -Wait\r\n\
            if (Test-Path {exe}) {{ Start-Process -FilePath {exe} }}\r\n",
            setup = ps_single_quote(&setup_path.to_string_lossy()),
            dst = ps_single_quote(&exe_dir.to_string_lossy()),
            exe = ps_single_quote(&exe_path.to_string_lossy()),
        )
    };

    fs::write(&script_path, script)
        .map_err(|e| format!("Erro criando script de atualização: {e}"))?;

    Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-WindowStyle",
            "Hidden",
            "-File",
        ])
        .arg(&script_path)
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("Falha ao iniciar processo atualizador: {e}"))?;
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn find_linux_binary(dir: &Path) -> Option<PathBuf> {
    let direct = dir.join("obstruct");
    if direct.is_file() {
        return Some(direct);
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for ent in entries.flatten() {
            let p = ent.path();
            if p.is_dir() {
                let nested = p.join("obstruct");
                if nested.is_file() {
                    return Some(nested);
                }
            }
        }
    }
    None
}

#[cfg(not(target_os = "windows"))]
fn stage_and_launch_update(bytes: &[u8], asset_name: &str) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    if asset_name.to_ascii_lowercase().ends_with(".tar.gz") {
        let exe_path = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
        let stage = std::env::temp_dir().join(format!("obstruct_update_{}", std::process::id()));
        let _ = fs::remove_dir_all(&stage);
        crate::tor::extract_tar_gz(bytes, &stage)?;
        let Some(new_bin) = find_linux_binary(&stage) else {
            return Err("Binário 'obstruct' não encontrado no arquivo tar.gz.".to_string());
        };
        let _ = fs::set_permissions(&new_bin, fs::Permissions::from_mode(0o755));
        let pid = std::process::id();
        Command::new("sh")
            .args([
                "-c",
                "for i in $(seq 1 30); do kill -0 \"$1\" 2>/dev/null || break; sleep 0.2; done; cp -f \"$2\" \"$3\" && chmod 755 \"$3\" && exec \"$3\"",
                "obstruct-updater",
                &pid.to_string(),
                &new_bin.to_string_lossy(),
                &exe_path.to_string_lossy(),
            ])
            .spawn()
            .map_err(|e| format!("Falha ao aplicar atualização Linux: {e}"))?;
        Ok(())
    } else {
        let dl_dir = dirs::download_dir().unwrap_or_else(std::env::temp_dir);
        let dest = dl_dir.join(asset_name);
        fs::write(&dest, bytes).map_err(|e| format!("Erro salvando {asset_name}: {e}"))?;
        let status = Command::new("pkexec")
            .args(["dpkg", "-i", &dest.to_string_lossy()])
            .status();
        match status {
            Ok(s) if s.success() => Ok(()),
            _ => Err(format!(
                "Pacote salvo em {}. Execute: sudo dpkg -i \"{}\"",
                dest.display(),
                dest.display()
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_semver_and_compares_versions() {
        assert_eq!(parse_semver("v0.8.0"), Some((0, 8, 0)));
        assert_eq!(parse_semver("1.2.3-rc1"), Some((1, 2, 3)));
        assert!(is_newer_version("0.7.0", "v0.8.0"));
        assert!(is_newer_version("0.7.9", "0.8.0"));
        assert!(!is_newer_version("0.8.0", "v0.8.0"));
        assert!(!is_newer_version("0.8.0", "v0.7.0"));
    }

    #[test]
    fn parses_github_release_and_picks_assets() {
        let json = br#"{
          "tag_name": "v9.9.9",
          "name": "Obstruct v9.9.9",
          "html_url": "https://github.com/Gartuja/Obstruct/releases/tag/v9.9.9",
          "body": "Atualizacao de seguranca",
          "assets": [
            {"name": "Obstruct-v9.9.9-Setup.exe", "browser_download_url": "https://example.com/setup.exe"},
            {"name": "Obstruct-v9.9.9-Portable-win64.zip", "browser_download_url": "https://example.com/portable.zip"},
            {"name": "Obstruct-v9.9.9-linux-x86_64.tar.gz", "browser_download_url": "https://example.com/linux.tar.gz"},
            {"name": "Obstruct-v9.9.9-linux-amd64.deb", "browser_download_url": "https://example.com/linux.deb"}
          ]
        }"#;
        let st_port = parse_release_response(json, true).unwrap();
        assert!(st_port.update_available);
        assert_eq!(st_port.latest_version.as_deref(), Some("9.9.9"));
        assert!(st_port.asset_name.is_some());

        let win_setup = select_asset_for_platform(
            serde_json::from_slice::<Value>(json).unwrap()["assets"].as_array().unwrap(),
            true,
            false,
        );
        assert_eq!(win_setup.unwrap().0, "Obstruct-v9.9.9-Setup.exe");

        let win_port = select_asset_for_platform(
            serde_json::from_slice::<Value>(json).unwrap()["assets"].as_array().unwrap(),
            true,
            true,
        );
        assert_eq!(win_port.unwrap().0, "Obstruct-v9.9.9-Portable-win64.zip");

        let lin_deb = select_asset_for_platform(
            serde_json::from_slice::<Value>(json).unwrap()["assets"].as_array().unwrap(),
            false,
            false,
        );
        assert_eq!(lin_deb.unwrap().0, "Obstruct-v9.9.9-linux-amd64.deb");
    }
}
