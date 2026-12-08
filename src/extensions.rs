use crate::state::{ExtensionRecord, PersistentStore};
use crate::webview_ext::BrowserEvent;
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Component, Path, PathBuf};
use tao::event_loop::EventLoopProxy;
use zip::ZipArchive;

const MAX_CRX_BYTES: usize = 128 * 1024 * 1024;
const MAX_UNPACKED_FILES: usize = 6144;
const MAX_UNPACKED_TOTAL_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone)]
#[cfg_attr(target_os = "windows", allow(dead_code))]
pub struct ContentScriptRule {
    pub matches: Vec<String>,
    pub exclude_matches: Vec<String>,
    pub js_paths: Vec<PathBuf>,
    pub css_paths: Vec<PathBuf>,
    pub run_at_start: bool,
    pub all_frames: bool,
}

pub fn is_valid_crx_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| (b'a'..=b'p').contains(&b))
}

/// Extracts a 32-character Chrome Web Store extension ID from a URL or raw ID.
pub fn parse_webstore_id(input: &str) -> Option<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if is_valid_crx_id(&lower) {
        return Some(lower);
    }
    if let Ok(parsed) = url::Url::parse(trimmed) {
        let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
        let is_store = host == "chromewebstore.google.com"
            || (host == "chrome.google.com" && parsed.path().starts_with("/webstore"));
        if is_store {
            if let Some(segs) = parsed.path_segments() {
                for seg in segs {
                    let s = seg.to_ascii_lowercase();
                    if is_valid_crx_id(&s) {
                        return Some(s);
                    }
                }
            }
        }
    }
    None
}

pub fn webstore_crx_url(ext_id: &str) -> String {
    format!(
        "https://clients2.google.com/service/update2/crx?response=redirect&prodversion=134.0.6998.89&acceptformat=crx2,crx3&x=id%3D{ext_id}%26installsource%3Dondemand%26uc"
    )
}

pub fn extensions_root_dir() -> PathBuf {
    PersistentStore::data_dir().join("Extensions")
}

/// Minimal pure-Rust SHA-256 used to match Chromium CRX3 public keys to Chrome Web Store IDs.
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        let next = [a, b, c, d, e, f, g, hh];
        for i in 0..8 {
            h[i] = h[i].wrapping_add(next[i]);
        }
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[4 * i..4 * (i + 1)].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

pub fn crx_id_from_pubkey(pubkey: &[u8]) -> String {
    let digest = sha256(pubkey);
    let mut id = String::with_capacity(32);
    for &b in &digest[..16] {
        id.push((b'a' + (b >> 4)) as char);
        id.push((b'a' + (b & 0x0f)) as char);
    }
    id
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = *chunk.get(1).unwrap_or(&0) as usize;
        let b2 = *chunk.get(2).unwrap_or(&0) as usize;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(n >> 18) & 63] as char);
        out.push(TABLE[(n >> 12) & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n & 63] as char
        } else {
            '='
        });
    }
    out
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Option<usize> {
    let mut val = 0usize;
    let mut shift = 0u32;
    while *pos < buf.len() && shift < 63 {
        let b = buf[*pos];
        *pos += 1;
        val |= ((b & 0x7f) as usize) << shift;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

fn extract_crx3_pubkey(header: &[u8], expected_id: Option<&str>) -> Option<Vec<u8>> {
    let mut candidates: Vec<Vec<u8>> = Vec::new();
    let mut pos = 0usize;
    while pos < header.len() {
        let tag = read_varint(header, &mut pos)?;
        let field = tag >> 3;
        let wire = tag & 7;
        match wire {
            0 => {
                read_varint(header, &mut pos)?;
            }
            2 => {
                let len = read_varint(header, &mut pos)?;
                let end = pos.checked_add(len)?;
                if end > header.len() {
                    break;
                }
                let sub = &header[pos..end];
                pos = end;
                // Field 2 (sha256_with_rsa) or 3 (sha256_with_ecdsa) in CrxFileHeader
                if field == 2 || field == 3 {
                    let mut sp = 0usize;
                    while sp < sub.len() {
                        let stag = read_varint(sub, &mut sp)?;
                        let sfield = stag >> 3;
                        let swire = stag & 7;
                        if swire == 2 {
                            let slen = read_varint(sub, &mut sp)?;
                            let send = sp.checked_add(slen)?;
                            if send > sub.len() {
                                break;
                            }
                            if sfield == 1 {
                                candidates.push(sub[sp..send].to_vec());
                            }
                            sp = send;
                        } else if swire == 0 {
                            read_varint(sub, &mut sp)?;
                        } else {
                            break;
                        }
                    }
                }
            }
            1 => pos = pos.checked_add(8)?,
            5 => pos = pos.checked_add(4)?,
            _ => break,
        }
    }
    if let Some(exp) = expected_id {
        if let Some(matched) = candidates
            .iter()
            .find(|pk| crx_id_from_pubkey(pk) == exp)
            .cloned()
        {
            return Some(matched);
        }
    }
    candidates.into_iter().next()
}

/// Splits a CRX2, CRX3, or raw ZIP buffer into `(optional_pubkey, zip_bytes)`.
pub fn unwrap_crx_or_zip<'a>(
    raw: &'a [u8],
    expected_id: Option<&str>,
) -> Result<(Option<Vec<u8>>, &'a [u8]), String> {
    if raw.starts_with(b"Cr24") {
        if raw.len() < 16 {
            return Err("Cabeçalho CRX inválido ou truncado.".to_string());
        }
        let ver = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        match ver {
            2 => {
                let pk_len = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
                let sig_len = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]) as usize;
                let pk_end = 16usize
                    .checked_add(pk_len)
                    .ok_or_else(|| "Tamanho de chave CRX2 inválido.".to_string())?;
                let zip_start = pk_end
                    .checked_add(sig_len)
                    .ok_or_else(|| "Tamanho de assinatura CRX2 inválido.".to_string())?;
                if zip_start > raw.len() {
                    return Err("Arquivo CRX2 corrompido.".to_string());
                }
                let pk = (pk_len > 0).then(|| raw[16..pk_end].to_vec());
                Ok((pk, &raw[zip_start..]))
            }
            3 => {
                let hdr_len = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
                let zip_start = 12usize
                    .checked_add(hdr_len)
                    .ok_or_else(|| "Cabeçalho CRX3 inválido.".to_string())?;
                if zip_start > raw.len() {
                    return Err("Arquivo CRX3 corrompido.".to_string());
                }
                let pk = extract_crx3_pubkey(&raw[12..zip_start], expected_id);
                Ok((pk, &raw[zip_start..]))
            }
            _ => Err(format!("Versão CRX não suportada ({ver}).")),
        }
    } else if raw.starts_with(b"PK\x03\x04") {
        Ok((None, raw))
    } else if let Some(pk_off) = raw.windows(4).position(|w| w == b"PK\x03\x04") {
        Ok((None, &raw[pk_off..]))
    } else {
        Err("Pacote inválido: arquivo não é CRX nem ZIP de extensão válido.".to_string())
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("Falha ao criar pasta {}: {e}", dst.display()))?;
    let entries =
        fs::read_dir(src).map_err(|e| format!("Falha ao ler pasta {}: {e}", src.display()))?;
    for entry in entries.flatten() {
        let p = entry.path();
        let name = entry.file_name();
        if name == "_metadata" {
            continue;
        }
        let target = dst.join(&name);
        if p.is_dir() {
            copy_dir_recursive(&p, &target)?;
        } else if p.is_file() {
            fs::copy(&p, &target)
                .map_err(|e| format!("Falha ao copiar {}: {e}", target.display()))?;
        }
    }
    Ok(())
}

fn unpack_zip_to_dir(zip_bytes: &[u8], dest: &Path) -> Result<(), String> {
    let reader = Cursor::new(zip_bytes);
    let mut archive =
        ZipArchive::new(reader).map_err(|e| format!("Falha ao abrir arquivo ZIP/CRX: {e}"))?;
    if archive.len() > MAX_UNPACKED_FILES {
        return Err("Extensão excede o limite seguro de arquivos.".to_string());
    }

    // Detect single root wrapper folder (e.g. from GitHub ZIP downloads)
    let mut strip_prefix: Option<String> = None;
    let has_root_manifest = (0..archive.len()).any(|i| {
        archive
            .by_index(i)
            .ok()
            .is_some_and(|f| f.name().eq_ignore_ascii_case("manifest.json"))
    });
    if !has_root_manifest {
        let mut top_dirs: Vec<String> = Vec::new();
        for i in 0..archive.len() {
            if let Ok(f) = archive.by_index(i) {
                if let Some(first) = f.name().split('/').next() {
                    if !first.is_empty() && !top_dirs.iter().any(|d| d == first) {
                        top_dirs.push(first.to_string());
                        if top_dirs.len() > 2 {
                            break;
                        }
                    }
                }
            }
        }
        if top_dirs.len() == 1 {
            let prefix = format!("{}/", top_dirs[0]);
            let has_nested_manifest = (0..archive.len()).any(|i| {
                archive.by_index(i).ok().is_some_and(|f| {
                    f.name()
                        .strip_prefix(&prefix)
                        .is_some_and(|rest| rest.eq_ignore_ascii_case("manifest.json"))
                })
            });
            if has_nested_manifest {
                strip_prefix = Some(prefix);
            }
        }
    }

    if dest.exists() {
        let _ = fs::remove_dir_all(dest);
    }
    fs::create_dir_all(dest).map_err(|e| format!("Falha ao criar pasta de extensão: {e}"))?;

    let mut total_bytes: u64 = 0;
    for i in 0..archive.len() {
        let mut file = archive
            .by_index(i)
            .map_err(|e| format!("Entrada ZIP corrompida: {e}"))?;
        let raw_name = file.name().replace('\\', "/");
        let rel_name = if let Some(pref) = &strip_prefix {
            match raw_name.strip_prefix(pref) {
                Some(r) if !r.is_empty() => r.to_string(),
                _ => continue,
            }
        } else {
            raw_name
        };

        let rel_path = Path::new(&rel_name);
        if rel_path.is_absolute()
            || rel_path
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
        {
            continue;
        }
        // Chromium rejects unpacked folders containing _metadata
        if rel_path
            .components()
            .next()
            .and_then(|c| c.as_os_str().to_str())
            .is_some_and(|s| s == "_metadata")
        {
            continue;
        }

        let out_path = dest.join(rel_path);
        if file.is_dir() {
            let _ = fs::create_dir_all(&out_path);
            continue;
        }
        if let Some(parent) = out_path.parent() {
            let _ = fs::create_dir_all(parent);
        }

        let mut buf = Vec::new();
        let mut chunk = [0u8; 32 * 1024];
        loop {
            let n = file
                .read(&mut chunk)
                .map_err(|e| format!("Falha ao descompactar {}: {e}", rel_path.display()))?;
            if n == 0 {
                break;
            }
            total_bytes = total_bytes.saturating_add(n as u64);
            if total_bytes > MAX_UNPACKED_TOTAL_BYTES {
                return Err("Extensão descompactada excede limite de tamanho.".to_string());
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        fs::write(&out_path, buf)
            .map_err(|e| format!("Falha ao gravar {}: {e}", out_path.display()))?;
    }

    Ok(())
}

fn load_locale_messages(ext_dir: &Path, default_locale: Option<&str>) -> HashMap<String, String> {
    let mut candidates = vec!["pt_BR", "pt", "en", "en_US"];
    if let Some(dl) = default_locale {
        if !candidates.contains(&dl) {
            candidates.insert(0, dl);
        }
    }
    let mut map = HashMap::new();
    // Iterate in reverse priority so higher-priority locales win
    for loc in candidates.into_iter().rev() {
        let p = ext_dir.join("_locales").join(loc).join("messages.json");
        if let Ok(raw) = fs::read_to_string(p) {
            let clean = raw.trim_start_matches('\u{feff}');
            if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(clean) {
                for (k, v) in obj {
                    if let Some(msg) = v.get("message").and_then(|m| m.as_str()) {
                        map.insert(k.to_ascii_lowercase(), msg.to_string());
                    }
                }
            }
        }
    }
    map
}

pub fn resolve_manifest_i18n(raw: &str, msgs: &HashMap<String, String>) -> String {
    let mut out = raw.to_string();
    for _ in 0..8 {
        let Some(start) = out.find("__MSG_") else {
            break;
        };
        let rest = &out[start + 6..];
        let Some(end_rel) = rest.find("__") else {
            break;
        };
        let key = rest[..end_rel].to_ascii_lowercase();
        let replacement = msgs.get(&key).map(String::as_str).unwrap_or("");
        let end = start + 6 + end_rel + 2;
        out.replace_range(start..end, replacement);
    }
    out.trim().to_string()
}

fn clean_rel_asset_path(raw: &str) -> Option<String> {
    let norm = raw.trim().replace('\\', "/");
    let mut s = norm.trim_start_matches('/');
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.trim_start_matches('/');
    }
    if s.is_empty() || s.contains("..") {
        return None;
    }
    Some(s.to_string())
}

fn pick_best_icon(val: Option<&Value>, ext_dir: &Path) -> Option<String> {
    let Some(v) = val else {
        return None;
    };
    if let Some(s) = v.as_str().and_then(clean_rel_asset_path) {
        if ext_dir.join(&s).is_file() {
            return Some(s);
        }
    }
    if let Some(obj) = v.as_object() {
        for pref in ["48", "64", "32", "128", "24", "16", "256"] {
            if let Some(s) = obj.get(pref).and_then(|x| x.as_str()).and_then(clean_rel_asset_path) {
                if ext_dir.join(&s).is_file() {
                    return Some(s);
                }
            }
        }
        for (_, x) in obj {
            if let Some(s) = x.as_str().and_then(clean_rel_asset_path) {
                if ext_dir.join(&s).is_file() {
                    return Some(s);
                }
            }
        }
    }
    None
}

pub fn inspect_unpacked_extension(
    ext_dir: &Path,
    id: String,
    source: &str,
) -> Result<ExtensionRecord, String> {
    let manifest_path = ext_dir.join("manifest.json");
    let raw = fs::read_to_string(&manifest_path)
        .map_err(|_| "manifest.json não encontrado na pasta da extensão.".to_string())?;
    let clean = raw.trim_start_matches('\u{feff}');
    let json: Value =
        serde_json::from_str(clean).map_err(|e| format!("manifest.json inválido: {e}"))?;

    let default_locale = json.get("default_locale").and_then(|v| v.as_str());
    let msgs = load_locale_messages(ext_dir, default_locale);

    let name_raw = json
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or(&id);
    let mut name = resolve_manifest_i18n(name_raw, &msgs);
    if name.is_empty() {
        name = id.clone();
    }
    let version = json
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("1.0")
        .to_string();
    let desc_raw = json
        .get("description")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let description = resolve_manifest_i18n(desc_raw, &msgs);
    let manifest_version = json
        .get("manifest_version")
        .and_then(|v| v.as_u64())
        .unwrap_or(3) as u8;

    let action = json
        .get("action")
        .or_else(|| json.get("browser_action"))
        .or_else(|| json.get("page_action"));

    let popup_path = action
        .and_then(|a| a.get("default_popup"))
        .and_then(|v| v.as_str())
        .and_then(clean_rel_asset_path);

    let options_path = json
        .get("options_ui")
        .and_then(|o| o.get("page"))
        .and_then(|v| v.as_str())
        .or_else(|| json.get("options_page").and_then(|v| v.as_str()))
        .and_then(clean_rel_asset_path);

    let icon_path = pick_best_icon(json.get("icons"), ext_dir)
        .or_else(|| pick_best_icon(action.and_then(|a| a.get("default_icon")), ext_dir));

    let mut permissions_summary = Vec::new();
    if let Some(perms) = json.get("permissions").and_then(|v| v.as_array()) {
        for p in perms {
            if let Some(ps) = p.as_str() {
                if !permissions_summary.iter().any(|x| x == ps) {
                    permissions_summary.push(ps.to_string());
                }
                if permissions_summary.len() >= 6 {
                    break;
                }
            }
        }
    }

    Ok(ExtensionRecord {
        id: id.clone(),
        runtime_id: id,
        name,
        version,
        description,
        source: source.to_string(),
        path: ext_dir.to_string_lossy().to_string(),
        enabled: true,
        allow_incognito: false,
        popup_path,
        options_path,
        icon_path,
        manifest_version,
        permissions_summary,
    })
}

fn ensure_manifest_pubkey(ext_dir: &Path, pubkey: Option<&[u8]>) {
    let Some(pk) = pubkey else {
        return;
    };
    let manifest_path = ext_dir.join("manifest.json");
    let Ok(raw) = fs::read_to_string(&manifest_path) else {
        return;
    };
    let clean = raw.trim_start_matches('\u{feff}');
    let Ok(mut val) = serde_json::from_str::<Value>(clean) else {
        return;
    };
    if let Value::Object(ref mut obj) = val {
        if !obj.contains_key("key") {
            obj.insert("key".to_string(), Value::String(base64_encode(pk)));
            if let Ok(updated) = serde_json::to_string_pretty(&val) {
                let _ = fs::write(&manifest_path, updated);
            }
        }
    }
}

pub fn install_crx_or_zip_bytes(
    raw: &[u8],
    preferred_id: Option<&str>,
    source: &str,
) -> Result<ExtensionRecord, String> {
    let (pubkey, zip_bytes) = unwrap_crx_or_zip(raw, preferred_id)?;
    let ext_id = preferred_id
        .filter(|s| is_valid_crx_id(s))
        .map(str::to_string)
        .or_else(|| pubkey.as_deref().map(crx_id_from_pubkey))
        .unwrap_or_else(|| {
            let mut h: u64 = 0xcbf29ce484222325;
            for b in zip_bytes.iter().take(4096) {
                h ^= *b as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
            format!("local-{h:016x}")
        });

    let dest = extensions_root_dir().join(&ext_id);
    unpack_zip_to_dir(zip_bytes, &dest)?;
    ensure_manifest_pubkey(&dest, pubkey.as_deref());
    inspect_unpacked_extension(&dest, ext_id, source)
}

pub fn install_unpacked_folder(src_dir: &Path) -> Result<ExtensionRecord, String> {
    if !src_dir.join("manifest.json").is_file() {
        return Err("A pasta selecionada não contém um arquivo manifest.json.".to_string());
    }
    let folder_slug: String = src_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("ext")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(24)
        .collect();
    let mut h: u64 = 0xcbf29ce484222325;
    for b in src_dir.to_string_lossy().as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    let id = format!(
        "unpacked-{}-{h:08x}",
        if folder_slug.is_empty() { "ext" } else { &folder_slug }
    );
    let dest = extensions_root_dir().join(&id);
    if dest.exists() {
        let _ = fs::remove_dir_all(&dest);
    }
    copy_dir_recursive(src_dir, &dest)?;
    inspect_unpacked_extension(&dest, id, "unpacked")
}

pub fn install_local_package(path: &Path) -> Result<ExtensionRecord, String> {
    if path.is_dir() {
        return install_unpacked_folder(path);
    }
    let bytes =
        fs::read(path).map_err(|e| format!("Falha ao ler arquivo {}: {e}", path.display()))?;
    if bytes.len() > MAX_CRX_BYTES {
        return Err("Arquivo de extensão muito grande.".to_string());
    }
    install_crx_or_zip_bytes(&bytes, None, "crx")
}

pub fn spawn_webstore_install(ext_id: String, proxy: EventLoopProxy<BrowserEvent>) {
    std::thread::spawn(move || {
        let url = webstore_crx_url(&ext_id);
        let res = crate::tor::http_get_bytes(&url, MAX_CRX_BYTES)
            .and_then(|bytes| install_crx_or_zip_bytes(&bytes, Some(&ext_id), "webstore"));
        let _ = proxy.send_event(BrowserEvent::ExtensionInstallFinished {
            ext_id,
            result: res,
        });
    });
}

pub fn extension_icon_mime(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("svg") => "image/svg+xml",
        Some("ico") => "image/x-icon",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("gif") => "image/gif",
        _ => "image/png",
    }
}

pub fn read_extension_icon_bytes(record: &ExtensionRecord) -> Option<(&'static str, Vec<u8>)> {
    let rel = record.icon_path.as_deref()?;
    let rel_clean = clean_rel_asset_path(rel)?;
    let full = PathBuf::from(&record.path).join(rel_clean);
    let bytes = fs::read(&full).ok()?;
    Some((extension_icon_mime(&full), bytes))
}

#[allow(dead_code)]
pub fn collect_content_scripts(extensions: &[ExtensionRecord]) -> Vec<ContentScriptRule> {
    let mut rules = Vec::new();
    for ext in extensions {
        if !ext.enabled {
            continue;
        }
        let dir = PathBuf::from(&ext.path);
        let Ok(raw) = fs::read_to_string(dir.join("manifest.json")) else {
            continue;
        };
        let Ok(json) = serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}')) else {
            continue;
        };
        let Some(arr) = json.get("content_scripts").and_then(|v| v.as_array()) else {
            continue;
        };
        for item in arr {
            let matches: Vec<String> = item
                .get("matches")
                .and_then(|m| m.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            if matches.is_empty() {
                continue;
            }
            let exclude_matches: Vec<String> = item
                .get("exclude_matches")
                .and_then(|m| m.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let js_paths: Vec<PathBuf> = item
                .get("js")
                .and_then(|m| m.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().and_then(clean_rel_asset_path))
                        .map(|r| dir.join(r))
                        .filter(|p| p.is_file())
                        .collect()
                })
                .unwrap_or_default();
            let css_paths: Vec<PathBuf> = item
                .get("css")
                .and_then(|m| m.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().and_then(clean_rel_asset_path))
                        .map(|r| dir.join(r))
                        .filter(|p| p.is_file())
                        .collect()
                })
                .unwrap_or_default();
            let run_at_start = item.get("run_at").and_then(|v| v.as_str()) == Some("document_start");
            let all_frames = item.get("all_frames").and_then(|v| v.as_bool()).unwrap_or(false);
            rules.push(ContentScriptRule {
                matches,
                exclude_matches,
                js_paths,
                css_paths,
                run_at_start,
                all_frames,
            });
        }
    }
    rules
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    #[test]
    fn parses_chrome_webstore_urls_and_raw_ids() {
        assert_eq!(
            parse_webstore_id("cjpalhdlnbpafiamejdnhcphjbkeiagm").as_deref(),
            Some("cjpalhdlnbpafiamejdnhcphjbkeiagm")
        );
        assert_eq!(
            parse_webstore_id(
                "https://chromewebstore.google.com/detail/ublock-origin/cjpalhdlnbpafiamejdnhcphjbkeiagm?hl=pt-BR"
            )
            .as_deref(),
            Some("cjpalhdlnbpafiamejdnhcphjbkeiagm")
        );
        assert_eq!(
            parse_webstore_id(
                "https://chrome.google.com/webstore/detail/dark-reader/eimadpbcbfnmbkopoojfekhnkhdbieeh"
            )
            .as_deref(),
            Some("eimadpbcbfnmbkopoojfekhnkhdbieeh")
        );
        assert!(parse_webstore_id("https://example.com/detail/cjpalhdlnbpafiamejdnhcphjbkeiagm").is_none());
        assert!(parse_webstore_id("not-an-extension-id").is_none());
    }

    #[test]
    fn unwraps_crx2_crx3_and_resolves_manifest_i18n() {
        let mut zip_buf = Vec::new();
        {
            let mut zw = zip::ZipWriter::new(Cursor::new(&mut zip_buf));
            let opts = SimpleFileOptions::default();
            zw.start_file("manifest.json", opts).unwrap();
            zw.write_all(
                br#"{"manifest_version":3,"name":"__MSG_extName__","version":"1.2.3","action":{"default_popup":"popup.html"}}"#,
            )
            .unwrap();
            zw.start_file("_locales/en/messages.json", opts).unwrap();
            zw.write_all(br#"{"extName":{"message":"Sample Blocker"}}"#)
                .unwrap();
            zw.finish().unwrap();
        }

        // Mock CRX3 header wrapping ZIP
        let mut crx3 = Vec::new();
        crx3.extend_from_slice(b"Cr24");
        crx3.extend_from_slice(&3u32.to_le_bytes());
        let hdr = b"\x12\x06\x0a\x04test";
        crx3.extend_from_slice(&(hdr.len() as u32).to_le_bytes());
        crx3.extend_from_slice(hdr);
        crx3.extend_from_slice(&zip_buf);

        let (pk, inner_zip) = unwrap_crx_or_zip(&crx3, None).unwrap();
        assert_eq!(pk.as_deref(), Some(b"test".as_slice()));
        assert_eq!(inner_zip, zip_buf.as_slice());

        let tmp = std::env::temp_dir().join("obstruct-ext-unit-test");
        let _ = fs::remove_dir_all(&tmp);
        unpack_zip_to_dir(inner_zip, &tmp).unwrap();
        let rec = inspect_unpacked_extension(&tmp, "abcdefghijklmnopabcdefghijklmnop".into(), "crx")
            .unwrap();
        assert_eq!(rec.name, "Sample Blocker");
        assert_eq!(rec.version, "1.2.3");
        assert_eq!(rec.popup_path.as_deref(), Some("popup.html"));
        let _ = fs::remove_dir_all(&tmp);
    }
}
