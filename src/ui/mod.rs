use crate::icon::OBSTRUCT_SVG;
use std::path::Path;

pub const CHROME_HTML_RAW: &str = include_str!("chrome.html");
pub const INTERNAL_HTML_RAW: &str = include_str!("internal.html");

fn image_mime_for_path(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "bmp" => "image/bmp",
        "svg" => "image/svg+xml",
        _ => "application/octet-stream",
    }
}

pub fn serve_shell_asset(path: &str, wallpaper_path: Option<&Path>) -> (&'static str, Vec<u8>) {
    match path {
        "/chrome.html" => (
            "text/html; charset=utf-8",
            CHROME_HTML_RAW
                .replace("<!--OBSTRUCT_LOGO-->", OBSTRUCT_SVG)
                .into_bytes(),
        ),
        "/internal.html" => (
            "text/html; charset=utf-8",
            INTERNAL_HTML_RAW
                .replace("<!--OBSTRUCT_LOGO-->", OBSTRUCT_SVG)
                .into_bytes(),
        ),
        "/obstruct.svg" => ("image/svg+xml; charset=utf-8", OBSTRUCT_SVG.as_bytes().to_vec()),
        "/wallpaper" => {
            if let Some(wp) = wallpaper_path {
                if let Ok(bytes) = std::fs::read(wp) {
                    return (image_mime_for_path(wp), bytes);
                }
            }
            ("text/plain; charset=utf-8", b"Not Found".to_vec())
        }
        _ => ("text/plain; charset=utf-8", b"Not Found".to_vec()),
    }
}
