use crate::icon::OBSTRUCT_SVG;
use std::path::Path;

pub const CHROME_HTML_RAW: &str = include_str!("chrome.html");
pub const INTERNAL_HTML_RAW: &str = include_str!("internal.html");
pub const PANEL_HTML_RAW: &str = include_str!("panel.html");
pub const POPOVER_HTML_RAW: &str = include_str!("popover.html");

fn image_mime_for_path(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" | "jfif" => "image/jpeg",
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
        "/panel.html" => ("text/html; charset=utf-8", PANEL_HTML_RAW.as_bytes().to_vec()),
        "/popover.html" => ("text/html; charset=utf-8", POPOVER_HTML_RAW.as_bytes().to_vec()),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serves_shell_assets_and_wallpaper_mime() {
        let (mime_html, body_html) = serve_shell_asset("/internal.html", None);
        assert_eq!(mime_html, "text/html; charset=utf-8");
        assert!(String::from_utf8_lossy(&body_html).contains("Aparência e customização"));

        let (mime_panel, _) = serve_shell_asset("/panel.html", None);
        assert_eq!(mime_panel, "text/html; charset=utf-8");

        let tmp = std::env::temp_dir().join("obstruct-wallpaper-test.jpg");
        std::fs::write(&tmp, b"JFIF-MOCK").unwrap();
        let (mime_img, body_img) = serve_shell_asset("/wallpaper", Some(&tmp));
        assert_eq!(mime_img, "image/jpeg");
        assert_eq!(body_img, b"JFIF-MOCK");
        let _ = std::fs::remove_file(&tmp);
    }
}
