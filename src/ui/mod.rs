use crate::icon::OBSTRUCT_SVG;

pub const CHROME_HTML_RAW: &str = include_str!("chrome.html");
pub const INTERNAL_HTML_RAW: &str = include_str!("internal.html");

pub fn serve_shell_asset(path: &str) -> (&'static str, Vec<u8>) {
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
        _ => ("text/plain; charset=utf-8", b"Not Found".to_vec()),
    }
}
