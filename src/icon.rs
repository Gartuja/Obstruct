use std::io::Cursor;

static OBSTRUCT_ICO: &[u8] = include_bytes!("../assets/obstruct.ico");

/// Clean dragon-serpent Ouroboros SVG (256x256 viewBox).
pub const OBSTRUCT_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" fill="none">
  <defs>
    <linearGradient id="obsGrad" x1="36" y1="216" x2="216" y2="36" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#0D9488"/>
      <stop offset="55%" stop-color="#10B981"/>
      <stop offset="100%" stop-color="#5EEAD4"/>
    </linearGradient>
    <mask id="obsEye">
      <rect width="256" height="256" fill="white"/>
      <circle cx="57" cy="64" r="3.4" fill="black"/>
    </mask>
  </defs>
  <g mask="url(#obsEye)" fill="url(#obsGrad)">
    <path d="M 73 61
             C 98 34, 148 22, 189 44
             C 226 65, 236 122, 215 169
             C 194 214, 138 234, 90 214
             C 56 198, 40 164, 38 134
             L 32 129 L 38 124
             L 31 117 L 38 112
             L 33 103
             L 40 88
             L 45 101
             C 43 129, 51 159, 72 180
             C 104 212, 160 206, 186 168
             C 208 134, 200 84, 168 62
             C 138 43, 100 50, 77 72
             L 72 79 L 65 92 L 56 110 L 51 107
             L 54 100 L 50 98 L 56 94 L 52 92 L 58 88 L 54 86 L 62 81
             C 65 77, 65 73, 59 73
             L 55 78 L 53 74 L 49 79 L 47 74 L 43 80 L 41 75 L 36 81 L 34 76
             L 28 77 L 26 72 L 35 64 L 45 63 L 54 57 L 58 51 L 65 56
             Z"/>
  </g>
</svg>
"##;

pub fn load_tao_icons() -> (Option<tao::window::Icon>, Option<tao::window::Icon>) {
    let Ok(dir) = ico::IconDir::read(Cursor::new(OBSTRUCT_ICO)) else {
        return (None, None);
    };

    let mut small = None;
    let mut large = None;
    for entry in dir.entries() {
        if let Ok(img) = entry.decode() {
            let w = img.width();
            let h = img.height();
            let rgba = img.rgba_data().to_vec();
            if w == 32 && h == 32 {
                small = tao::window::Icon::from_rgba(rgba, w, h).ok();
            } else if w == 256 && h == 256 {
                large = tao::window::Icon::from_rgba(rgba, w, h).ok();
            }
        }
    }
    (small, large)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_obstruct_ico_and_svg() {
        let (small, large) = load_tao_icons();
        assert!(small.is_some());
        assert!(large.is_some());
        assert!(OBSTRUCT_SVG.contains("viewBox=\"0 0 256 256\""));
    }
}
