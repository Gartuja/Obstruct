use std::path::PathBuf;

fn main() {
    #[cfg(target_os = "windows")]
    {
        if std::path::Path::new("assets/obstruct.ico").exists() {
            let mut res = tauri_winres::WindowsResource::new();
            res.set_icon("assets/obstruct.ico")
                .set("ProductName", "Obstruct")
                .set("FileDescription", "Obstruct — Navegador Seguro, Leve e Simples")
                .set("LegalCopyright", "Obstruct");
            if let Err(e) = res.compile() {
                println!("cargo:warning=Falha ao compilar recurso de icone Windows: {e}");
            }
        }

        // Copy WebView2Loader.dll next to compiled binary for standalone GNU builds
        if let Ok(out_dir) = std::env::var("OUT_DIR") {
            let out_path = PathBuf::from(out_dir);
            if let Some(target_profile_dir) = out_path.ancestors().nth(3) {
                let build_dir = target_profile_dir.join("build");
                if let Ok(entries) = std::fs::read_dir(build_dir) {
                    for entry in entries.flatten() {
                        let name = entry.file_name().to_string_lossy().to_string();
                        if name.starts_with("webview2-com-sys-") {
                            let dll = entry.path().join("out").join("x64").join("WebView2Loader.dll");
                            if dll.exists() {
                                let _ = std::fs::copy(
                                    &dll,
                                    target_profile_dir.join("WebView2Loader.dll"),
                                );
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
}
