use flate2::Compression;
use flate2::write::GzEncoder;
use std::io::Write;
use std::path::{Path, PathBuf};

fn compress_asset(src: &Path, dst: &Path) {
    let data = std::fs::read(src).unwrap_or_else(|e| {
        panic!("Falha ao ler arquivo para embutir no instalador ({}): {e}", src.display())
    });
    let file = std::fs::File::create(dst).expect("Falha ao criar payload comprimido");
    let mut enc = GzEncoder::new(file, Compression::best());
    enc.write_all(&data).expect("Falha ao comprimir payload");
    enc.finish().expect("Falha ao finalizar GzEncoder");
}

fn main() {
    println!("cargo:rerun-if-changed=../target/release/obstruct.exe");
    println!("cargo:rerun-if-changed=../target/release/WebView2Loader.dll");
    println!("cargo:rerun-if-changed=../assets/obstruct.ico");

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let release_dir = PathBuf::from("../target/release");
    let exe_src = release_dir.join("obstruct.exe");
    let dll_src = release_dir.join("WebView2Loader.dll");

    if !exe_src.exists() || !dll_src.exists() {
        panic!(
            "Compile o Obstruct em modo release antes do instalador (arquivos ausentes em {}).",
            release_dir.display()
        );
    }

    compress_asset(&exe_src, &out_dir.join("Obstruct.exe.gz"));
    compress_asset(&dll_src, &out_dir.join("WebView2Loader.dll.gz"));

    #[cfg(target_os = "windows")]
    {
        let ico = Path::new("../assets/obstruct.ico");
        if ico.exists() {
            let mut res = tauri_winres::WindowsResource::new();
            res.set_icon("../assets/obstruct.ico")
                .set("ProductName", "Instalador do Obstruct")
                .set("FileDescription", "Instalador Oficial — Obstruct Browser")
                .set("LegalCopyright", "Obstruct");
            if let Err(e) = res.compile() {
                println!("cargo:warning=Falha ao compilar icone do instalador: {e}");
            }
        }
    }
}
