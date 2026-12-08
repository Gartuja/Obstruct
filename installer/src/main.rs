#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use flate2::read::GzDecoder;
use rfd::{FileDialog, MessageButtons, MessageDialog, MessageDialogResult, MessageLevel};
use std::io::{Read, Write};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
    CoUninitialize, IPersistFile,
};
use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
use windows_core::{HSTRING, Interface, PCWSTR};
use winreg::RegKey;
use winreg::enums::HKEY_CURRENT_USER;

const OBSTRUCT_EXE_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/Obstruct.exe.gz"));
const WEBVIEW_DLL_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/WebView2Loader.dll.gz"));
const UNINSTALL_REG_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Obstruct";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

struct CliOptions {
    silent: bool,
    uninstall: bool,
    no_shortcuts: bool,
    no_registry: bool,
    dir: Option<PathBuf>,
}

fn parse_args() -> CliOptions {
    let args: Vec<String> = std::env::args().collect();
    let exe_is_uninstall = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_lowercase()))
        .is_some_and(|n| n.contains("uninstall"));

    let mut opts = CliOptions {
        silent: false,
        uninstall: exe_is_uninstall,
        no_shortcuts: false,
        no_registry: false,
        dir: None,
    };

    let mut i = 1;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--silent" | "/S" | "/s" => opts.silent = true,
            "--uninstall" | "/uninstall" => opts.uninstall = true,
            "--no-shortcuts" => opts.no_shortcuts = true,
            "--no-registry" => opts.no_registry = true,
            "--dir" if i + 1 < args.len() => {
                opts.dir = Some(PathBuf::from(&args[i + 1]));
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    opts
}

fn default_install_dir() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from(r"C:\Users\Public"))
        .join("Programs")
        .join("Obstruct")
}

fn extract_gz(compressed: &[u8], dest: &Path) -> Result<u64, String> {
    let mut decoder = GzDecoder::new(compressed);
    let mut buf = Vec::new();
    decoder
        .read_to_end(&mut buf)
        .map_err(|e| format!("Falha ao descomprimir {}: {e}", dest.display()))?;
    let mut f = std::fs::File::create(dest)
        .map_err(|e| format!("Falha ao gravar {}: {e}", dest.display()))?;
    f.write_all(&buf)
        .map_err(|e| format!("Falha ao escrever {}: {e}", dest.display()))?;
    Ok(buf.len() as u64)
}

fn create_shortcut(
    lnk_path: &Path,
    target_exe: &Path,
    args: &str,
    work_dir: &Path,
    desc: &str,
) -> Result<(), String> {
    if let Some(parent) = lnk_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    unsafe {
        let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let init_ok = hr.is_ok();
        let res = (|| -> Result<(), String> {
            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)
                .map_err(|e| format!("ShellLink: {e}"))?;
            let target_h = HSTRING::from(target_exe.as_os_str());
            let args_h = HSTRING::from(args);
            let dir_h = HSTRING::from(work_dir.as_os_str());
            let desc_h = HSTRING::from(desc);
            let lnk_h = HSTRING::from(lnk_path.as_os_str());

            link.SetPath(PCWSTR(target_h.as_ptr()))
                .map_err(|e| format!("SetPath: {e}"))?;
            if !args.is_empty() {
                link.SetArguments(PCWSTR(args_h.as_ptr()))
                    .map_err(|e| format!("SetArguments: {e}"))?;
            }
            link.SetWorkingDirectory(PCWSTR(dir_h.as_ptr()))
                .map_err(|e| format!("SetWorkingDirectory: {e}"))?;
            link.SetDescription(PCWSTR(desc_h.as_ptr()))
                .map_err(|e| format!("SetDescription: {e}"))?;
            link.SetIconLocation(PCWSTR(target_h.as_ptr()), 0)
                .map_err(|e| format!("SetIconLocation: {e}"))?;

            let pf: IPersistFile = link.cast().map_err(|e| format!("IPersistFile: {e}"))?;
            pf.Save(PCWSTR(lnk_h.as_ptr()), true)
                .map_err(|e| format!("Save .lnk: {e}"))?;
            Ok(())
        })();
        if init_ok {
            CoUninitialize();
        }
        res
    }
}

fn register_uninstall(install_dir: &Path, total_bytes: u64) -> Result<(), String> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (key, _) = hkcu
        .create_subkey(UNINSTALL_REG_PATH)
        .map_err(|e| format!("Registro Windows: {e}"))?;

    let exe_path = install_dir.join("Obstruct.exe");
    let uninst_path = install_dir.join("Uninstall.exe");
    let size_kb = ((total_bytes / 1024).max(1)) as u32;

    let _ = key.set_value("DisplayName", &"Obstruct");
    let _ = key.set_value("DisplayVersion", &"0.9.0");
    let _ = key.set_value("Publisher", &"Obstruct");
    let _ = key.set_value("InstallLocation", &install_dir.to_string_lossy().as_ref());
    let _ = key.set_value("DisplayIcon", &format!("{},0", exe_path.display()));
    let _ = key.set_value(
        "UninstallString",
        &format!("\"{}\" --uninstall", uninst_path.display()),
    );
    let _ = key.set_value(
        "QuietUninstallString",
        &format!("\"{}\" --uninstall --silent", uninst_path.display()),
    );
    let _ = key.set_value("NoModify", &1u32);
    let _ = key.set_value("NoRepair", &1u32);
    let _ = key.set_value("EstimatedSize", &size_kb);
    Ok(())
}

fn start_menu_folder() -> Option<PathBuf> {
    dirs::config_dir().map(|c| c.join("Microsoft").join("Windows").join("Start Menu").join("Programs").join("Obstruct"))
}

fn desktop_shortcut_path() -> Option<PathBuf> {
    dirs::desktop_dir().map(|d| d.join("Obstruct.lnk"))
}

fn run_install(opts: &CliOptions) -> Result<(), String> {
    let default_dir = default_install_dir();
    let install_dir = if let Some(custom) = &opts.dir {
        custom.clone()
    } else if opts.silent {
        default_dir
    } else {
        let choice = MessageDialog::new()
            .set_level(MessageLevel::Info)
            .set_title("Instalador do Obstruct 0.9.0")
            .set_description(format!(
                "Instalar o navegador Obstruct (Seguro, Leve e Simples).\n\nPasta padrão:\n{}\n\n• Sim: Instalar na pasta padrão\n• Não: Escolher outra pasta\n• Cancelar: Sair",
                default_dir.display()
            ))
            .set_buttons(MessageButtons::YesNoCancel)
            .show();

        match choice {
            MessageDialogResult::Yes => default_dir,
            MessageDialogResult::No => {
                let Some(picked) = FileDialog::new()
                    .set_title("Escolha onde instalar o Obstruct")
                    .pick_folder()
                else {
                    return Ok(());
                };
                if picked
                    .file_name()
                    .is_some_and(|n| n.eq_ignore_ascii_case("Obstruct"))
                {
                    picked
                } else {
                    picked.join("Obstruct")
                }
            }
            _ => return Ok(()),
        }
    };

    std::fs::create_dir_all(&install_dir)
        .map_err(|e| format!("Não foi possível criar a pasta {}: {e}", install_dir.display()))?;

    let exe_dst = install_dir.join("Obstruct.exe");
    let dll_dst = install_dir.join("WebView2Loader.dll");
    let uninst_dst = install_dir.join("Uninstall.exe");

    let mut total_bytes = 0u64;
    total_bytes += extract_gz(OBSTRUCT_EXE_GZ, &exe_dst)?;
    total_bytes += extract_gz(WEBVIEW_DLL_GZ, &dll_dst)?;

    if let Ok(self_exe) = std::env::current_exe() {
        if self_exe != uninst_dst {
            let _ = std::fs::copy(&self_exe, &uninst_dst);
        }
    }

    if !opts.no_shortcuts {
        if let Some(desktop_lnk) = desktop_shortcut_path() {
            let _ = create_shortcut(
                &desktop_lnk,
                &exe_dst,
                "",
                &install_dir,
                "Obstruct — Navegador seguro, leve e simples",
            );
        }
        if let Some(sm_dir) = start_menu_folder() {
            let _ = create_shortcut(
                &sm_dir.join("Obstruct.lnk"),
                &exe_dst,
                "",
                &install_dir,
                "Obstruct — Navegador seguro, leve e simples",
            );
            let _ = create_shortcut(
                &sm_dir.join("Desinstalar Obstruct.lnk"),
                &uninst_dst,
                "--uninstall",
                &install_dir,
                "Desinstalar o navegador Obstruct",
            );
        }
    }

    if !opts.no_registry {
        let _ = register_uninstall(&install_dir, total_bytes);
    }

    if !opts.silent {
        let launch = MessageDialog::new()
            .set_level(MessageLevel::Info)
            .set_title("Obstruct instalado com sucesso")
            .set_description(format!(
                "O Obstruct foi instalado em:\n{}\n\nDeseja abrir o navegador agora?",
                install_dir.display()
            ))
            .set_buttons(MessageButtons::YesNo)
            .show();
        if matches!(launch, MessageDialogResult::Yes) {
            let _ = std::process::Command::new(&exe_dst)
                .current_dir(&install_dir)
                .spawn();
        }
    }

    Ok(())
}

fn run_uninstall(opts: &CliOptions) -> Result<(), String> {
    let target_dir = opts
        .dir
        .clone()
        .or_else(|| {
            RegKey::predef(HKEY_CURRENT_USER)
                .open_subkey(UNINSTALL_REG_PATH)
                .ok()
                .and_then(|k| k.get_value::<String, _>("InstallLocation").ok())
                .map(PathBuf::from)
        })
        .or_else(|| {
            std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(Path::to_path_buf))
        })
        .unwrap_or_else(default_install_dir);

    if !opts.silent {
        let confirm = MessageDialog::new()
            .set_level(MessageLevel::Warning)
            .set_title("Desinstalar Obstruct")
            .set_description(format!(
                "Remover os arquivos de programa do Obstruct de:\n{}?\n\n(Seus favoritos e configurações em AppData serão preservados.)",
                target_dir.display()
            ))
            .set_buttons(MessageButtons::YesNo)
            .show();
        if !matches!(confirm, MessageDialogResult::Yes) {
            return Ok(());
        }
    }

    let _ = std::fs::remove_file(target_dir.join("Obstruct.exe"));
    let _ = std::fs::remove_file(target_dir.join("WebView2Loader.dll"));

    if !opts.no_shortcuts {
        if let Some(desktop_lnk) = desktop_shortcut_path() {
            let _ = std::fs::remove_file(desktop_lnk);
        }
        if let Some(sm_dir) = start_menu_folder() {
            let _ = std::fs::remove_dir_all(sm_dir);
        }
    }

    if !opts.no_registry {
        let _ = RegKey::predef(HKEY_CURRENT_USER).delete_subkey_all(UNINSTALL_REG_PATH);
    }

    // Schedule clean removal of Uninstall.exe and empty install folder after exit
    let uninst = target_dir.join("Uninstall.exe");
    if uninst.exists() {
        let u_esc = uninst.to_string_lossy().replace('\'', "''");
        let d_esc = target_dir.to_string_lossy().replace('\'', "''");
        let ps = format!(
            "Start-Sleep -Milliseconds 800; Remove-Item -LiteralPath '{}' -Force -ErrorAction SilentlyContinue; Remove-Item -LiteralPath '{}' -ErrorAction SilentlyContinue",
            u_esc, d_esc
        );
        let _ = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                &ps,
            ])
            .current_dir(std::env::temp_dir())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
    }

    if !opts.silent {
        let _ = MessageDialog::new()
            .set_level(MessageLevel::Info)
            .set_title("Obstruct desinstalado")
            .set_description("O Obstruct foi removido com sucesso.")
            .set_buttons(MessageButtons::Ok)
            .show();
    }

    Ok(())
}

fn main() {
    let opts = parse_args();
    let res = if opts.uninstall {
        run_uninstall(&opts)
    } else {
        run_install(&opts)
    };

    if let Err(err) = res {
        if !opts.silent {
            let _ = MessageDialog::new()
                .set_level(MessageLevel::Error)
                .set_title("Erro — Instalador do Obstruct")
                .set_description(&err)
                .set_buttons(MessageButtons::Ok)
                .show();
        } else {
            eprintln!("ERR: {err}");
        }
        std::process::exit(1);
    }
}
