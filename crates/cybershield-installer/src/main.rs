use anyhow::{bail, Context, Result};
use cybershield_common::{APP_NAME, APP_VERSION, SERVICE_DISPLAY_NAME, SERVICE_NAME};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

const DEFAULT_INSTALL_DIR: &str = r"C:\Program Files\Tanox CyberShield";
const UNINSTALL_REG_SUBKEY: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\TanoxCyberShield";
const CTX_FILE_SUBKEY: &str = r"*\shell\TanoxCyberShieldScan";
const CTX_DIR_SUBKEY: &str = r"Directory\shell\TanoxCyberShieldScan";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct MockSystemState {
    services: BTreeMap<String, MockServiceEntry>,
    registry_keys: BTreeMap<String, BTreeMap<String, String>>,
    shortcuts: Vec<String>,
    installed_files_sha256: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MockServiceEntry {
    service_name: String,
    display_name: String,
    binary_path: String,
    start_type: String,
    description: String,
}

struct InstallerArgs {
    uninstall: bool,
    dry_run: bool,
    mock_root: Option<PathBuf>,
    source_dir: Option<PathBuf>,
    install_dir: Option<PathBuf>,
    quiet: bool,
}

fn main() -> Result<()> {
    let args = parse_args();

    if args.uninstall {
        run_uninstall(&args)
    } else {
        run_install(&args)
    }
}

fn parse_args() -> InstallerArgs {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let get_val = |flag: &str| -> Option<PathBuf> {
        raw.iter()
            .position(|a| a == flag)
            .and_then(|i| raw.get(i + 1))
            .map(PathBuf::from)
    };
    InstallerArgs {
        uninstall: raw.iter().any(|a| a == "--uninstall" || a == "/uninstall"),
        dry_run: raw.iter().any(|a| a == "--dry-run"),
        mock_root: get_val("--mock-root"),
        source_dir: get_val("--source-dir"),
        install_dir: get_val("--install-dir"),
        quiet: raw.iter().any(|a| a == "--quiet" || a == "/S"),
    }
}

fn system32_bin(name: &str) -> PathBuf {
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    PathBuf::from(sys_root).join("System32").join(name)
}

fn validate_install_dir(dir: &Path) -> Result<()> {
    let s = dir.to_string_lossy();
    if s.is_empty() || !dir.is_absolute() {
        bail!("Chemin d'installation invalide (doit être absolu) : {}", s);
    }
    if s.contains("..")
        || s.chars()
            .any(|c| matches!(c, '"' | '&' | '|' | '<' | '>' | '%' | '\r' | '\n' | ';' | '`'))
    {
        bail!("Caractères interdits dans le chemin d'installation : {}", s);
    }
    Ok(())
}

fn run_install(args: &InstallerArgs) -> Result<()> {
    let is_mock = args.mock_root.is_some();
    let target_dir = if let Some(ref root) = args.mock_root {
        root.join("Program Files").join("Tanox CyberShield")
    } else {
        args.install_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_INSTALL_DIR))
    };
    validate_install_dir(&target_dir)?;

    if !is_mock && !args.dry_run {
        #[cfg(windows)]
        if !is_process_elevated() {
            relaunch_elevated()?;
            return Ok(());
        }
    }

    if !args.quiet {
        println!(
            "=== {} v{} — Installation {}===",
            APP_NAME,
            APP_VERSION,
            if args.dry_run {
                "(DRY-RUN) "
            } else if is_mock {
                "(MOCK-ROOT) "
            } else {
                ""
            }
        );
        println!("Dossier cible : {}", target_dir.display());
    }

    if args.dry_run {
        println!("[DRY-RUN] Déploiement dans {}", target_dir.display());
        println!("[DRY-RUN] Enregistrement du service Windows {}", SERVICE_NAME);
        println!("[DRY-RUN] Création raccourci Menu Démarrer + menu contextuel Explorateur + Désinstallation");
        return Ok(());
    }

    fs::create_dir_all(&target_dir)
        .with_context(|| format!("Création du dossier {}", target_dir.display()))?;

    // Deploy payload from --source-dir, adjacent payload.zip, or sibling executables/rules
    deploy_payload(args.source_dir.as_deref(), &target_dir)?;

    // Copy current installer binary as `uninstall.exe` inside install dir
    if let Ok(self_exe) = std::env::current_exe() {
        let uninstall_exe = target_dir.join("uninstall.exe");
        if self_exe != uninstall_exe {
            let _ = fs::copy(&self_exe, &uninstall_exe);
        }
    }

    let svc_exe = target_dir.join("tanox-cybershield-svc.exe");
    let ui_exe = target_dir.join("TanoxCyberShield.exe");
    let uninst_exe = target_dir.join("uninstall.exe");

    if let Some(ref mock_root) = args.mock_root {
        // Record full simulated Windows installation (service + registry + shortcuts + file hashes)
        let start_menu_dir = mock_root
            .join("ProgramData")
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Tanox CyberShield");
        fs::create_dir_all(&start_menu_dir)?;
        let shortcut_file = start_menu_dir.join("Tanox CyberShield.lnk.json");
        let shortcut_meta = serde_json::json!({
            "name": APP_NAME,
            "target": ui_exe.to_string_lossy(),
            "working_dir": target_dir.to_string_lossy(),
            "icon": ui_exe.to_string_lossy(),
        });
        fs::write(&shortcut_file, serde_json::to_string_pretty(&shortcut_meta)?)?;

        let mut mock_state = MockSystemState::default();
        mock_state.services.insert(
            SERVICE_NAME.to_string(),
            MockServiceEntry {
                service_name: SERVICE_NAME.to_string(),
                display_name: SERVICE_DISPLAY_NAME.to_string(),
                binary_path: format!("\"{}\"", svc_exe.display()),
                start_type: "auto".to_string(),
                description: "Service de protection temps réel et d'analyse hors ligne Tanox CyberShield".to_string(),
            },
        );

        let mut file_ctx = BTreeMap::new();
        file_ctx.insert(
            "(Default)".to_string(),
            "Analyser avec Tanox CyberShield".to_string(),
        );
        file_ctx.insert("Icon".to_string(), ui_exe.to_string_lossy().into_owned());
        file_ctx.insert(
            "command".to_string(),
            format!("\"{}\" --scan \"%1\"", ui_exe.display()),
        );
        mock_state
            .registry_keys
            .insert(format!("HKCR\\{}", CTX_FILE_SUBKEY), file_ctx.clone());
        mock_state
            .registry_keys
            .insert(format!("HKCR\\{}", CTX_DIR_SUBKEY), file_ctx);

        let mut uninst_reg = BTreeMap::new();
        uninst_reg.insert("DisplayName".to_string(), APP_NAME.to_string());
        uninst_reg.insert("DisplayVersion".to_string(), APP_VERSION.to_string());
        uninst_reg.insert("Publisher".to_string(), "Tanox CyberShield Contributors".to_string());
        uninst_reg.insert(
            "InstallLocation".to_string(),
            target_dir.to_string_lossy().into_owned(),
        );
        uninst_reg.insert(
            "UninstallString".to_string(),
            format!("\"{}\" --uninstall", uninst_exe.display()),
        );
        uninst_reg.insert("DisplayIcon".to_string(), ui_exe.to_string_lossy().into_owned());
        mock_state
            .registry_keys
            .insert(format!("HKLM\\{}", UNINSTALL_REG_SUBKEY), uninst_reg);

        mock_state
            .shortcuts
            .push(shortcut_file.to_string_lossy().into_owned());
        mock_state.installed_files_sha256 = hash_directory_files(&target_dir)?;

        let reg_path = mock_root.join("mock_registry.json");
        fs::write(&reg_path, serde_json::to_string_pretty(&mock_state)?)?;

        if !args.quiet {
            println!(
                "Installation simulée terminée ({} fichiers déployés, registre simulé écrit).",
                mock_state.installed_files_sha256.len()
            );
        }
        return Ok(());
    }

    // Real Windows installation
    register_windows_service(&svc_exe)?;
    register_explorer_context_menu(&ui_exe)?;
    register_uninstall_entry(&target_dir, &ui_exe, &uninst_exe)?;
    create_start_menu_shortcut(&ui_exe, &target_dir)?;

    if !args.quiet {
        println!("Installation de {} v{} terminée avec succès.", APP_NAME, APP_VERSION);
    }
    Ok(())
}

fn run_uninstall(args: &InstallerArgs) -> Result<()> {
    let is_mock = args.mock_root.is_some();
    let target_dir = if let Some(ref root) = args.mock_root {
        root.join("Program Files").join("Tanox CyberShield")
    } else {
        args.install_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_INSTALL_DIR))
    };
    validate_install_dir(&target_dir)?;

    if !is_mock && !args.dry_run {
        #[cfg(windows)]
        if !is_process_elevated() {
            relaunch_elevated()?;
            return Ok(());
        }
        // Guard against arbitrary directory deletion via --uninstall --install-dir
        let looks_like_tanox = target_dir.join("tanox-cybershield-svc.exe").exists()
            || target_dir.join("TanoxCyberShield.exe").exists()
            || target_dir
                .file_name()
                .and_then(|s| s.to_str())
                .map(|s| s.eq_ignore_ascii_case("Tanox CyberShield"))
                .unwrap_or(false);
        if target_dir.exists() && !looks_like_tanox {
            bail!(
                "Sécurité : refus de supprimer {} (ne correspond pas à une installation Tanox CyberShield).",
                target_dir.display()
            );
        }
    }

    if !args.quiet {
        println!(
            "=== {} — Désinstallation propre {}===",
            APP_NAME,
            if args.dry_run {
                "(DRY-RUN) "
            } else if is_mock {
                "(MOCK-ROOT) "
            } else {
                ""
            }
        );
    }

    if args.dry_run {
        println!("[DRY-RUN] Arrêt et suppression du service {}", SERVICE_NAME);
        println!("[DRY-RUN] Suppression tâches planifiées, clés registre, raccourcis et {}", target_dir.display());
        return Ok(());
    }

    if let Some(ref mock_root) = args.mock_root {
        // Complete zero-remnant mock uninstall (works even when invoked from <target_dir>\uninstall.exe!)
        let start_menu_dir = mock_root
            .join("ProgramData")
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Tanox CyberShield");
        if start_menu_dir.exists() {
            fs::remove_dir_all(&start_menu_dir)?;
        }
        let reg_path = mock_root.join("mock_registry.json");
        if reg_path.exists() {
            fs::remove_file(&reg_path)?;
        }
        if target_dir.exists() {
            // If currently running from inside target_dir (e.g. uninstall.exe), rename self out into %TEMP% first!
            // Windows permits renaming a running executable on the same volume, enabling synchronous 0-remnant cleanup!
            if let Ok(self_exe) = std::env::current_exe() {
                let canon_self = fs::canonicalize(&self_exe).unwrap_or(self_exe.clone());
                let canon_target = fs::canonicalize(&target_dir).unwrap_or(target_dir.clone());
                if canon_self.starts_with(&canon_target) {
                    let relocated = std::env::temp_dir().join(format!(
                        "tanox_uninst_relocated_{}.exe",
                        std::process::id()
                    ));
                    if fs::rename(&self_exe, &relocated).is_ok() {
                        schedule_delete_on_reboot(&relocated);
                    }
                }
            }
            fs::remove_dir_all(&target_dir)?;
        }
        if !args.quiet {
            println!("Désinstallation simulée complète : 0 reste Tanox dans {}.", mock_root.display());
        }
        return Ok(());
    }

    // Real Windows uninstall — 0 remnants (strictly using absolute System32 binaries, never cmd.exe /C!)
    let sc = system32_bin("sc.exe");
    let reg = system32_bin("reg.exe");
    let schtasks = system32_bin("schtasks.exe");

    let _ = Command::new(&sc).args(["stop", SERVICE_NAME]).output();
    std::thread::sleep(std::time::Duration::from_secs(1));
    let _ = Command::new(&sc).args(["delete", SERVICE_NAME]).output();

    // Remove any potential scheduled tasks
    let _ = Command::new(&schtasks)
        .args(["/Delete", "/TN", "TanoxCyberShieldScan", "/F"])
        .output();

    // Remove Explorer context menu & Add/Remove Programs registry keys
    let _ = Command::new(&reg)
        .args(["delete", &format!("HKCR\\{}", CTX_FILE_SUBKEY), "/f"])
        .output();
    let _ = Command::new(&reg)
        .args(["delete", &format!("HKCR\\{}", CTX_DIR_SUBKEY), "/f"])
        .output();
    let _ = Command::new(&reg)
        .args(["delete", &format!("HKLM\\{}", UNINSTALL_REG_SUBKEY), "/f"])
        .output();

    // Remove Start Menu shortcuts
    if let Ok(pd) = std::env::var("ProgramData") {
        let sm = PathBuf::from(pd)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Tanox CyberShield");
        if sm.exists() {
            let _ = fs::remove_dir_all(&sm);
        }
    }

    // Remove installation folder safely without any cmd.exe shell invocation
    if target_dir.exists() {
        if let Ok(self_exe) = std::env::current_exe() {
            let canon_self = fs::canonicalize(&self_exe).unwrap_or(self_exe.clone());
            let canon_target = fs::canonicalize(&target_dir).unwrap_or(target_dir.clone());
            if canon_self.starts_with(&canon_target) {
                let relocated = std::env::temp_dir().join(format!(
                    "tanox_uninst_relocated_{}.exe",
                    std::process::id()
                ));
                if fs::rename(&self_exe, &relocated).is_ok() {
                    schedule_delete_on_reboot(&relocated);
                } else {
                    schedule_delete_on_reboot(&self_exe);
                    schedule_delete_on_reboot(&target_dir);
                }
            }
        }
        let _ = fs::remove_dir_all(&target_dir);
    }

    if !args.quiet {
        println!("Désinstallation complète de {} terminée (0 reste).", APP_NAME);
    }
    Ok(())
}

fn schedule_delete_on_reboot(path: &Path) {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT};
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        unsafe {
            let _ = MoveFileExW(wide.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT);
        }
    }
    #[cfg(not(windows))]
    {
        let _ = path;
    }
}

#[cfg(has_embedded_payload)]
const EMBEDDED_PAYLOAD_ZIP: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/embedded_payload.zip"));

fn deploy_payload(source_override: Option<&Path>, target_dir: &Path) -> Result<()> {
    // 1. Explicit CLI --source-dir override
    if let Some(src) = source_override {
        if src.is_file() && src.extension().and_then(|s| s.to_str()) == Some("zip") {
            return extract_safe_zip_file(src, target_dir);
        }
        return copy_payload_from_dir(src, target_dir);
    }

    // 2. FIRST PRIORITY: Self-contained embedded payload compiled inside Setup executable!
    // (Prevents untrusted payload.zip hijacking when Setup.exe is launched from Downloads!)
    #[cfg(has_embedded_payload)]
    {
        let cursor = std::io::Cursor::new(EMBEDDED_PAYLOAD_ZIP);
        return extract_safe_zip_reader(cursor, target_dir);
    }

    // 3. Fallback for unbundled developer builds only
    #[cfg(not(has_embedded_payload))]
    {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."));
        copy_payload_from_dir(&exe_dir, target_dir)
    }
}

fn copy_payload_from_dir(src_dir: &Path, target_dir: &Path) -> Result<()> {
    let bins = ["tanox-cybershield-svc.exe", "TanoxCyberShield.exe"];
    let mut copied_bins = 0usize;
    for bin in bins {
        let src = src_dir.join(bin);
        if src.is_file() {
            fs::copy(&src, target_dir.join(bin))
                .with_context(|| format!("Copie de {} échouée", src.display()))?;
            copied_bins += 1;
        }
    }

    let rules_candidates = [
        src_dir.join("rules"),
        src_dir.join("..").join("..").join("rules"),
    ];
    for rc in rules_candidates {
        if rc.is_dir() {
            copy_dir_recursive(&rc, &target_dir.join("rules"))?;
            break;
        }
    }
    if copied_bins == 0 {
        bail!(
            "Aucun binaire Tanox CyberShield trouvé dans {} (fournissez --source-dir ou utilisez l'installateur complet).",
            src_dir.display()
        );
    }
    Ok(())
}

fn extract_safe_zip_file(zip_path: &Path, target_dir: &Path) -> Result<()> {
    let file = fs::File::open(zip_path)
        .with_context(|| format!("Ouverture de {}", zip_path.display()))?;
    extract_safe_zip_reader(file, target_dir)
}

fn extract_safe_zip_reader<R: Read + std::io::Seek>(reader: R, target_dir: &Path) -> Result<()> {
    let mut archive = zip::ZipArchive::new(reader)?;
    let mut total_bytes: u64 = 0;
    const MAX_PAYLOAD_BYTES: u64 = 256 * 1024 * 1024;

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let name = entry.name().replace('\\', "/");
        if name.starts_with('/') || name.contains("..") || name.contains(':') {
            bail!("Archive payload.zip rejetée : chemin non sécurisé '{}'", name);
        }
        let dest = target_dir.join(&name);
        if entry.is_dir() {
            fs::create_dir_all(&dest)?;
        } else {
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            let remaining = MAX_PAYLOAD_BYTES.saturating_sub(total_bytes);
            let mut buf = Vec::new();
            entry
                .by_ref()
                .take(remaining.saturating_add(1))
                .read_to_end(&mut buf)?;
            total_bytes = total_bytes.saturating_add(buf.len() as u64);
            if total_bytes > MAX_PAYLOAD_BYTES {
                bail!("Archive payload.zip rejetée : taille décompressée excessive");
            }
            fs::write(&dest, buf)?;
        }
    }
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let dest = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &dest)?;
        } else if ty.is_file() {
            fs::copy(entry.path(), dest)?;
        }
    }
    Ok(())
}

fn hash_directory_files(root: &Path) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    collect_hashes(root, root, &mut map)?;
    Ok(map)
}

fn collect_hashes(root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_dir() {
            collect_hashes(root, &p, out)?;
        } else if p.is_file() {
            let bytes = fs::read(&p)?;
            let mut hasher = Sha256::new();
            hasher.update(&bytes);
            let rel = p
                .strip_prefix(root)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(rel, hex::encode(hasher.finalize()));
        }
    }
    Ok(())
}

fn register_windows_service(svc_exe: &Path) -> Result<()> {
    let sc = system32_bin("sc.exe");
    let _ = Command::new(&sc).args(["stop", SERVICE_NAME]).output();
    let _ = Command::new(&sc).args(["delete", SERVICE_NAME]).output();
    let bin_arg = format!("binPath= \"{}\"", svc_exe.display());
    let disp_arg = format!("DisplayName= \"{}\"", SERVICE_DISPLAY_NAME);
    let out = Command::new(&sc)
        .args(["create", SERVICE_NAME, &bin_arg, "start=", "auto", &disp_arg])
        .output()
        .context("Exécution de sc.exe create")?;
    if !out.status.success() {
        bail!(
            "sc.exe create échoué : {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let _ = Command::new(&sc)
        .args([
            "description",
            SERVICE_NAME,
            "Service de protection temps réel et d'analyse hors ligne Tanox CyberShield",
        ])
        .output();
    let _ = Command::new(&sc).args(["start", SERVICE_NAME]).output();
    Ok(())
}

fn register_explorer_context_menu(ui_exe: &Path) -> Result<()> {
    let reg = system32_bin("reg.exe");
    let ui_str = ui_exe.to_string_lossy();
    let cmd_val = format!("\"{}\" --scan \"%1\"", ui_str);

    for base in [
        format!("HKCR\\{}", CTX_FILE_SUBKEY),
        format!("HKCR\\{}", CTX_DIR_SUBKEY),
    ] {
        let _ = Command::new(&reg)
            .args([
                "add",
                &base,
                "/ve",
                "/t",
                "REG_SZ",
                "/d",
                "Analyser avec Tanox CyberShield",
                "/f",
            ])
            .output();
        let _ = Command::new(&reg)
            .args(["add", &base, "/v", "Icon", "/t", "REG_SZ", "/d", &ui_str, "/f"])
            .output();
        let _ = Command::new(&reg)
            .args([
                "add",
                &format!("{}\\command", base),
                "/ve",
                "/t",
                "REG_SZ",
                "/d",
                &cmd_val,
                "/f",
            ])
            .output();
    }
    Ok(())
}

fn register_uninstall_entry(target_dir: &Path, ui_exe: &Path, uninst_exe: &Path) -> Result<()> {
    let reg = system32_bin("reg.exe");
    let key = format!("HKLM\\{}", UNINSTALL_REG_SUBKEY);
    let pairs = [
        ("DisplayName", APP_NAME.to_string()),
        ("DisplayVersion", APP_VERSION.to_string()),
        ("Publisher", "Tanox CyberShield Contributors".to_string()),
        ("InstallLocation", target_dir.to_string_lossy().into_owned()),
        ("DisplayIcon", ui_exe.to_string_lossy().into_owned()),
        (
            "UninstallString",
            format!("\"{}\" --uninstall", uninst_exe.display()),
        ),
    ];
    for (name, val) in pairs {
        let _ = Command::new(&reg)
            .args(["add", &key, "/v", name, "/t", "REG_SZ", "/d", &val, "/f"])
            .output();
    }
    Ok(())
}

fn create_start_menu_shortcut(ui_exe: &Path, target_dir: &Path) -> Result<()> {
    let Ok(pd) = std::env::var("ProgramData") else {
        return Ok(());
    };
    let sm_dir = PathBuf::from(pd)
        .join("Microsoft")
        .join("Windows")
        .join("Start Menu")
        .join("Programs")
        .join("Tanox CyberShield");
    fs::create_dir_all(&sm_dir)?;
    let lnk = sm_dir.join("Tanox CyberShield.lnk");
    let esc = |p: &Path| p.to_string_lossy().replace('\'', "''");
    let script = format!(
        "$ws = New-Object -ComObject WScript.Shell; $s = $ws.CreateShortcut('{}'); $s.TargetPath = '{}'; $s.WorkingDirectory = '{}'; $s.IconLocation = '{}'; $s.Save()",
        esc(&lnk),
        esc(ui_exe),
        esc(target_dir),
        esc(ui_exe)
    );
    let ps = system32_bin(r"WindowsPowerShell\v1.0\powershell.exe");
    let _ = Command::new(ps)
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &script])
        .output();
    Ok(())
}

#[cfg(windows)]
fn is_process_elevated() -> bool {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: HANDLE = std::ptr::null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 || token.is_null() {
        return false;
    }
    let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut ret = 0u32;
    let res = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            &mut elev as *mut _ as *mut c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret,
        )
    };
    unsafe {
        CloseHandle(token);
    }
    res != 0 && elev.TokenIsElevated != 0
}

#[cfg(windows)]
fn relaunch_elevated() -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let exe = std::env::current_exe()?;
    let args: Vec<String> = std::env::args()
        .skip(1)
        .map(|a| {
            if a.contains(' ') || a.contains('"') {
                format!("\"{}\"", a.replace('"', "\\\""))
            } else {
                a
            }
        })
        .collect();
    let joined = args.join(" ");

    let verb: Vec<u16> = "runas".encode_utf16().chain(std::iter::once(0)).collect();
    let file: Vec<u16> = exe.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let params: Vec<u16> = joined.encode_utf16().chain(std::iter::once(0)).collect();

    let h = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if (h as isize) <= 32 {
        bail!("Élévation UAC refusée ou annulée par l'utilisateur.");
    }
    Ok(())
}
