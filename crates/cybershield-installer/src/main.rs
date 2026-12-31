use anyhow::{bail, Context, Result};
use cybershield_common::{APP_NAME, APP_VERSION, SERVICE_DISPLAY_NAME, SERVICE_NAME};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(all(windows, test))]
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

#[derive(Default)]
struct InstallerArgs {
    elevated_child: bool,
    uninstall: bool,
    dry_run: bool,
    mock_root: Option<PathBuf>,
    source_dir: Option<PathBuf>,
    install_dir: Option<PathBuf>,
    quiet: bool,
}

#[cfg(windows)]
mod scm;

fn main() -> Result<()> {
    let mut args = parse_args(std::env::args().skip(1))?;
    if std::env::current_exe()?
        .file_name()
        .is_some_and(|s| s.eq_ignore_ascii_case("uninstall.exe"))
    {
        args.uninstall = true;
    }
    if args.mock_root.is_none() && !args.dry_run {
        #[cfg(not(windows))]
        bail!("L'installation native requiert Windows.");
        #[cfg(windows)]
        {
            if !args.uninstall && !cfg!(has_embedded_payload) {
                bail!("Utilisez l'installateur autonome avec les fichiers intégrés.");
            }
            if !is_process_elevated()? {
                if args.elevated_child {
                    bail!("Windows n'a pas accordé les droits administrateur demandés.");
                }
                return relaunch_elevated(&args);
            }
        }
    }

    let result = if args.uninstall {
        run_uninstall(&args)
    } else {
        run_install(&args)
    };
    #[cfg(windows)]
    if !args.quiet && args.mock_root.is_none() && !args.dry_run {
        if let Err(ref err) = result {
            use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
            let text: Vec<u16> = format!("{err:#}\0").encode_utf16().collect();
            let title: Vec<u16> = "Tanox CyberShield\0".encode_utf16().collect();
            unsafe {
                MessageBoxW(
                    std::ptr::null_mut(),
                    text.as_ptr(),
                    title.as_ptr(),
                    MB_OK | MB_ICONERROR,
                );
            }
        }
    }
    result
}

fn parse_args(mut raw: impl Iterator<Item = String>) -> Result<InstallerArgs> {
    let mut args = InstallerArgs::default();
    while let Some(flag) = raw.next() {
        match flag.as_str() {
            "--uninstall" | "/uninstall" => args.uninstall = true,
            "--quiet" | "/S" => args.quiet = true,
            "--dry-run" => args.dry_run = true,
            "--elevated-child" => args.elevated_child = true,
            "--mock-root" | "--source-dir" | "--install-dir" => {
                let value = raw
                    .next()
                    .filter(|v| !v.is_empty() && !v.starts_with("--"))
                    .with_context(|| format!("Chemin manquant pour {flag}"))?;
                let dest = match flag.as_str() {
                    "--mock-root" => &mut args.mock_root,
                    "--source-dir" => &mut args.source_dir,
                    _ => &mut args.install_dir,
                };
                if dest.replace(value.into()).is_some() {
                    bail!("Option répétée : {flag}");
                }
            }
            _ => bail!("Option inconnue : {flag}"),
        }
    }
    // A LocalSystem service must never run from a user-controlled folder or payload.
    if args.mock_root.is_none()
        && !args.dry_run
        && (args.source_dir.is_some() || args.install_dir.is_some())
    {
        bail!("--source-dir et --install-dir sont réservés aux simulations.");
    }
    Ok(args)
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
        || s.chars().any(|c| {
            matches!(
                c,
                '"' | '&' | '|' | '<' | '>' | '%' | '\r' | '\n' | ';' | '`'
            )
        })
    {
        bail!("Caractères interdits dans le chemin d'installation : {}", s);
    }
    Ok(())
}

#[cfg(windows)]
fn windows_folder(id: u32) -> Result<PathBuf> {
    use std::{ffi::OsString, os::windows::ffi::OsStringExt, ptr::null_mut};
    use windows_sys::Win32::UI::Shell::SHGetFolderPathW;
    let mut buffer = [0u16; 260];
    let hr = unsafe { SHGetFolderPathW(null_mut(), id as i32, null_mut(), 0, buffer.as_mut_ptr()) };
    if hr != 0 || buffer[0] == 0 {
        bail!("Dossier Windows {id} inaccessible ({hr:#x}).");
    }
    let n = buffer
        .iter()
        .position(|v| *v == 0)
        .context("Chemin système tronqué")?;
    Ok(PathBuf::from(OsString::from_wide(&buffer[..n])))
}

fn installation_directory(args: &InstallerArgs) -> Result<PathBuf> {
    let dir = if let Some(root) = &args.mock_root {
        root.join("Program Files").join("Tanox CyberShield")
    } else if let Some(dir) = &args.install_dir {
        dir.clone()
    } else {
        #[cfg(windows)]
        let base = windows_folder(windows_sys::Win32::UI::Shell::CSIDL_PROGRAM_FILES)?;
        #[cfg(not(windows))]
        let base = PathBuf::from("/opt");
        base.join("Tanox CyberShield")
    };
    validate_install_dir(&dir)?;
    #[cfg(windows)]
    if args.mock_root.is_none() && !args.dry_run && dir.try_exists()? {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if fs::symlink_metadata(&dir)?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            bail!("Le dossier de CyberShield est un lien ou une jonction.");
        }
    }
    Ok(dir)
}

fn start_menu_dir() -> Result<PathBuf> {
    #[cfg(windows)]
    let programs = windows_folder(windows_sys::Win32::UI::Shell::CSIDL_COMMON_PROGRAMS)?;
    #[cfg(not(windows))]
    let programs = PathBuf::from("/opt");
    Ok(programs.join("Tanox CyberShield"))
}

fn run_install(args: &InstallerArgs) -> Result<()> {
    let is_mock = args.mock_root.is_some();
    let target_dir = installation_directory(args)?;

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
        println!(
            "[DRY-RUN] Enregistrement du service Windows {}",
            SERVICE_NAME
        );
        println!("[DRY-RUN] Création raccourci Menu Démarrer + menu contextuel Explorateur + Désinstallation");
        return Ok(());
    }

    #[cfg(windows)]
    if !is_mock {
        scm::install(&target_dir).context("Installation du service Windows")?;
    }
    if is_mock {
        fs::create_dir_all(&target_dir)
            .with_context(|| format!("Création du dossier {}", target_dir.display()))?;

        // Deploy payload from --source-dir, adjacent payload.zip, or sibling executables/rules
        deploy_payload(args.source_dir.as_deref(), &target_dir)?;

        fs::copy(std::env::current_exe()?, target_dir.join("uninstall.exe"))?;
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
        fs::write(
            &shortcut_file,
            serde_json::to_string_pretty(&shortcut_meta)?,
        )?;

        let mut mock_state = MockSystemState::default();
        mock_state.services.insert(
            SERVICE_NAME.to_string(),
            MockServiceEntry {
                service_name: SERVICE_NAME.to_string(),
                display_name: SERVICE_DISPLAY_NAME.to_string(),
                binary_path: format!("\"{}\"", svc_exe.display()),
                start_type: "auto".to_string(),
                description:
                    "Service de protection temps réel et d'analyse hors ligne Tanox CyberShield"
                        .to_string(),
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
        uninst_reg.insert(
            "Publisher".to_string(),
            "Tanox CyberShield Contributors".to_string(),
        );
        uninst_reg.insert(
            "InstallLocation".to_string(),
            target_dir.to_string_lossy().into_owned(),
        );
        uninst_reg.insert(
            "UninstallString".to_string(),
            format!("\"{}\" --uninstall", uninst_exe.display()),
        );
        uninst_reg.insert(
            "DisplayIcon".to_string(),
            ui_exe.to_string_lossy().into_owned(),
        );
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
    register_explorer_context_menu(&ui_exe)?;
    register_uninstall_entry(&target_dir, &ui_exe, &uninst_exe)?;
    create_start_menu_shortcut(&ui_exe, &target_dir)?;

    if !args.quiet {
        println!(
            "Installation de {} v{} terminée avec succès.",
            APP_NAME, APP_VERSION
        );
    }
    Ok(())
}

#[cfg(windows)]
fn lock_ui_for_maintenance(target: &Path) -> Result<Option<fs::File>> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE;
    let ui = target.join("TanoxCyberShield.exe");
    // Reserve write access before stopping the service. Allow renaming for rollback.
    match fs::OpenOptions::new()
        .write(true)
        .share_mode(FILE_SHARE_DELETE)
        .open(ui)
    {
        Ok(handle) => Ok(Some(handle)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => {
            Err(err).context("Fermez CyberShield depuis la zone de notification, puis recommencez.")
        }
    }
}

fn run_uninstall(args: &InstallerArgs) -> Result<()> {
    let is_mock = args.mock_root.is_some();
    let target_dir = installation_directory(args)?;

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
        println!(
            "[DRY-RUN] Suppression clés registre, raccourcis et {}",
            target_dir.display()
        );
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
                    let relocated = std::env::temp_dir()
                        .join(format!("tanox_uninst_relocated_{}.exe", std::process::id()));
                    if fs::rename(&self_exe, &relocated).is_ok() {
                        // Simulations must never touch Windows' pending rename registry.
                        eprintln!("Copie temporaire de simulation : {}", relocated.display());
                    }
                }
            }
            fs::remove_dir_all(&target_dir)?;
        }
        if !args.quiet {
            println!(
                "Désinstallation simulée complète : 0 reste Tanox dans {}.",
                mock_root.display()
            );
        }
        return Ok(());
    }

    #[cfg(windows)]
    let _ui_lock = lock_ui_for_maintenance(&target_dir)?;
    #[cfg(windows)]
    {
        scm::uninstall().context("Suppression du service Windows")?;
        remove_registry_entries()?;
    }
    let sm = start_menu_dir()?;
    let shortcut = sm.join("Tanox CyberShield.lnk");
    if shortcut.try_exists()? {
        fs::remove_file(shortcut)?;
    }
    if sm.try_exists()? && fs::read_dir(&sm)?.next().is_none() {
        fs::remove_dir(sm)?;
    }

    // Keep unrelated files, failed rollback backups and user data intact.
    if target_dir.try_exists()? {
        for name in ["TanoxCyberShield.exe", "tanox-cybershield-svc.exe"] {
            let path = target_dir.join(name);
            if path.try_exists()? {
                fs::remove_file(&path).with_context(|| {
                    format!("Fermez CyberShield pour supprimer {}", path.display())
                })?;
            }
        }
        #[cfg(windows)]
        drop(_ui_lock);
        let rules = target_dir.join("rules");
        if rules.try_exists()? {
            fs::remove_dir_all(&rules)?;
        }
        let exe = target_dir.join("uninstall.exe");
        if exe.try_exists()? {
            if fs::canonicalize(std::env::current_exe()?)? == fs::canonicalize(&exe)? {
                // Both the original and the elevated instance may still map the executable.
                // A reinstall before reboot must not lose its new uninstall.exe.
                let retired = target_dir.join(format!(
                    ".uninstall-{}-{}.exe",
                    std::process::id(),
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)?
                        .as_nanos()
                ));
                fs::rename(&exe, &retired)?;
                schedule_delete_on_reboot(&retired)?;
                schedule_delete_on_reboot(&target_dir)?;
                if !args.quiet {
                    println!("Windows supprimera le désinstallateur au prochain redémarrage.");
                }
            } else {
                fs::remove_file(exe)?;
            }
        }
        if fs::read_dir(&target_dir)?.next().is_none() {
            fs::remove_dir(&target_dir)?;
        }
    }
    if !args.quiet {
        println!("Désinstallation de {} terminée.", APP_NAME);
    }
    Ok(())
}

#[cfg(windows)]
fn remove_registry_entries() -> Result<()> {
    use windows_sys::Win32::{
        Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS},
        System::Registry::{RegDeleteTreeW, HKEY_LOCAL_MACHINE},
    };
    for key in [
        format!(r"SOFTWARE\Classes\{CTX_FILE_SUBKEY}"),
        format!(r"SOFTWARE\Classes\{CTX_DIR_SUBKEY}"),
        UNINSTALL_REG_SUBKEY.to_owned(),
    ] {
        let wide: Vec<u16> = key.encode_utf16().chain([0]).collect();
        let status = unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, wide.as_ptr()) };
        if !matches!(
            status,
            ERROR_SUCCESS | ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND
        ) {
            return Err(std::io::Error::from_raw_os_error(status as i32))
                .with_context(|| format!("Suppression de {key}"));
        }
    }
    Ok(())
}

fn schedule_delete_on_reboot(path: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT};
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            if MoveFileExW(wide.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) == 0 {
                return Err(std::io::Error::last_os_error()).context("Suppression différée");
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = path;
    }
    Ok(())
}

#[cfg(has_embedded_payload)]
const EMBEDDED_PAYLOAD_ZIP: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/embedded_payload.zip"));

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
    let file =
        fs::File::open(zip_path).with_context(|| format!("Ouverture de {}", zip_path.display()))?;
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
            bail!(
                "Archive payload.zip rejetée : chemin non sécurisé '{}'",
                name
            );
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

fn checked_command(cmd: &mut Command) -> Result<()> {
    let output = cmd
        .output()
        .with_context(|| format!("Exécution de {:?}", cmd.get_program()))?;
    if !output.status.success() {
        bail!(
            "{:?} ({}) : {} {}",
            cmd.get_program(),
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(())
}

fn register_explorer_context_menu(ui_exe: &Path) -> Result<()> {
    let reg = system32_bin("reg.exe");
    let ui_str = ui_exe.to_string_lossy();
    let cmd_val = format!("\"{}\" --scan \"%1\"", ui_str);

    for base in [
        format!("HKLM\\SOFTWARE\\Classes\\{}", CTX_FILE_SUBKEY),
        format!("HKLM\\SOFTWARE\\Classes\\{}", CTX_DIR_SUBKEY),
    ] {
        checked_command(Command::new(&reg).args([
            "add",
            &base,
            "/ve",
            "/t",
            "REG_SZ",
            "/d",
            "Analyser avec Tanox CyberShield",
            "/f",
        ]))?;
        checked_command(Command::new(&reg).args([
            "add", &base, "/v", "Icon", "/t", "REG_SZ", "/d", &ui_str, "/f",
        ]))?;
        checked_command(Command::new(&reg).args([
            "add",
            &format!("{}\\command", base),
            "/ve",
            "/t",
            "REG_SZ",
            "/d",
            &cmd_val,
            "/f",
        ]))?;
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
        checked_command(
            Command::new(&reg).args(["add", &key, "/v", name, "/t", "REG_SZ", "/d", &val, "/f"]),
        )?;
    }
    Ok(())
}

fn create_start_menu_shortcut(ui_exe: &Path, target_dir: &Path) -> Result<()> {
    let sm_dir = start_menu_dir()?;
    fs::create_dir_all(&sm_dir)?;
    let lnk = sm_dir.join("Tanox CyberShield.lnk");
    let esc = |p: &Path| p.to_string_lossy().replace('\'', "''");
    let script = format!(
        "$ErrorActionPreference = 'Stop'; $ws = New-Object -ComObject WScript.Shell; $s = $ws.CreateShortcut('{}'); $s.TargetPath = '{}'; $s.WorkingDirectory = '{}'; $s.IconLocation = '{}'; $s.Save()",
        esc(&lnk),
        esc(ui_exe),
        esc(target_dir),
        esc(ui_exe)
    );
    let ps = system32_bin(r"WindowsPowerShell\v1.0\powershell.exe");
    checked_command(Command::new(ps).args([
        "-NoProfile",
        "-NonInteractive",
        "-WindowStyle",
        "Hidden",
        "-Command",
        &script,
    ]))?;
    Ok(())
}

#[cfg(windows)]
fn is_process_elevated() -> Result<bool> {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: HANDLE = std::ptr::null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 || token.is_null() {
        return Err(std::io::Error::last_os_error()).context("Ouverture du jeton Windows");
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
    let error = (res == 0).then(std::io::Error::last_os_error);
    unsafe {
        CloseHandle(token);
    }
    if let Some(err) = error {
        return Err(err).context("Vérification des droits administrateur");
    }
    Ok(elev.TokenIsElevated != 0)
}

#[cfg(windows)]
fn elevated_parameters(args: &InstallerArgs) -> String {
    let mut parameters = String::from("--elevated-child");
    if args.uninstall {
        parameters.push_str(" --uninstall");
    }
    if args.quiet {
        parameters.push_str(" --quiet");
    }
    parameters
}

#[cfg(windows)]
fn relaunch_elevated(args: &InstallerArgs) -> Result<()> {
    use std::os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    };
    use windows_sys::Win32::{
        Foundation::{ERROR_CANCELLED, WAIT_OBJECT_0},
        System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE},
        UI::{
            Shell::{
                ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
            },
            WindowsAndMessaging::SW_SHOWNORMAL,
        },
    };

    let file: Vec<u16> = std::env::current_exe()?
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect();
    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let params: Vec<u16> = elevated_parameters(args)
        .encode_utf16()
        .chain([0])
        .collect();
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of_val(&info) as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = params.as_ptr();
    info.nShow = SW_SHOWNORMAL;
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_CANCELLED as i32) {
            bail!("Demande de droits administrateur annulée.");
        }
        return Err(err).context("Demande de droits administrateur");
    }
    if info.hProcess.is_null() {
        bail!("Processus administrateur introuvable.");
    }
    let child = unsafe { OwnedHandle::from_raw_handle(info.hProcess) };
    let mut code = 0;
    if unsafe { WaitForSingleObject(child.as_raw_handle(), INFINITE) } != WAIT_OBJECT_0
        || unsafe { GetExitCodeProcess(child.as_raw_handle(), &mut code) } == 0
    {
        return Err(std::io::Error::last_os_error()).context("Attente du processus administrateur");
    }
    if code != 0 {
        bail!("L'opération avec droits administrateur a échoué (code {code}).");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn parse(flags: &[&str]) -> Result<InstallerArgs> {
        parse_args(flags.iter().map(|s| s.to_string()))
    }

    #[test]
    fn missing_simulation_path_cannot_trigger_real_install() {
        assert!(parse(&["--mock-root"]).is_err());
        assert!(parse(&["--mock-root", "--uninstall"]).is_err());
        assert!(parse(&["--mockroot", "dir"]).is_err());
    }

    #[test]
    fn real_service_never_uses_untrusted_overrides() {
        for flag in ["--install-dir", "--source-dir"] {
            assert!(parse(&[flag, "dir"]).is_err());
            assert!(parse(&["--mock-root", "mock", flag, "dir"]).is_ok());
            assert!(parse(&["--dry-run", flag, "dir"]).is_ok());
        }
    }

    #[cfg(windows)]
    #[test]
    fn uac_relaunch_passes_only_canonical_flags() {
        let args = parse(&["/uninstall", "/S"]).unwrap();
        let flags = elevated_parameters(&args);
        assert_eq!(flags, "--elevated-child --uninstall --quiet");
        let child = parse_args(flags.split_whitespace().map(str::to_owned)).unwrap();
        assert!(child.elevated_child && child.uninstall && child.quiet);
        assert_eq!(
            elevated_parameters(&parse(&[]).unwrap()),
            "--elevated-child"
        );
    }
}
