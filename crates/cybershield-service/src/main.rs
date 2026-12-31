mod pipe_server;
mod scheduler;
mod state;

use anyhow::{Context, Result};
use cybershield_common::config::default_data_dir;
use cybershield_common::dpapi::DpapiScope;
use cybershield_common::{DEFAULT_PIPE_NAME, SERVICE_NAME};
use cybershield_engine::EngineBundle;
use state::{ServiceOptions, ServiceState};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args: Vec<String> = std::env::args().skip(1).collect();

    // 1. Fast read-only CLI scan mode: `--scan-cli <PATH> [--rules-dir <DIR>] [--json]`
    if let Some(pos) = args.iter().position(|a| a == "--scan-cli") {
        let target = args
            .get(pos + 1)
            .cloned()
            .context("Chemin cible manquant après --scan-cli")?;
        let rules_dir = get_arg_value(&args, "--rules-dir")
            .map(PathBuf::from)
            .unwrap_or_else(default_rules_dir);
        let as_json = args.iter().any(|a| a == "--json");
        return run_scan_cli(PathBuf::from(target), rules_dir, as_json);
    }

    // 2. Isolated User Mode (no Windows SCM / admin privileges required, ideal for automated tests!)
    if args.iter().any(|a| a == "--user-mode") {
        let data_dir = get_arg_value(&args, "--data-dir")
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join("TanoxCyberShieldUserMode"));
        let pipe_name = get_arg_value(&args, "--pipe-name")
            .unwrap_or_else(|| DEFAULT_PIPE_NAME.to_string());
        let rules_dir = get_arg_value(&args, "--rules-dir")
            .map(PathBuf::from)
            .unwrap_or_else(default_rules_dir);
        let enforce_admin = args.iter().any(|a| a == "--enforce-admin");
        let watch_defaults = !args.iter().any(|a| a == "--no-default-watch");
        let extra_watch_dirs = get_all_arg_values(&args, "--watch-dir")
            .into_iter()
            .map(PathBuf::from)
            .collect();

        let opts = ServiceOptions {
            data_dir,
            rules_dir,
            pipe_name,
            running_as_service: false,
            enforce_admin,
            dpapi_scope: DpapiScope::CurrentUser,
            watch_defaults,
            extra_watch_dirs,
        };
        return run_foreground(opts);
    }

    // 3. Console Mode (interactive debugging / local service run)
    if args.iter().any(|a| a == "--console") {
        let data_dir = get_arg_value(&args, "--data-dir")
            .map(PathBuf::from)
            .unwrap_or_else(default_data_dir);
        let pipe_name = get_arg_value(&args, "--pipe-name")
            .unwrap_or_else(|| DEFAULT_PIPE_NAME.to_string());
        let rules_dir = get_arg_value(&args, "--rules-dir")
            .map(PathBuf::from)
            .unwrap_or_else(default_rules_dir);

        let opts = ServiceOptions {
            data_dir,
            rules_dir,
            pipe_name,
            running_as_service: false,
            enforce_admin: true,
            dpapi_scope: DpapiScope::CurrentUser,
            watch_defaults: true,
            extra_watch_dirs: Vec::new(),
        };
        return run_foreground(opts);
    }

    // 4. Native Windows Service Mode via SCM, or Unix foreground daemon (systemd / launchd)
    #[cfg(windows)]
    {
        win_service::run_windows_service()
    }
    #[cfg(not(windows))]
    {
        let data_dir = get_arg_value(&args, "--data-dir")
            .map(PathBuf::from)
            .unwrap_or_else(default_data_dir);
        let pipe_name = get_arg_value(&args, "--pipe-name")
            .unwrap_or_else(|| DEFAULT_PIPE_NAME.to_string());
        let rules_dir = get_arg_value(&args, "--rules-dir")
            .map(PathBuf::from)
            .unwrap_or_else(default_rules_dir);

        let opts = ServiceOptions {
            data_dir,
            rules_dir,
            pipe_name,
            running_as_service: true,
            enforce_admin: false,
            dpapi_scope: DpapiScope::CurrentUser,
            watch_defaults: true,
            extra_watch_dirs: Vec::new(),
        };
        run_foreground(opts)
    }
}

fn run_foreground(opts: ServiceOptions) -> Result<()> {
    let state = ServiceState::initialize(&opts)?;
    let running = Arc::new(AtomicBool::new(true));
    scheduler::start_scheduler(Arc::clone(&state), Arc::clone(&running));

    tracing::info!(
        "Tanox CyberShield prêt (pipe={}, data_dir={}, enforce_admin={})",
        opts.pipe_name,
        opts.data_dir.display(),
        opts.enforce_admin
    );

    let res = pipe_server::run_pipe_server(opts.pipe_name, Arc::clone(&state), Arc::clone(&running));
    running.store(false, Ordering::SeqCst);
    state.shutdown();
    res
}

fn run_scan_cli(target: PathBuf, rules_dir: PathBuf, as_json: bool) -> Result<()> {
    let started = Instant::now();
    let engine = EngineBundle::load_from_rules_dir(&rules_dir)?;
    let ctrl = Arc::new(cybershield_engine::scanner::ScanControl::new());
    let prog = Arc::new(std::sync::Mutex::new(
        cybershield_common::models::ScanProgress::default(),
    ));
    let scan_type = if target.is_file() {
        cybershield_common::models::ScanType::SingleFile
    } else {
        cybershield_common::models::ScanType::Custom
    };
    let result = engine.scanner.run_scan(
        "cli-scan".to_string(),
        scan_type,
        vec![target],
        Vec::new(),
        None,
        ctrl,
        prog,
    );
    let elapsed_ms = started.elapsed().as_millis();

    if as_json {
        let out = serde_json::json!({
            "elapsed_ms": elapsed_ms,
            "yara_rules": engine.yara.rule_count(),
            "hash_signatures": engine.hash_db.count(),
            "files_scanned": result.files_scanned,
            "files_skipped": result.files_skipped,
            "bytes_scanned": result.bytes_scanned,
            "threats": result.threats,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!(
            "Analyse CLI terminée en {} ms | {} fichiers analysés ({} ignorés) | {} menace(s)",
            elapsed_ms,
            result.files_scanned,
            result.files_skipped,
            result.threats.len()
        );
        for t in &result.threats {
            println!(
                "  [{}] {} ({}) -> {}",
                t.severity.label_fr(),
                t.threat_name,
                t.engine,
                t.file_path
            );
        }
    }

    Ok(())
}

fn default_rules_dir() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("rules");
            if sibling.exists() {
                return sibling;
            }
            // macOS .app/Contents/MacOS/../Resources/rules
            let mac_res = dir.join("..").join("Resources").join("rules");
            if mac_res.exists() {
                return mac_res;
            }
        }
    }
    #[cfg(windows)]
    {
        PathBuf::from(r"C:\Program Files\Tanox CyberShield\rules")
    }
    #[cfg(not(windows))]
    {
        for candidate in [
            "/opt/tanox-cybershield/rules",
            "/usr/local/share/tanox-cybershield/rules",
            "/Applications/Tanox CyberShield.app/Contents/Resources/rules",
        ] {
            let p = PathBuf::from(candidate);
            if p.exists() {
                return p;
            }
        }
        PathBuf::from("rules")
    }
}

fn get_arg_value(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn get_all_arg_values(args: &[String], flag: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (i, a) in args.iter().enumerate() {
        if a == flag {
            if let Some(v) = args.get(i + 1) {
                out.push(v.clone());
            }
        }
    }
    out
}

#[cfg(windows)]
mod win_service {
    use super::*;
    use std::ffi::OsString;
    use std::time::Duration;
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState as WinSvcState,
        ServiceStatus as WinSvcStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::{define_windows_service, service_dispatcher};

    define_windows_service!(ffi_service_main, service_main);

    pub fn run_windows_service() -> Result<()> {
        service_dispatcher::start(SERVICE_NAME, ffi_service_main)
            .context("Échec du démarrage Windows Service Dispatcher (utilisez --console ou --user-mode hors SCM)")?;
        Ok(())
    }

    fn service_main(_arguments: Vec<OsString>) {
        if let Err(e) = run_service_lifecycle() {
            tracing::error!("Erreur fatale service Windows : {:?}", e);
        }
    }

    fn run_service_lifecycle() -> Result<()> {
        let running = Arc::new(AtomicBool::new(true));
        let running_for_handler = Arc::clone(&running);
        let pipe_name = DEFAULT_PIPE_NAME.to_string();
        let pipe_for_handler = pipe_name.clone();

        let status_handle = service_control_handler::register(
            SERVICE_NAME,
            move |control_event| match control_event {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    running_for_handler.store(false, Ordering::SeqCst);
                    pipe_server::poke_pipe_for_shutdown(&pipe_for_handler);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            },
        )?;

        status_handle.set_service_status(WinSvcStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: WinSvcState::StartPending,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 1,
            wait_hint: Duration::from_secs(30),
            process_id: None,
        })?;

        let result = (|| -> Result<()> {
            let data_dir = default_data_dir();
            lock_down_service_data_dir(&data_dir)?;

            let opts = ServiceOptions {
                data_dir,
                rules_dir: default_rules_dir(),
                pipe_name: pipe_name.clone(),
                running_as_service: true,
                enforce_admin: true,
                // Bind DPAPI strictly to NT AUTHORITY\SYSTEM (service account) so standard users cannot decrypt secrets!
                dpapi_scope: DpapiScope::CurrentUser,
                watch_defaults: true,
                extra_watch_dirs: Vec::new(),
            };

            let state = ServiceState::initialize(&opts)?;
            scheduler::start_scheduler(Arc::clone(&state), Arc::clone(&running));

            let result = pipe_server::run_with_ready(pipe_name, Arc::clone(&state), Arc::clone(&running), || {
                status_handle.set_service_status(WinSvcStatus {
                    service_type: ServiceType::OWN_PROCESS,
                    current_state: WinSvcState::Running,
                    controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
                    exit_code: ServiceExitCode::Win32(0),
                    checkpoint: 0,
                    wait_hint: Duration::default(),
                    process_id: None,
                })?;

                Ok(())
            });
            running.store(false, Ordering::SeqCst);
            let _ = status_handle.set_service_status(WinSvcStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: WinSvcState::StopPending,
                controls_accepted: ServiceControlAccept::empty(),
                exit_code: ServiceExitCode::Win32(0),
                checkpoint: 1,
                wait_hint: Duration::from_secs(5),
                process_id: None,
            });

            state.shutdown();

            result
        })();

        status_handle.set_service_status(WinSvcStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: WinSvcState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: if result.is_ok() { ServiceExitCode::Win32(0) } else { ServiceExitCode::ServiceSpecific(1) },
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        })?;

        result
    }

    fn lock_down_service_data_dir(data_dir: &std::path::Path) -> Result<()> {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        use std::os::windows::io::AsRawHandle;
        use std::ptr::null_mut;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SetSecurityInfo,
            SDDL_REVISION_1, SE_FILE_OBJECT,
        };
        use windows_sys::Win32::Security::{
            GetSecurityDescriptorDacl, IsWellKnownSid, WinBuiltinAdministratorsSid,
            WinLocalSystemSid, OWNER_SECURITY_INFORMATION, DACL_SECURITY_INFORMATION,
            PROTECTED_DACL_SECURITY_INFORMATION,
        };
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, READ_CONTROL, WRITE_DAC, FILE_SHARE_READ, FILE_SHARE_WRITE,
        };

        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::ERROR_ALREADY_EXISTS;
        use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
        use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;

        let sddl: Vec<_> = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)\0".encode_utf16().collect();
        let mut sd = null_mut();
        unsafe {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) == 0 {
                return Err(std::io::Error::last_os_error().into());
            }
        }
        struct LocalDescriptor(*mut std::ffi::c_void);
        impl Drop for LocalDescriptor {
            fn drop(&mut self) { unsafe { LocalFree(self.0); } }
        }
        let _owned_sd = LocalDescriptor(sd);
        let attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let wide: Vec<_> = data_dir.as_os_str().encode_wide().chain(Some(0)).collect();
        // Install the restrictive DACL at creation, with no permissive window.
        if unsafe { CreateDirectoryW(wide.as_ptr(), &attrs) } != 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
            return Err(err.into());
        }

        let dir = std::fs::OpenOptions::new()
            .access_mode(READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(data_dir)?;
        let meta = dir.metadata()?;
        anyhow::ensure!(meta.is_dir() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "Répertoire de données non fiable");

        // ProgramData allows ordinary users to create directories. Never adopt a
        // pre-created user-owned config, and set the exact ACL via the same handle.
        let mut owner = null_mut();
        let mut old_sd = null_mut();
        let h = dir.as_raw_handle();
        unsafe {
            let code = GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                &mut owner, null_mut(), null_mut(), null_mut(), &mut old_sd);
            if code != 0 {
                return Err(std::io::Error::from_raw_os_error(code as i32).into());
            }
            let trusted = !owner.is_null() && (IsWellKnownSid(owner, WinLocalSystemSid) != 0 ||
                IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0);
            LocalFree(old_sd);
            anyhow::ensure!(trusted, "Propriétaire du répertoire de données non fiable");
        }

        unsafe {
            let mut acl = null_mut();
            let (mut present, mut defaulted) = (0,0);
            if GetSecurityDescriptorDacl(sd, &mut present, &mut acl, &mut defaulted) == 0 || present == 0 || acl.is_null() {
                anyhow::bail!("ACL du répertoire de données indisponible");
            }
            let code = SetSecurityInfo(h, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(), null_mut(), acl, null_mut());
            if code != 0 {
                return Err(std::io::Error::from_raw_os_error(code as i32).into());
            }
        }
        Ok(())
    }
}
