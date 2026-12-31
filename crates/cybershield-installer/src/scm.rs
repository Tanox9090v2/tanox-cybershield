//! Native SCM operations. No shell command line or localized output to parse.
use super::*;
use std::time::{Duration, Instant};
use windows_service::{
    service::{
        Service, ServiceAccess, ServiceErrorControl, ServiceInfo, ServiceStartType, ServiceState,
        ServiceType,
    },
    service_manager::{ServiceManager, ServiceManagerAccess},
    Error,
};
use windows_sys::Win32::Foundation::ERROR_SERVICE_DOES_NOT_EXIST;

const FILES: [&str; 4] = [
    "TanoxCyberShield.exe",
    "tanox-cybershield-svc.exe",
    "uninstall.exe",
    "rules",
];

fn open_existing(manager: &ServiceManager, access: ServiceAccess) -> Result<Option<Service>> {
    match manager.open_service(
        SERVICE_NAME,
        access | ServiceAccess::STOP | ServiceAccess::QUERY_STATUS,
    ) {
        Ok(service) => Ok(Some(service)),
        Err(Error::Winapi(err))
            if err.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) =>
        {
            Ok(None)
        }
        Err(err) => Err(err).context("Ouverture du service Tanox CyberShield"),
    }
}

fn wait_for(service: &Service, expected: ServiceState) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        let status = service.query_status()?;
        if status.current_state == expected {
            return Ok(());
        }
        if status.current_state == ServiceState::Stopped || Instant::now() >= deadline {
            bail!(
                "Service : état attendu {expected:?}, obtenu {:?}, code {:?}",
                status.current_state,
                status.exit_code
            );
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn stop(service: &Service) -> Result<()> {
    match service.query_status()?.current_state {
        ServiceState::Stopped => return Ok(()),
        ServiceState::StopPending => (),
        _ => {
            service.stop()?;
        }
    }
    wait_for(service, ServiceState::Stopped)
}

pub fn uninstall() -> Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    if let Some(service) = open_existing(&manager, ServiceAccess::DELETE)? {
        stop(&service)?;
        service.delete()?;
    }
    Ok(())
}

fn service_info(target: &Path) -> ServiceInfo {
    ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: SERVICE_DISPLAY_NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: target.join("tanox-cybershield-svc.exe"),
        launch_arguments: vec![],
        dependencies: vec![],
        account_name: None,
        account_password: None,
    }
}

// Only replace our payload. In particular do not remove other files added to the
// installation folder. Keep the previous payload until the SCM reports Running.
fn swap_payload(
    target: &Path,
    stage: &Path,
    backup: &Path,
    activate: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let mut saved = Vec::new();
    let mut installed = Vec::new();
    let result = (|| {
        for name in FILES {
            let path = target.join(name);
            if path.try_exists()? {
                fs::rename(&path, backup.join(name)).with_context(|| {
                    format!(
                        "Impossible de remplacer {}. Fermez l'interface CyberShield et réessayez.",
                        path.display()
                    )
                })?;
                saved.push(name);
            }
            fs::rename(stage.join(name), path)?;
            installed.push(name);
        }
        activate()
    })();
    if let Err(error) = result {
        for name in installed.into_iter().rev() {
            fs::rename(target.join(name), stage.join(name)).with_context(|| {
                format!(
                    "Retour arrière interrompu. Sauvegarde : {}",
                    backup.display()
                )
            })?;
        }
        for name in saved {
            fs::rename(backup.join(name), target.join(name))
                .with_context(|| format!("Restauration impossible depuis {}", backup.display()))?;
        }
        return Err(error);
    }
    Ok(())
}

pub fn install(target: &Path) -> Result<()> {
    fs::create_dir_all(target)?;
    let stage = target.join(".install-staging");
    let backup = target.join(".install-backup");
    // Disallow concurrent setup and never overwrite a failed rollback.
    fs::create_dir(&stage).context("Installation déjà en cours ou dossier temporaire existant")?;
    let result = install_staged(target, &stage, &backup);
    if let Err(err) = fs::remove_dir_all(&stage) {
        eprintln!("Nettoyage temporaire : {err}");
    }
    result
}

fn install_staged(target: &Path, stage: &Path, backup: &Path) -> Result<()> {
    deploy_payload(None, stage)?;
    fs::copy(std::env::current_exe()?, stage.join("uninstall.exe"))?;
    if !stage.join("rules").is_dir() || FILES[..3].iter().any(|name| !stage.join(name).is_file()) {
        bail!("Fichiers d'installation incomplets.");
    }
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;
    let access = ServiceAccess::START
        | ServiceAccess::QUERY_STATUS
        | ServiceAccess::CHANGE_CONFIG
        | ServiceAccess::STOP;
    let existing = open_existing(&manager, access)?;
    let running = match &existing {
        Some(service) => service.query_status()?.current_state == ServiceState::Running,
        None => false,
    };
    let ui_lock = lock_ui_for_maintenance(target)?;
    fs::create_dir(backup).context("Sauvegarde précédente à conserver, mise à jour interrompue")?;
    if let Some(service) = &existing {
        if let Err(err) = stop(service) {
            let _ = fs::remove_dir(backup);
            return Err(err).context("Arrêt avant mise à jour");
        }
    }
    let result = swap_payload(target, stage, backup, || {
        let info = service_info(target);
        let created;
        let service = match &existing {
            Some(service) => {
                service.change_config(&info)?;
                service
            }
            None => {
                created = manager.create_service(&info, access | ServiceAccess::DELETE)?;
                &created
            }
        };
        let start = (|| -> Result<()> {
            service
                .set_description("Protection temps réel et analyse hors ligne Tanox CyberShield")?;
            service.start::<&str>(&[])?;
            wait_for(service, ServiceState::Running)
        })();
        if start.is_err() {
            stop(service)?;
            if existing.is_none() {
                service.delete()?;
            }
        }
        start.context("Démarrage du service Tanox CyberShield")
    });
    drop(ui_lock);
    if result.is_ok() {
        fs::remove_dir_all(backup).context("Nettoyage de la sauvegarde après installation")?;
    } else if fs::remove_dir(backup).is_ok() && running {
        if let Some(service) = existing {
            service
                .start::<&str>(&[])
                .context("Redémarrage de l'ancienne version après échec")?;
            wait_for(&service, ServiceState::Running)?;
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maintenance_refuses_locked_ui_before_service_changes() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = std::env::temp_dir().join(format!("cs-lock-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("TanoxCyberShield.exe");
        assert!(lock_ui_for_maintenance(&dir).unwrap().is_none());
        fs::write(&path, "original").unwrap();
        let busy = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&path)
            .unwrap();
        assert!(lock_ui_for_maintenance(&dir).is_err());
        drop(busy);
        let lock = lock_ui_for_maintenance(&dir).unwrap();
        fs::rename(&path, dir.join("previous")).unwrap();
        drop(lock);
        assert_eq!(fs::read(dir.join("previous")).unwrap(), b"original");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn native_service_uses_separate_path_and_arguments() {
        let dir = Path::new(DEFAULT_INSTALL_DIR);
        let info = service_info(dir);
        assert_eq!(info.executable_path, dir.join("tanox-cybershield-svc.exe"));
        assert_eq!(info.start_type, ServiceStartType::AutoStart);
        assert!(info.launch_arguments.is_empty());
    }

    #[test]
    fn failed_activation_and_partial_copy_restore_previous_files() -> Result<()> {
        let root = std::env::temp_dir().join(format!("tanox-scm-test-{}", std::process::id()));
        fs::create_dir(&root)?;
        let stage = root.join("stage");
        let backup = root.join("backup");
        fs::create_dir(&stage)?;
        fs::create_dir(&backup)?;
        for name in FILES {
            fs::write(root.join(name), "old")?;
            fs::write(stage.join(name), "new")?;
        }
        fs::write(root.join("other"), "keep")?;
        assert!(swap_payload(&root, &stage, &backup, || bail!("failed startup")).is_err());
        for name in FILES {
            assert_eq!(fs::read_to_string(root.join(name))?, "old");
        }
        fs::remove_file(stage.join("rules"))?;
        assert!(swap_payload(&root, &stage, &backup, || Ok(())).is_err());
        for name in FILES {
            assert_eq!(fs::read_to_string(root.join(name))?, "old");
        }
        fs::write(stage.join("rules"), "new")?;
        swap_payload(&root, &stage, &backup, || Ok(()))?;
        for name in FILES {
            assert_eq!(fs::read_to_string(root.join(name))?, "new");
        }
        assert_eq!(fs::read_to_string(root.join("other"))?, "keep");
        fs::remove_dir_all(&root)?;
        Ok(())
    }
}
