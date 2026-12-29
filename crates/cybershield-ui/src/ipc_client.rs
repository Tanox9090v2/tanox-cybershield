use cybershield_common::ipc::{read_frame, write_frame, IpcRequest, IpcResponse};
use cybershield_common::models::ThreatDetection;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub enum IpcClientError {
    ServiceOffline(String),
    Io(String),
}

impl std::fmt::Display for IpcClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IpcClientError::ServiceOffline(msg) => write!(f, "Service hors ligne : {}", msg),
            IpcClientError::Io(msg) => write!(f, "Erreur IPC : {}", msg),
        }
    }
}

pub fn normalize_pipe_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return cybershield_common::DEFAULT_PIPE_NAME.to_string();
    }
    #[cfg(windows)]
    {
        if trimmed.starts_with(r"\\.\pipe\") || trimmed.starts_with(r"\\") {
            trimmed.to_string()
        } else {
            format!(r"\\.\pipe\{}", trimmed)
        }
    }
    #[cfg(not(windows))]
    {
        trimmed.to_string()
    }
}

pub fn is_admin_required_error(resp: &IpcResponse) -> bool {
    matches!(
        resp,
        IpcResponse::Error { code, .. } if code.eq_ignore_ascii_case("ADMIN_REQUIRED")
    )
}

#[derive(Debug, Clone)]
pub enum RequestTag {
    PollStatus,
    PollScanProgress,
    LoadConfig,
    LoadQuarantine,
    LoadBehaviorAlerts,
    LoadHistory,
    UserAction {
        label: String,
    },
    DetectAiServers,
    ListAiModels,
    TestAiConnection,
    BuildAiPreview {
        threat: ThreatDetection,
    },
    ExplainWithAi,
    UpdateSignatures,
    RollbackSignatures,
    ExportReport {
        output_path: String,
    },
}

pub struct WorkerEvent {
    pub tag: RequestTag,
    pub request: IpcRequest,
    pub result: Result<IpcResponse, IpcClientError>,
}

struct WorkerCommand {
    tag: RequestTag,
    request: IpcRequest,
}

pub struct IpcWorker {
    pipe_name: String,
    tx: Sender<WorkerCommand>,
    rx: Receiver<WorkerEvent>,
    repaint_ctx: Arc<Mutex<Option<egui::Context>>>,
}

impl IpcWorker {
    pub fn spawn(pipe_name: String) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::channel::<WorkerCommand>();
        let (evt_tx, evt_rx) = mpsc::channel::<WorkerEvent>();
        let repaint_ctx: Arc<Mutex<Option<egui::Context>>> = Arc::new(Mutex::new(None));
        let worker_ctx = Arc::clone(&repaint_ctx);
        let worker_pipe = pipe_name.clone();

        thread::Builder::new()
            .name("cybershield-ipc-worker".to_string())
            .spawn(move || {
                while let Ok(cmd) = cmd_rx.recv() {
                    let result = send_request_sync(&worker_pipe, &cmd.request);
                    let _ = evt_tx.send(WorkerEvent {
                        tag: cmd.tag,
                        request: cmd.request,
                        result,
                    });
                    if let Ok(guard) = worker_ctx.lock() {
                        if let Some(ctx) = guard.as_ref() {
                            ctx.request_repaint();
                        }
                    }
                }
            })
            .expect("Failed to spawn IPC worker thread");

        Self {
            pipe_name,
            tx: cmd_tx,
            rx: evt_rx,
            repaint_ctx,
        }
    }

    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    pub fn bind_context(&self, ctx: &egui::Context) {
        if let Ok(mut guard) = self.repaint_ctx.lock() {
            if guard.is_none() {
                *guard = Some(ctx.clone());
            }
        }
    }

    pub fn send(&self, tag: RequestTag, request: IpcRequest) {
        let _ = self.tx.send(WorkerCommand { tag, request });
    }

    pub fn drain_events(&self) -> Vec<WorkerEvent> {
        let mut events = Vec::new();
        while let Ok(ev) = self.rx.try_recv() {
            events.push(ev);
        }
        events
    }
}

#[cfg(windows)]
fn to_wide_null(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
pub fn send_request_sync(pipe_name: &str, req: &IpcRequest) -> Result<IpcResponse, IpcClientError> {
    use std::fs::File;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{
        GetLastError, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_PIPE_BUSY, GENERIC_READ,
        GENERIC_WRITE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, OPEN_EXISTING, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT,
    };
    use windows_sys::Win32::System::Pipes::WaitNamedPipeW;

    let wide_pipe = to_wide_null(pipe_name);
    let mut handle = INVALID_HANDLE_VALUE;

    for attempt in 0..4 {
        let h = unsafe {
            CreateFileW(
                wide_pipe.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                std::ptr::null_mut(),
            )
        };
        if h != INVALID_HANDLE_VALUE {
            handle = h;
            break;
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_PIPE_BUSY {
            let waited = unsafe { WaitNamedPipeW(wide_pipe.as_ptr(), 1500) };
            if waited == 0 && attempt == 3 {
                return Err(IpcClientError::Io(
                    "Le canal du service est occupé (délai expiré).".to_string(),
                ));
            }
            thread::sleep(Duration::from_millis(80));
            continue;
        }
        if err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND {
            return Err(IpcClientError::ServiceOffline(format!(
                "Canal introuvable ({})",
                pipe_name
            )));
        }
        return Err(IpcClientError::Io(format!(
            "Connexion au service impossible (erreur Windows {})",
            err
        )));
    }

    if handle == INVALID_HANDLE_VALUE {
        return Err(IpcClientError::ServiceOffline(
            "Impossible d'ouvrir le canal du service".to_string(),
        ));
    }

    let mut pipe_file = unsafe { File::from_raw_handle(handle as _) };
    write_frame(&mut pipe_file, req).map_err(|e| IpcClientError::Io(e.to_string()))?;
    let resp: IpcResponse =
        read_frame(&mut pipe_file).map_err(|e| IpcClientError::Io(e.to_string()))?;
    Ok(resp)
}

#[cfg(unix)]
pub fn send_request_sync(pipe_name: &str, req: &IpcRequest) -> Result<IpcResponse, IpcClientError> {
    use std::io::ErrorKind;
    use std::os::unix::net::UnixStream;

    let mut stream = UnixStream::connect(pipe_name).map_err(|e| match e.kind() {
        ErrorKind::NotFound | ErrorKind::ConnectionRefused => {
            IpcClientError::ServiceOffline(format!("Socket Unix introuvable ({})", pipe_name))
        }
        _ => IpcClientError::Io(format!("Connexion socket Unix impossible : {}", e)),
    })?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    write_frame(&mut stream, req).map_err(|e| IpcClientError::Io(e.to_string()))?;
    let resp: IpcResponse =
        read_frame(&mut stream).map_err(|e| IpcClientError::Io(e.to_string()))?;
    Ok(resp)
}

#[cfg(all(not(windows), not(unix)))]
pub fn send_request_sync(
    _pipe_name: &str,
    _req: &IpcRequest,
) -> Result<IpcResponse, IpcClientError> {
    Err(IpcClientError::ServiceOffline(
        "IPC local non pris en charge sur cette plateforme.".to_string(),
    ))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElevatedIpcJob {
    pub pipe_name: String,
    pub request: IpcRequest,
    pub response_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElevatedIpcOutcome {
    pub ok: bool,
    pub response: Option<IpcResponse>,
    pub error_message: Option<String>,
}

/// Launches a silent elevated instance of `TanoxCyberShield.exe --elevated-ipc <req_file> --req-sha256 <hex>`
/// via Windows UAC (`runas`). Passing the SHA-256 digest on the immutable UAC command line prevents any
/// TOCTOU tampering of the temp file before or during UAC approval.
#[cfg(windows)]
pub fn launch_elevated_ipc(_pipe_name: &str, request: &IpcRequest) -> Result<PathBuf, String> {
    use sha2::{Digest, Sha256};
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let exe = std::env::current_exe()
        .map_err(|e| format!("Impossible de localiser l'exécutable : {}", e))?;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let pid = std::process::id();
    let temp_dir = std::env::temp_dir();
    let base_name = format!("tanox_uac_{}_{}", pid, ts);
    let req_path = temp_dir.join(format!("{}.req.json", base_name));
    let res_path = temp_dir.join(format!("{}.res.json", base_name));

    let job = ElevatedIpcJob {
        pipe_name: cybershield_common::DEFAULT_PIPE_NAME.to_string(),
        request: request.clone(),
        response_path: String::new(), // Never trusted from JSON; derived strictly inside elevated helper
    };
    let json = serde_json::to_string(&job)
        .map_err(|e| format!("Erreur sérialisation requête UAC : {}", e))?;
    let mut hasher = Sha256::new();
    hasher.update(json.as_bytes());
    let req_sha256 = hex::encode(hasher.finalize());

    std::fs::write(&req_path, &json)
        .map_err(|e| format!("Impossible d'écrire le fichier temporaire UAC : {}", e))?;

    let verb = to_wide_null("runas");
    let file = to_wide_null(&exe.to_string_lossy());
    let params = to_wide_null(&format!(
        "--elevated-ipc \"{}\" --req-sha256 {}",
        req_path.display(),
        req_sha256
    ));

    let rc = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            std::ptr::null(),
            SW_HIDE,
        )
    } as isize;

    if rc <= 32 {
        let _ = wipe_and_delete(&req_path);
        return Err(
            "Élévation administrateur (UAC) annulée ou refusée par l'utilisateur.".to_string(),
        );
    }

    Ok(res_path)
}

#[cfg(not(windows))]
pub fn launch_elevated_ipc(_pipe_name: &str, _request: &IpcRequest) -> Result<PathBuf, String> {
    Err("Élévation UAC disponible uniquement sur Windows.".to_string())
}

fn wipe_and_delete(path: &Path) -> std::io::Result<()> {
    if let Ok(meta) = std::fs::metadata(path) {
        let zeros = vec![0u8; (meta.len() as usize).min(256 * 1024)];
        let _ = std::fs::write(path, zeros);
    }
    std::fs::remove_file(path)
}

/// Runs inside the short-lived elevated child process (`TanoxCyberShield.exe --elevated-ipc <file> --req-sha256 <hex>`).
/// Verifies the immutable SHA-256 hash before parsing, connects ONLY to `DEFAULT_PIPE_NAME`,
/// and derives the `.res.json` output strictly inside the same directory without trusting any path from JSON.
pub fn run_elevated_ipc_mode(req_path: &Path, expected_sha256: Option<&str>) -> i32 {
    use sha2::{Digest, Sha256};

    let Some(expected) = expected_sha256.filter(|s| s.len() == 64) else {
        let _ = wipe_and_delete(req_path);
        return 4;
    };

    // Refuse symlinked temp request files
    if std::fs::symlink_metadata(req_path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(true)
    {
        return 5;
    }

    let raw_bytes = match std::fs::read(req_path) {
        Ok(b) => b,
        Err(_) => return 2,
    };
    let _ = wipe_and_delete(req_path);

    let mut hasher = Sha256::new();
    hasher.update(&raw_bytes);
    let actual_sha256 = hex::encode(hasher.finalize());
    if !actual_sha256.eq_ignore_ascii_case(expected) {
        // TOCTOU tampering detected: abort immediately without executing any privileged command!
        return 6;
    }

    let job: ElevatedIpcJob = match serde_json::from_slice(&raw_bytes) {
        Ok(j) => j,
        Err(_) => return 3,
    };

    // ALWAYS connect strictly to the hardcoded official service Named Pipe (never trust JSON pipe_name)
    let outcome = match send_request_sync(cybershield_common::DEFAULT_PIPE_NAME, &job.request) {
        Ok(resp) => {
            let ok = matches!(resp, IpcResponse::Ok { .. });
            ElevatedIpcOutcome {
                ok,
                response: Some(resp),
                error_message: None,
            }
        }
        Err(err) => ElevatedIpcOutcome {
            ok: false,
            response: None,
            error_message: Some(err.to_string()),
        },
    };

    // Derive response file strictly from validated `req_path` (replace `.req.json` -> `.res.json`)
    if let Some(fname) = req_path.file_name().and_then(|s| s.to_str()) {
        if let Some(stem) = fname.strip_suffix(".req.json") {
            if let Some(parent) = req_path.parent() {
                let derived_res = parent.join(format!("{}.res.json", stem));
                if let Ok(json) = serde_json::to_string(&outcome) {
                    let _ = std::fs::OpenOptions::new()
                        .create_new(true)
                        .write(true)
                        .open(&derived_res)
                        .and_then(|mut f| std::io::Write::write_all(&mut f, json.as_bytes()));
                }
            }
        }
    }

    if outcome.ok {
        0
    } else {
        1
    }
}

/// Requests Windows UAC to start the TanoxCyberShieldSvc Windows Service using absolute System32\sc.exe.
#[cfg(windows)]
pub fn launch_start_service_elevated() -> Result<(), String> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let sc_path = format!(r"{}\System32\sc.exe", sys_root);
    let verb = to_wide_null("runas");
    let file = to_wide_null(&sc_path);
    let params = to_wide_null(&format!("start {}", cybershield_common::SERVICE_NAME));

    let rc = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            std::ptr::null(),
            SW_HIDE,
        )
    } as isize;

    if rc <= 32 {
        return Err(
            "Démarrage du service annulé ou refusé par l'utilisateur (UAC).".to_string(),
        );
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn launch_start_service_elevated() -> Result<(), String> {
    Err("Démarrage du service Windows non supporté sur cette plateforme.".to_string())
}
