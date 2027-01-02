use cybershield_common::ipc::{read_frame, write_frame, IpcRequest, IpcResponse};
use cybershield_common::models::ThreatDetection;
#[cfg(windows)]
#[path = "elevation.rs"]
mod elevation;
#[cfg(windows)]
#[path = "service_identity.rs"]
mod service_identity;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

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
        let local = trimmed.strip_prefix(r"\\.\pipe\").unwrap_or(trimmed);
        if local.is_empty() || local.contains(['\\', '/', ':', '\0']) {
            return String::new();
        }
        format!(r"\\.\pipe\{}", local)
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
    UserAction { label: String },
    SaveAi,
    DetectAiServers,
    ListAiModels,
    TestAiConnection,
    BuildAiPreview { threat: ThreatDetection },
    ExplainWithAi,
    UpdateSignatures,
    RollbackSignatures,
    CheckAppUpdate,
    DownloadAppUpdate,
    ExportReport { output_path: String },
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
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_WRITE_DATA, OPEN_EXISTING,
        SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
    };
    use windows_sys::Win32::System::Pipes::WaitNamedPipeW;

    let wide_pipe = to_wide_null(pipe_name);
    let mut handle = INVALID_HANDLE_VALUE;

    for attempt in 0..4 {
        let h = unsafe {
            CreateFileW(
                wide_pipe.as_ptr(),
                GENERIC_READ | FILE_WRITE_DATA,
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
    // Never send even the first frame to a process merely claiming the service pipe.
    // The test/foreground modes use explicitly named, non-production channels.
    if pipe_name.eq_ignore_ascii_case(cybershield_common::DEFAULT_PIPE_NAME) {
        service_identity::verify(&pipe_file, cybershield_common::SERVICE_NAME).map_err(|err| {
            IpcClientError::Io(format!("Impossible d’authentifier le service Windows · {err}"))
        })?;
    }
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

pub fn launch_elevated_ipc(
    pipe_name: &str,
    request: &IpcRequest,
) -> Result<Receiver<Result<IpcResponse, String>>, String> {
    if pipe_name != cybershield_common::DEFAULT_PIPE_NAME || !request.requires_admin() {
        return Err("Commande administrateur refusée sur ce canal.".into());
    }
    #[cfg(windows)]
    {
        let request = request.clone();
        let (tx, rx) = mpsc::channel();
        thread::Builder::new()
            .name("cybershield-uac".into())
            .spawn(move || {
                let _ = tx.send(elevation::exchange(&request).map_err(|e| e.to_string()));
            })
            .map_err(|e| e.to_string())?;
        Ok(rx)
    }
    #[cfg(not(windows))]
    Err("Élévation UAC disponible uniquement sur Windows.".into())
}

pub fn run_elevated_ipc_mode(nonce: &str, expected: Option<&str>) -> i32 {
    #[cfg(windows)]
    if elevation::run(nonce, expected.unwrap_or_default()).is_ok() {
        return 0;
    }
    #[cfg(not(windows))]
    let _ = (nonce, expected);
    1
}

/// Requests Windows UAC to start the TanoxCyberShieldSvc Windows Service using absolute System32\sc.exe.
#[cfg(windows)]
pub fn launch_start_service_elevated() -> Result<(), String> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
    let mut file = vec![0u16; 32768];
    let len = unsafe { GetSystemDirectoryW(file.as_mut_ptr(), file.len() as u32) } as usize;
    if len == 0 || len >= file.len() {
        return Err("Impossible de localiser le dossier système de Windows.".to_owned());
    }
    file.truncate(len);
    file.extend(to_wide_null(r"\sc.exe"));
    let verb = to_wide_null("runas");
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
        return Err("Démarrage du service annulé ou refusé par l'utilisateur (UAC).".to_string());
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn launch_start_service_elevated() -> Result<(), String> {
    Err("Démarrage du service Windows non supporté sur cette plateforme.".to_string())
}
