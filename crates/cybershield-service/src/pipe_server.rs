use crate::state::ServiceState;
use anyhow::{anyhow, Result};
use cybershield_common::ipc::{read_frame, write_frame, IpcRequest};
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

const MAX_CONCURRENT_IPC_CLIENTS: usize = 32;

#[cfg(windows)]
mod win_pipe {
    use super::*;
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        AllocateAndInitializeSid, CheckTokenMembership, FreeSid, GetTokenInformation, RevertToSelf,
        TokenElevation, SECURITY_ATTRIBUTES, SECURITY_NT_AUTHORITY, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FlushFileBuffers, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, ImpersonateNamedPipeClient,
        PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

    const SECURITY_BUILTIN_DOMAIN_RID: u32 = 0x00000020;
    const DOMAIN_ALIAS_RID_ADMINS: u32 = 0x00000220;

    /// SDDL granting local read/write to SYSTEM, Builtin Administrators, and Authenticated Users
    /// while strictly blocking anonymous and remote network clients (combined with PIPE_REJECT_REMOTE_CLIENTS).
    const PIPE_SDDL: &str = "D:(A;;GRGW;;;SY)(A;;GRGW;;;BA)(A;;GRGW;;;AU)";

    struct PipeHandle(HANDLE);
    unsafe impl Send for PipeHandle {}

    impl Drop for PipeHandle {
        fn drop(&mut self) {
            unsafe {
                let _ = FlushFileBuffers(self.0);
                let _ = DisconnectNamedPipe(self.0);
                let _ = CloseHandle(self.0);
            }
        }
    }

    struct PipeStream<'a>(&'a PipeHandle);

    impl<'a> Read for PipeStream<'a> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let mut bytes_read = 0u32;
            let ok = unsafe {
                ReadFile(
                    self.0 .0,
                    buf.as_mut_ptr(),
                    buf.len().min(u32::MAX as usize) as u32,
                    &mut bytes_read,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                return Err(io::Error::from_raw_os_error(err as i32));
            }
            Ok(bytes_read as usize)
        }
    }

    impl<'a> Write for PipeStream<'a> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let mut bytes_written = 0u32;
            let ok = unsafe {
                WriteFile(
                    self.0 .0,
                    buf.as_ptr(),
                    buf.len().min(u32::MAX as usize) as u32,
                    &mut bytes_written,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                return Err(io::Error::from_raw_os_error(err as i32));
            }
            Ok(bytes_written as usize)
        }

        fn flush(&mut self) -> io::Result<()> {
            unsafe {
                FlushFileBuffers(self.0 .0);
            }
            Ok(())
        }
    }

    /// Impersonates the connected Named Pipe client to verify whether the client token is
    /// BOTH elevated (`TokenElevation`) AND a member of `BUILTIN\Administrators`.
    fn check_pipe_client_is_elevated_admin(pipe: HANDLE) -> bool {
        let imp_ok = unsafe { ImpersonateNamedPipeClient(pipe) };
        if imp_ok == 0 {
            return false;
        }

        let is_admin = (|| {
            let mut token: HANDLE = std::ptr::null_mut();
            let open_ok = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) };
            if open_ok == 0 || token.is_null() {
                return false;
            }

            // 1. Check TokenElevation
            let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut ret_len = 0u32;
            let elev_ok = unsafe {
                GetTokenInformation(
                    token,
                    TokenElevation,
                    &mut elevation as *mut _ as *mut c_void,
                    std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                    &mut ret_len,
                )
            };

            let elevated = elev_ok != 0 && elevation.TokenIsElevated != 0;
            if !elevated {
                unsafe {
                    CloseHandle(token);
                }
                return false;
            }

            // 2. Check membership in BUILTIN\Administrators
            let mut nt_auth = SECURITY_NT_AUTHORITY;
            let mut admin_sid: *mut c_void = std::ptr::null_mut();
            let sid_ok = unsafe {
                AllocateAndInitializeSid(
                    &mut nt_auth,
                    2,
                    SECURITY_BUILTIN_DOMAIN_RID,
                    DOMAIN_ALIAS_RID_ADMINS,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    &mut admin_sid,
                )
            };
            let mut is_member = 0i32;
            if sid_ok != 0 && !admin_sid.is_null() {
                unsafe {
                    let _ = CheckTokenMembership(token, admin_sid, &mut is_member);
                    FreeSid(admin_sid);
                }
            }

            unsafe {
                CloseHandle(token);
            }
            is_member != 0
        })();

        unsafe {
            let _ = RevertToSelf();
        }
        is_admin
    }

    fn create_secured_pipe_instance(pipe_name: &str, is_first_instance: bool) -> Result<PipeHandle> {
        let wide_name: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();
        let wide_sddl: Vec<u16> = PIPE_SDDL.encode_utf16().chain(std::iter::once(0)).collect();

        let mut sd_ptr: *mut c_void = std::ptr::null_mut();
        let sd_ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd_ptr,
                std::ptr::null_mut(),
            )
        };
        // Fail closed: NEVER create a Named Pipe with a default/null DACL if SDDL conversion fails!
        if sd_ok == 0 || sd_ptr.is_null() {
            let err = unsafe { GetLastError() };
            return Err(anyhow!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW échoué (code {})",
                err
            ));
        }

        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd_ptr,
            bInheritHandle: 0,
        };

        let mut open_mode = PIPE_ACCESS_DUPLEX;
        if is_first_instance {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }

        let handle = unsafe {
            CreateNamedPipeW(
                wide_name.as_ptr(),
                open_mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                MAX_CONCURRENT_IPC_CLIENTS as u32,
                65536,
                65536,
                0,
                &mut sa,
            )
        };

        unsafe {
            LocalFree(sd_ptr);
        }

        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            let err = unsafe { GetLastError() };
            return Err(anyhow!(
                "CreateNamedPipeW({}) échoué (code Windows {})",
                pipe_name,
                err
            ));
        }

        Ok(PipeHandle(handle))
    }

    struct ActiveClientGuard(Arc<AtomicUsize>);
    impl Drop for ActiveClientGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    pub fn run_pipe_server(
        pipe_name: String,
        state: Arc<ServiceState>,
        running: Arc<AtomicBool>,
    ) -> Result<()> {
        tracing::info!("Serveur Named Pipe prêt sur {}", pipe_name);
        let active_clients = Arc::new(AtomicUsize::new(0));
        let mut first_instance = true;

        while running.load(Ordering::SeqCst) {
            let pipe = create_secured_pipe_instance(&pipe_name, first_instance)?;
            first_instance = false;
            let connected = unsafe { ConnectNamedPipe(pipe.0, std::ptr::null_mut()) };
            if connected == 0 {
                let err = unsafe { GetLastError() };
                if err != ERROR_PIPE_CONNECTED {
                    if !running.load(Ordering::SeqCst) {
                        break;
                    }
                    continue;
                }
            }

            if !running.load(Ordering::SeqCst) {
                break;
            }

            if active_clients.load(Ordering::SeqCst) >= MAX_CONCURRENT_IPC_CLIENTS {
                tracing::warn!("Limite de clients IPC simultanés atteinte ({})", MAX_CONCURRENT_IPC_CLIENTS);
                drop(pipe);
                std::thread::sleep(std::time::Duration::from_millis(25));
                continue;
            }

            active_clients.fetch_add(1, Ordering::SeqCst);
            let guard_counter = Arc::clone(&active_clients);
            let st = Arc::clone(&state);
            thread::Builder::new()
                .name("tanox-ipc-client".to_string())
                .spawn(move || {
                    let _guard = ActiveClientGuard(guard_counter);
                    let mut stream = PipeStream(&pipe);
                    // Handle one or more framed requests on the connection until EOF/disconnect
                    while let Ok(req) = read_frame::<_, IpcRequest>(&mut stream) {
                        let caller_is_admin = check_pipe_client_is_elevated_admin(pipe.0);
                        let resp = st.handle_request(req, caller_is_admin);
                        if write_frame(&mut stream, &resp).is_err() {
                            break;
                        }
                    }
                })
                .ok();
        }

        Ok(())
    }

    /// Connects briefly to unblock a waiting `ConnectNamedPipe` call during clean service shutdown.
    pub fn poke_pipe_for_shutdown(pipe_name: &str) {
        let _ = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(pipe_name);
    }
}

#[cfg(unix)]
mod unix_pipe {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::time::Duration;

    struct ActiveClientGuard(Arc<AtomicUsize>);
    impl Drop for ActiveClientGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    pub fn run_pipe_server(
        socket_path: String,
        state: Arc<ServiceState>,
        running: Arc<AtomicBool>,
    ) -> Result<()> {
        let p = Path::new(&socket_path);
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        if p.exists() {
            let _ = fs::remove_file(p);
        }

        let listener = UnixListener::bind(p)
            .map_err(|e| anyhow!("Impossible d'ouvrir le socket Unix {} : {}", socket_path, e))?;
        let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o600));
        tracing::info!("Serveur socket Unix prêt sur {}", socket_path);

        let active_clients = Arc::new(AtomicUsize::new(0));

        for incoming in listener.incoming() {
            if !running.load(Ordering::SeqCst) {
                break;
            }
            let Ok(mut stream) = incoming else {
                continue;
            };

            if active_clients.load(Ordering::SeqCst) >= MAX_CONCURRENT_IPC_CLIENTS {
                tracing::warn!("Limite de clients IPC simultanés atteinte ({})", MAX_CONCURRENT_IPC_CLIENTS);
                drop(stream);
                thread::sleep(Duration::from_millis(25));
                continue;
            }

            active_clients.fetch_add(1, Ordering::SeqCst);
            let guard_counter = Arc::clone(&active_clients);
            let st = Arc::clone(&state);
            thread::Builder::new()
                .name("tanox-ipc-client".to_string())
                .spawn(move || {
                    let _guard = ActiveClientGuard(guard_counter);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                    // Socket is restricted to owner (0600), so local connecting user owns the daemon session
                    while let Ok(req) = read_frame::<_, IpcRequest>(&mut stream) {
                        let resp = st.handle_request(req, true);
                        if write_frame(&mut stream, &resp).is_err() {
                            break;
                        }
                    }
                })
                .ok();
        }

        let _ = fs::remove_file(p);
        Ok(())
    }

    pub fn poke_pipe_for_shutdown(socket_path: &str) {
        let _ = UnixStream::connect(socket_path);
    }
}

#[cfg(windows)]
pub use win_pipe::{poke_pipe_for_shutdown, run_pipe_server};

#[cfg(unix)]
pub use unix_pipe::{poke_pipe_for_shutdown, run_pipe_server};

#[cfg(all(not(windows), not(unix)))]
pub fn run_pipe_server(
    _pipe_name: String,
    _state: Arc<ServiceState>,
    _running: Arc<AtomicBool>,
) -> Result<()> {
    Err(anyhow!("IPC local non pris en charge sur cette plateforme"))
}

#[cfg(all(not(windows), not(unix)))]
pub fn poke_pipe_for_shutdown(_pipe_name: &str) {}
