use super::{send_request_sync, to_wide_null};
use cybershield_common::ipc::{read_frame, write_frame, IpcRequest, IpcResponse};
use cybershield_common::DEFAULT_PIPE_NAME;
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};
use windows_sys::Win32::{
    Foundation::{
        GetLastError, LocalFree, ERROR_CANCELLED, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING,
        INVALID_HANDLE_VALUE,
    },
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG},
        SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION,
    },
    System::{
        Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId,
            SetNamedPipeHandleState, PIPE_NOWAIT, PIPE_REJECT_REMOTE_CLIENTS, PIPE_WAIT,
        },
        Threading::GetProcessId,
    },
    UI::{
        Shell::{ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW},
        WindowsAndMessaging::SW_HIDE,
    },
};

// A one-use, local-only channel. Never put AI keys on disk or on the command line.
fn pipe_name(nonce: &str) -> io::Result<String> {
    if nonce.len() != 32 || !nonce.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    Ok(format!(r"\\.\pipe\TanoxCyberShield.UAC.{}", nonce))
}

fn create_bridge() -> io::Result<(File, String)> {
    let mut random = [0u8; 16];
    if unsafe {
        BCryptGenRandom(
            null_mut(),
            random.as_mut_ptr(),
            16,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    } != 0
    {
        return Err(io::Error::other("Génération du canal UAC impossible"));
    }
    let nonce = hex::encode(random);
    let name = to_wide_null(&pipe_name(&nonce)?);
    let sddl = to_wide_null("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)");
    let mut sd = null_mut();
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let raw = CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            65536,
            65536,
            0,
            &sa,
        );
        let err = io::Error::last_os_error();
        LocalFree(sd);
        if raw == INVALID_HANDLE_VALUE {
            return Err(err);
        }
        // The first non-blocking ConnectNamedPipe puts a newly created instance
        // into listening state even when no process has connected yet.
        let server = File::from_raw_handle(raw);
        if ConnectNamedPipe(raw, null_mut()) == 0 && GetLastError() != ERROR_PIPE_LISTENING {
            return Err(io::Error::last_os_error());
        }
        Ok((server, nonce))
    }
}

fn accept_helper(server: &File, expected_pid: u32) -> io::Result<()> {
    let pipe = server.as_raw_handle();
    let deadline = Instant::now() + Duration::from_secs(10);
    while unsafe { ConnectNamedPipe(pipe, null_mut()) } == 0 {
        match unsafe { GetLastError() } {
            ERROR_PIPE_CONNECTED => break,
            ERROR_PIPE_LISTENING if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(30))
            }
            err => return Err(io::Error::from_raw_os_error(err as i32)),
        }
    }
    let mut client = 0;
    if unsafe { GetNamedPipeClientProcessId(pipe, &mut client) } == 0
        || client != expected_pid
        || client == 0
    {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    if unsafe { SetNamedPipeHandleState(pipe, &PIPE_WAIT, null(), null()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn digest(req: &IpcRequest) -> io::Result<String> {
    let bytes = serde_json::to_vec(req)?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

fn launch(params: &str) -> io::Result<OwnedHandle> {
    use std::os::windows::ffi::OsStrExt;
    let exe: Vec<_> = std::env::current_exe()?
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect();
    let verb = to_wide_null("runas");
    let args = to_wide_null(params);
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    info.lpFile = exe.as_ptr();
    info.lpVerb = verb.as_ptr();
    info.lpParameters = args.as_ptr();
    info.nShow = SW_HIDE;
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_CANCELLED as i32) {
            return Err(io::Error::other("Confirmation administrateur annulée."));
        }
        return Err(err);
    }
    if info.hProcess.is_null() {
        return Err(io::Error::other("Assistant administrateur indisponible."));
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(info.hProcess) })
}

pub(super) fn exchange(request: &IpcRequest) -> io::Result<IpcResponse> {
    if !request.requires_admin() {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    let (mut bridge, nonce) = create_bridge()?;
    let helper = launch(&format!(
        "--elevated-ipc {nonce} --req-sha256 {}",
        digest(request)?
    ))?;
    accept_helper(&bridge, unsafe { GetProcessId(helper.as_raw_handle()) })?;
    write_frame(&mut bridge, request)?;
    read_frame(&mut bridge)
}

fn receive_request(bridge: &mut File, expected: &str) -> io::Result<IpcRequest> {
    let req: IpcRequest = read_frame(bridge)?;
    if !req.requires_admin() || digest(&req)? != expected {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    Ok(req)
}

fn connect(nonce: &str) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(pipe_name(nonce)?)
}

pub(super) fn run(nonce: &str, expected: &str) -> io::Result<()> {
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let mut bridge = connect(nonce)?;
    let req = receive_request(&mut bridge, expected)?;
    let resp = send_request_sync(DEFAULT_PIPE_NAME, &req).unwrap_or_else(|e| IpcResponse::Error {
        code: "IPC_ERROR".into(),
        message: e.to_string(),
    });
    write_frame(&mut bridge, &resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refuses_paths_and_remote_pipes() {
        for name in [
            r"C:\temp\a.json",
            r"\\server\pipe\other",
            "",
            &"z".repeat(32),
        ] {
            assert!(pipe_name(name).is_err());
        }
    }

    #[test]
    fn local_exchange_only_accepts_matching_admin_request() {
        for (request, valid_hash, accepted) in [
            (IpcRequest::SetGameMode { enabled: true }, true, true),
            (IpcRequest::SetGameMode { enabled: true }, false, false),
            (IpcRequest::GetStatus, true, false),
        ] {
            let (mut server, nonce) = create_bridge().unwrap();
            let mut client = connect(&nonce).unwrap();
            accept_helper(&server, std::process::id()).unwrap();
            let hash = if valid_hash {
                digest(&request).unwrap()
            } else {
                "0".repeat(64)
            };
            let writer = std::thread::spawn(move || write_frame(&mut server, &request));
            assert_eq!(receive_request(&mut client, &hash).is_ok(), accepted);
            writer.join().unwrap().unwrap();
        }
    }

    #[test]
    fn rejects_unexpected_client_pid() {
        let (server, nonce) = create_bridge().unwrap();
        let _client = connect(&nonce).unwrap();
        assert_eq!(
            accept_helper(&server, 0).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn separate_process_round_trip_without_elevation() {
        use cybershield_common::ipc::IpcPayload;
        const NONCE_ENV: &str = "CYBERSHIELD_TEST_UAC_NONCE";
        let request = IpcRequest::SetGameMode { enabled: true };
        if let Ok(nonce) = std::env::var(NONCE_ENV) {
            // Only exercise the handoff. Never issue a real service command.
            let mut client = connect(&nonce).unwrap();
            receive_request(&mut client, &digest(&request).unwrap()).unwrap();
            let reply = IpcResponse::Ok {
                data: IpcPayload::AiModels(vec!["demo".into()]),
            };
            write_frame(&mut client, &reply).unwrap();
            return;
        }
        let (mut bridge, nonce) = create_bridge().unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "ipc_client::elevation::tests::separate_process_round_trip_without_elevation",
            ])
            .env(NONCE_ENV, nonce)
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        accept_helper(&bridge, child.id()).unwrap();
        write_frame(&mut bridge, &request).unwrap();
        let response: IpcResponse = read_frame(&mut bridge).unwrap();
        assert!(
            matches!(response, IpcResponse::Ok { data: IpcPayload::AiModels(models) } if models == ["demo"])
        );
        assert!(child.wait().unwrap().success());
    }

    #[test]
    fn a_real_pipe_from_the_wrong_process_is_rejected_before_sending() {
        let (server, nonce) = create_bridge().unwrap();
        use windows_sys::Win32::{Foundation::GENERIC_READ, Storage::FileSystem::FILE_WRITE_DATA};
        let client = OpenOptions::new()
            .access_mode(GENERIC_READ | FILE_WRITE_DATA)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(pipe_name(&nonce).unwrap())
            .unwrap();
        accept_helper(&server, std::process::id()).unwrap();
        let err = super::super::service_identity::verify(&client, "RpcSs").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }
}
