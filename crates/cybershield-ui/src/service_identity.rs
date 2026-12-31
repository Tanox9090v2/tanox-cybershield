use super::to_wide_null;
use std::fs::File;
use std::io;
use std::os::windows::io::AsRawHandle;
use std::ptr::null;
use windows_sys::Win32::System::{
    Pipes::GetNamedPipeServerProcessId,
    Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_HANDLE,
        SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
        SERVICE_STATUS_PROCESS,
    },
};

struct ServiceHandle(SC_HANDLE);

impl ServiceHandle {
    fn new(raw: SC_HANDLE) -> io::Result<Self> {
        if raw.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(raw))
        }
    }
}

impl Drop for ServiceHandle {
    fn drop(&mut self) {
        unsafe { CloseServiceHandle(self.0) };
    }
}

// Both rights are granted to local authenticated users by the default SCM/service ACLs.
// Re-query on each new connection so a restart never reuses a stale cached identity.
fn query_status(name: &str) -> io::Result<SERVICE_STATUS_PROCESS> {
    let name = to_wide_null(name);
    let manager =
        ServiceHandle::new(unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) })?;
    let service = ServiceHandle::new(unsafe {
        OpenServiceW(manager.0, name.as_ptr(), SERVICE_QUERY_STATUS)
    })?;
    let mut status: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
    let mut needed = 0;
    if unsafe {
        QueryServiceStatusEx(
            service.0,
            SC_STATUS_PROCESS_INFO,
            std::ptr::from_mut(&mut status).cast(),
            size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(status)
}

fn check_pid(pid: u32, status: &SERVICE_STATUS_PROCESS) -> io::Result<()> {
    if status.dwCurrentState != SERVICE_RUNNING || pid == 0 || pid != status.dwProcessId {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Le canal ne correspond pas au service Windows actif.",
        ));
    }
    Ok(())
}

pub(super) fn verify(pipe: &File, service_name: &str) -> io::Result<()> {
    let mut pid = 0;
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    check_pid(pid, &query_status(service_name)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Services::{SERVICE_START_PENDING, SERVICE_STOPPED};

    #[test]
    fn only_a_running_nonzero_matching_pid_is_accepted() {
        let mut status: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
        status.dwCurrentState = SERVICE_RUNNING;
        assert!(check_pid(0, &status).is_err());
        status.dwProcessId = 42;
        assert!(check_pid(43, &status).is_err());
        check_pid(42, &status).unwrap();
        for state in [SERVICE_START_PENDING, SERVICE_STOPPED] {
            status.dwCurrentState = state;
            assert!(check_pid(42, &status).is_err());
        }
    }

    #[test]
    fn reads_running_windows_rpc_service_with_query_status_only() {
        // Read-only access to a built-in Windows service. No installation or elevation.
        let status = query_status("RpcSs").unwrap();
        check_pid(status.dwProcessId, &status).unwrap();
    }
}
