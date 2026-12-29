use cybershield_common::models::Severity;
use goblin::pe::section_table::{IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE};
use goblin::pe::PE;
use std::collections::HashSet;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct PeAnalysisResult {
    pub is_pe: bool,
    pub authenticode_trusted: bool,
    pub threat_name: Option<String>,
    pub severity: Severity,
    pub reason: Option<String>,
    pub indicators: Vec<String>,
}

impl Default for PeAnalysisResult {
    fn default() -> Self {
        Self {
            is_pe: false,
            authenticode_trusted: false,
            threat_name: None,
            severity: Severity::Low,
            reason: None,
            indicators: Vec::new(),
        }
    }
}

const NON_EXECUTABLE_DISGUISED_EXTS: &[&str] = &[
    "txt", "jpg", "jpeg", "png", "gif", "bmp", "webp", "pdf", "doc", "docx", "xls", "xlsx", "ppt",
    "pptx", "mp3", "mp4", "avi", "mkv", "csv", "json", "xml",
];

const EXECUTABLE_EXTS: &[&str] = &["exe", "scr", "pif", "com", "bat", "cmd", "vbs", "js", "hta"];
const LURE_DOC_EXTS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "mp3", "mp4",
    "zip", "rar",
];

/// Analyzes a PE binary (or a file pretending not to be a PE).
/// If `file_path_on_disk` is provided and Windows Authenticode verifies the file as validly signed,
/// weak/medium PE heuristics are suppressed to guarantee 0 false positives on legitimate signed software.
pub fn analyze_pe(
    data: &[u8],
    virtual_name: &str,
    file_path_on_disk: Option<&Path>,
) -> PeAnalysisResult {
    let mut res = PeAnalysisResult::default();
    let lower_name = virtual_name.to_ascii_lowercase();
    let file_name_only = Path::new(&lower_name)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&lower_name);

    let ext = Path::new(file_name_only)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("");

    // Check double extension (e.g. "facture.pdf.exe", "photo.jpg.scr")
    let has_double_extension = detect_double_extension(file_name_only);

    let has_mz = data.len() >= 64 && data[0] == b'M' && data[1] == b'Z';
    if !has_mz {
        if has_double_extension {
            res.indicators
                .push(format!("Double extension trompeuse : {}", file_name_only));
            res.threat_name = Some("Heuristic.File.DoubleExtension".to_string());
            res.severity = Severity::High;
            res.reason = Some(format!(
                "Fichier exécutable ou script utilisant une double extension trompeuse ({}).",
                file_name_only
            ));
        }
        return res;
    }

    let parsed = match PE::parse(data) {
        Ok(pe) => {
            res.is_pe = true;
            pe
        }
        Err(_) => {
            if has_double_extension {
                res.indicators
                    .push(format!("Double extension trompeuse : {}", file_name_only));
                res.threat_name = Some("Heuristic.File.DoubleExtension".to_string());
                res.severity = Severity::High;
                res.reason = Some(format!(
                    "Fichier utilisant une double extension trompeuse ({}).",
                    file_name_only
                ));
            }
            return res;
        }
    };

    // Check Windows Authenticode signature if we have a real file path on disk
    if let Some(p) = file_path_on_disk {
        res.authenticode_trusted = verify_authenticode_signature(p);
        if res.authenticode_trusted {
            res.indicators
                .push("Signature Authenticode Windows valide".to_string());
        }
    }

    // 1. Disguised PE inside non-executable extension (.txt, .jpg, .png, .pdf, etc.)
    if NON_EXECUTABLE_DISGUISED_EXTS.contains(&ext) {
        res.indicators.push(format!(
            "Binaire exécutable PE (MZ) dissimulé sous l'extension .{}",
            ext
        ));
        res.threat_name = Some("Heuristic.PE.DisguisedExecutable".to_string());
        res.severity = Severity::High;
        res.reason = Some(format!(
            "Fichier exécutable Windows (PE) masqué sous une extension non exécutable (.{}).",
            ext
        ));
        return res;
    }

    // 2. Double extension on an executable PE (e.g., invoice.pdf.exe)
    if has_double_extension && !res.authenticode_trusted {
        res.indicators.push(format!(
            "Exécutable PE avec double extension trompeuse ({})",
            file_name_only
        ));
        res.threat_name = Some("Heuristic.PE.DoubleExtension".to_string());
        res.severity = Severity::High;
        res.reason = Some(format!(
            "Exécutable PE utilisant une double extension trompeuse ({}).",
            file_name_only
        ));
        return res;
    }

    // 3. Section analysis (RWX sections)
    let rwx_mask = IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE;
    let mut rwx_sections = Vec::new();
    let mut high_entropy_exec = false;
    for sec in &parsed.sections {
        let name = sec.name().unwrap_or("<invalide>").trim_end_matches('\0');
        if (sec.characteristics & rwx_mask) == rwx_mask {
            rwx_sections.push(name.to_string());
        }
        if (sec.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0 {
            let start = sec.pointer_to_raw_data as usize;
            let len = sec.size_of_raw_data as usize;
            if start < data.len() && len > 4096 {
                let end = (start + len).min(data.len());
                let ent = shannon_entropy(&data[start..end]);
                if ent > 7.45 {
                    high_entropy_exec = true;
                }
            }
        }
    }
    if !rwx_sections.is_empty() {
        res.indicators.push(format!(
            "Section(s) PE simultanément RWX (lecture+écriture+exécution) : {}",
            rwx_sections.join(", ")
        ));
    }
    if high_entropy_exec {
        res.indicators
            .push("Section exécutable à entropie très élevée (> 7.45, possible packer)".to_string());
    }

    // 4. Suspicious API import combinations
    let imports: HashSet<String> = parsed
        .imports
        .iter()
        .map(|i| i.name.to_string())
        .collect();

    let has_remote_injection = imports.contains("VirtualAllocEx")
        && imports.contains("WriteProcessMemory")
        && (imports.contains("CreateRemoteThread") || imports.contains("NtCreateThreadEx"));

    let has_hollowing = (imports.contains("NtUnmapViewOfSection")
        || imports.contains("ZwUnmapViewOfSection"))
        && imports.contains("VirtualAllocEx")
        && imports.contains("WriteProcessMemory")
        && imports.contains("SetThreadContext")
        && imports.contains("ResumeThread");

    let has_keylogger_combo = imports.contains("SetWindowsHookExA")
        || imports.contains("SetWindowsHookExW");
    let has_key_state = imports.contains("GetAsyncKeyState") && imports.contains("GetForegroundWindow");

    if has_remote_injection {
        res.indicators.push(
            "Combinaison d'imports d'injection distante : VirtualAllocEx + WriteProcessMemory + CreateRemoteThread"
                .to_string(),
        );
    }
    if has_hollowing {
        res.indicators.push(
            "Combinaison d'imports Process Hollowing : NtUnmapViewOfSection + VirtualAllocEx + WriteProcessMemory + SetThreadContext + ResumeThread"
                .to_string(),
        );
    }
    if has_keylogger_combo && has_key_state {
        res.indicators.push(
            "Combinaison d'imports de capture clavier : SetWindowsHookEx + GetAsyncKeyState + GetForegroundWindow"
                .to_string(),
        );
    }

    // CRUCIAL for 0 false positives on Windows/Program Files:
    // If validly signed via Authenticode, do NOT flag on PE heuristics!
    if res.authenticode_trusted {
        return res;
    }

    // Also suppress low-confidence heuristics in trusted OS directories unless extreme combo
    let in_trusted_os_path = file_path_on_disk
        .map(|p| is_trusted_windows_system_path(p))
        .unwrap_or(false);

    if has_hollowing {
        res.threat_name = Some("Heuristic.PE.ProcessHollowing".to_string());
        res.severity = Severity::High;
        res.reason = Some(
            "Exécutable non signé présentant une combinaison critique d'APIs de Process Hollowing."
                .to_string(),
        );
    } else if has_remote_injection && (!rwx_sections.is_empty() || high_entropy_exec || !in_trusted_os_path) {
        if !in_trusted_os_path {
            res.threat_name = Some("Heuristic.PE.ProcessInjection".to_string());
            res.severity = Severity::High;
            res.reason = Some(
                "Exécutable non signé combinant des APIs d'injection dans un processus distant."
                    .to_string(),
            );
        }
    } else if !rwx_sections.is_empty() && high_entropy_exec && !in_trusted_os_path {
        res.threat_name = Some("Heuristic.PE.PackedRWX".to_string());
        res.severity = Severity::Medium;
        res.reason = Some(
            "Exécutable non signé comportant une section RWX et une section exécutable fortement compressée/chiffrée."
                .to_string(),
        );
    }

    res
}

pub fn detect_double_extension(file_name_lower: &str) -> bool {
    let parts: Vec<&str> = file_name_lower.split('.').collect();
    if parts.len() < 3 {
        return false;
    }
    let last = *parts.last().unwrap_or(&"");
    let prev = parts[parts.len() - 2];
    EXECUTABLE_EXTS.contains(&last) && LURE_DOC_EXTS.contains(&prev)
}

pub fn is_trusted_windows_system_path(path: &Path) -> bool {
    // Strictly canonicalize to prevent `..` traversal bypass (e.g. C:\Windows\System32\..\Temp\evil.exe)
    let Ok(canon) = std::fs::canonicalize(path) else {
        return false;
    };
    let lower = canon.to_string_lossy().to_ascii_lowercase();
    let stripped = lower.strip_prefix(r"\\?\").unwrap_or(&lower);
    stripped.starts_with(r"c:\windows\system32\")
        || stripped.starts_with(r"c:\windows\syswow64\")
        || stripped.starts_with(r"c:\windows\winsxs\")
        || stripped.starts_with(r"c:\program files\windows defender\")
}

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Verifies Windows Authenticode digital signature using `WinVerifyTrust` with
/// `WINTRUST_ACTION_GENERIC_VERIFY_V2` in strict offline/cache-only mode (fast, zero network hang).
#[cfg(windows)]
pub fn verify_authenticode_signature(path: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{HWND, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
        WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE,
        WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: wide.as_ptr(),
        hFile: std::ptr::null_mut(),
        pgKnownSubject: std::ptr::null_mut(),
    };

    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;

    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: std::ptr::null_mut(),
        pSIPClientData: std::ptr::null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        hWVTStateData: std::ptr::null_mut(),
        pwszURLReference: std::ptr::null_mut(),
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        dwUIContext: 0,
        pSignatureSettings: std::ptr::null_mut(),
    };

    let status = unsafe {
        WinVerifyTrust(
            INVALID_HANDLE_VALUE as HWND,
            &mut action,
            &mut data as *mut _ as *mut _,
        )
    };

    // Always close WVT state handle to prevent leaks
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        WinVerifyTrust(
            INVALID_HANDLE_VALUE as HWND,
            &mut action,
            &mut data as *mut _ as *mut _,
        );
    }

    status == 0
}

#[cfg(not(windows))]
pub fn verify_authenticode_signature(_path: &Path) -> bool {
    false
}
