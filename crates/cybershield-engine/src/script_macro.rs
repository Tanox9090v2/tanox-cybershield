use cybershield_common::models::Severity;
use std::io::{Cursor, Read};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct ScriptMacroFinding {
    pub threat_name: String,
    pub severity: Severity,
    pub reason: String,
    pub indicators: Vec<String>,
}

const SCRIPT_EXTENSIONS: &[&str] = &["ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse", "hta", "wsf"];
const OOXML_EXTENSIONS: &[&str] = &["docm", "xlsm", "pptm", "docx", "xlsx", "pptx"];
const OLE2_EXTENSIONS: &[&str] = &["doc", "xls", "ppt", "dot", "xlt"];
const OLE2_MAGIC: &[u8] = &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

pub fn analyze_script_or_macro(data: &[u8], virtual_name: &str) -> Option<ScriptMacroFinding> {
    let ext = Path::new(virtual_name)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if SCRIPT_EXTENSIONS.contains(&ext.as_str()) {
        return analyze_script_text(data, &ext);
    }

    if OOXML_EXTENSIONS.contains(&ext.as_str()) {
        if let Some(f) = analyze_ooxml_macros(data) {
            return Some(f);
        }
    }

    if OLE2_EXTENSIONS.contains(&ext.as_str()) || data.starts_with(OLE2_MAGIC) {
        if let Some(f) = analyze_ole2_macros(data) {
            return Some(f);
        }
    }

    None
}

fn analyze_script_text(data: &[u8], ext: &str) -> Option<ScriptMacroFinding> {
    if data.len() > 4 * 1024 * 1024 {
        return None;
    }
    let text = String::from_utf8_lossy(data).to_ascii_lowercase();
    let mut indicators = Vec::new();

    // PowerShell malicious combo
    let ps_hidden = text.contains("-windowstyle hidden")
        || text.contains("-w hidden")
        || text.contains("-win hidden");
    let ps_encoded = text.contains("-encodedcommand")
        || text.contains("-enc ")
        || text.contains("frombase64string");
    let ps_download = text.contains("downloadstring(")
        || text.contains("downloadfile(")
        || text.contains("net.webclient")
        || text.contains("invoke-webrequest");
    let ps_exec = text.contains("invoke-expression")
        || text.contains("iex(")
        || text.contains("iex (")
        || text.contains("start-process");
    let ps_amsi_bypass = text.contains("amsiutils") || text.contains("amsiinitfailed");

    if ps_amsi_bypass {
        indicators.push("Tentative de contournement AMSI détectée".to_string());
        return Some(ScriptMacroFinding {
            threat_name: "Trojan.Script.AmsiBypass".to_string(),
            severity: Severity::Critical,
            reason: "Script contenant une tentative explicite de désactivation d'AMSI.".to_string(),
            indicators,
        });
    }

    if ps_hidden && (ps_encoded || (ps_download && ps_exec)) {
        if ps_hidden {
            indicators.push("Exécution PowerShell en fenêtre cachée".to_string());
        }
        if ps_encoded {
            indicators.push("Commande encodée Base64 (-EncodedCommand / FromBase64String)".to_string());
        }
        if ps_download {
            indicators.push("Téléchargement distant (WebClient / Invoke-WebRequest)".to_string());
        }
        if ps_exec {
            indicators.push("Exécution dynamique (IEX / Invoke-Expression / Start-Process)".to_string());
        }
        return Some(ScriptMacroFinding {
            threat_name: "Heuristic.Script.PowerShellDropper".to_string(),
            severity: Severity::High,
            reason: format!(
                "Script .{} combinant exécution cachée PowerShell et chargement/décodage de payload.",
                ext
            ),
            indicators,
        });
    }

    // VBS / JS / HTA / WSF dropper combo (never flag benign PowerShell .psm1 system modules on doc URLs)
    let is_wsh_script = matches!(ext, "vbs" | "vbe" | "js" | "jse" | "hta" | "wsf" | "bat" | "cmd");
    let wsh = text.contains("wscript.shell")
        || text.contains("shell.application")
        || text.contains("msxml2.xmlhttp")
        || text.contains("adodb.stream");
    let drop_exec = text.contains("savetofile")
        || text.contains(".run(")
        || text.contains(".exec(")
        || text.contains("cmd.exe /c");
    let remote = text.contains("http://") || text.contains("https://");

    if is_wsh_script && wsh && drop_exec && remote {
        indicators.push("Objet COM/WScript suspect (WScript.Shell / XMLHTTP / ADODB.Stream)".to_string());
        indicators.push("Téléchargement HTTP(S) combiné à une exécution locale".to_string());
        return Some(ScriptMacroFinding {
            threat_name: "Heuristic.Script.WshDropper".to_string(),
            severity: Severity::High,
            reason: format!(
                "Script .{} téléchargeant et exécutant une charge utile via WScript/COM.",
                ext
            ),
            indicators,
        });
    }

    // Batch/CMD shadow copy deletion or certutil abuse
    let shadow_wipe = (text.contains("vssadmin") && text.contains("delete shadows"))
        || (text.contains("wbadmin") && text.contains("delete catalog"))
        || (text.contains("bcdedit") && text.contains("recoveryenabled no"));
    if shadow_wipe {
        indicators.push("Commande destructive de suppression des sauvegardes Windows".to_string());
        return Some(ScriptMacroFinding {
            threat_name: "Ransomware.Script.ShadowDelete".to_string(),
            severity: Severity::Critical,
            reason: "Script tentant de supprimer les clichés instantanés ou la récupération Windows.".to_string(),
            indicators,
        });
    }

    None
}

fn analyze_ooxml_macros(data: &[u8]) -> Option<ScriptMacroFinding> {
    if data.len() < 4 || &data[..2] != b"PK" {
        return None;
    }
    let cursor = Cursor::new(data);
    let mut archive = zip::ZipArchive::new(cursor).ok()?;
    let max_entries = archive.len().min(300);
    let mut total_vba_bytes: u64 = 0;
    const MAX_TOTAL_VBA_BYTES: u64 = 8 * 1024 * 1024;

    for i in 0..max_entries {
        let Ok(mut entry) = archive.by_index(i) else {
            continue;
        };
        let name_lower = entry.name().to_ascii_lowercase();
        if name_lower.ends_with("vbaproject.bin") {
            let compressed = entry.compressed_size();
            let declared = entry.size();
            if declared >= 64 * 1024 {
                let ratio = if compressed == 0 {
                    f64::INFINITY
                } else {
                    declared as f64 / compressed as f64
                };
                if ratio > 100.0 {
                    return Some(ScriptMacroFinding {
                        threat_name: "Archive.ZipBomb.Suspicious".to_string(),
                        severity: Severity::High,
                        reason: format!(
                            "Ratio de compression anormal ({:.1}x) dans l'archive Office ({}).",
                            ratio,
                            entry.name()
                        ),
                        indicators: vec![format!("OOXML ratio suspect : {:.1}x", ratio)],
                    });
                }
            }
            let remaining = MAX_TOTAL_VBA_BYTES.saturating_sub(total_vba_bytes);
            if remaining == 0 {
                break;
            }
            let mut vba_buf = Vec::new();
            let _ = entry
                .by_ref()
                .take(remaining.min(4 * 1024 * 1024))
                .read_to_end(&mut vba_buf);
            total_vba_bytes = total_vba_bytes.saturating_add(vba_buf.len() as u64);
            if let Some(mut f) = inspect_vba_binary(&vba_buf, "OOXML (vbaProject.bin)") {
                f.indicators
                    .insert(0, format!("Projet macro détecté dans l'archive : {}", entry.name()));
                return Some(f);
            }
        }
    }
    None
}

fn analyze_ole2_macros(data: &[u8]) -> Option<ScriptMacroFinding> {
    if !data.starts_with(OLE2_MAGIC) {
        return None;
    }
    inspect_vba_binary(data, "OLE2 Office")
}

fn inspect_vba_binary(raw: &[u8], container_label: &str) -> Option<ScriptMacroFinding> {
    let text = extract_ascii_lower(raw);
    let auto_markers = [
        "autoopen",
        "document_open",
        "workbook_open",
        "auto_open",
        "autoexec",
        "document_close",
    ];
    let exec_markers = [
        "wscript.shell",
        "powershell",
        "cmd.exe",
        "urldownloadtofile",
        "msxml2.xmlhttp",
        "shell(",
        "createobject",
        "winmgmt",
    ];

    let found_auto: Vec<&str> = auto_markers
        .iter()
        .copied()
        .filter(|m| text.contains(m))
        .collect();
    let found_exec: Vec<&str> = exec_markers
        .iter()
        .copied()
        .filter(|m| text.contains(m))
        .collect();

    let high_risk_exec = [
        "wscript.shell",
        "powershell",
        "cmd.exe",
        "urldownloadtofile",
        "msxml2.xmlhttp",
    ];
    let has_high_risk_exec = high_risk_exec.iter().any(|m| text.contains(m));

    if !found_auto.is_empty() && (found_exec.len() >= 2 || has_high_risk_exec) {
        let mut indicators = Vec::new();
        indicators.push(format!("Conteneur : {}", container_label));
        indicators.push(format!(
            "Déclencheur(s) auto-exécuté(s) : {}",
            found_auto.join(", ")
        ));
        indicators.push(format!(
            "Actions shell/réseau suspectes : {}",
            found_exec.join(", ")
        ));
        return Some(ScriptMacroFinding {
            threat_name: "Heuristic.Macro.OfficeDropper".to_string(),
            severity: Severity::High,
            reason: format!(
                "Macro Office auto-exécutée ({}) combinée à un lancement système/réseau ({}).",
                found_auto.join(", "),
                found_exec.join(", ")
            ),
            indicators,
        });
    }

    None
}

fn extract_ascii_lower(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len().min(512 * 1024));
    for &b in raw.iter().take(2 * 1024 * 1024) {
        if (0x20..=0x7E).contains(&b) {
            out.push((b as char).to_ascii_lowercase());
        } else if b == 0 {
            // Skip UTF-16LE null bytes so wide strings become readable ASCII too
            continue;
        } else {
            out.push(' ');
        }
    }
    out
}
