use anyhow::{Context, Result};
use chrono::Utc;
use cybershield_common::models::{
    BehaviorAlert, HistoryEvent, QuarantineEntry, ReportFormat, ScanProgress, ServiceStatus,
    Severity,
};
use cybershield_common::HONEST_LIMITATIONS_FR;
use serde::Serialize;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use uuid::Uuid;

pub struct HistoryLog {
    path: PathBuf,
    lock: Mutex<()>,
}

impl HistoryLog {
    pub fn open(data_dir: &Path) -> Result<Self> {
        fs::create_dir_all(data_dir)?;
        Ok(Self {
            path: data_dir.join("history.jsonl"),
            lock: Mutex::new(()),
        })
    }

    pub fn append(
        &self,
        category: &str,
        severity: Severity,
        message: &str,
        details: Option<String>,
    ) -> HistoryEvent {
        let ev = HistoryEvent {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            category: category.to_string(),
            severity,
            message: message.to_string(),
            details,
        };
        if let Ok(_g) = self.lock.lock() {
            if let Ok(line) = serde_json::to_string(&ev) {
                if let Ok(mut f) = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&self.path)
                {
                    let _ = writeln!(f, "{}", line);
                }
            }
        }
        ev
    }

    pub fn list_recent(&self, limit: usize) -> Vec<HistoryEvent> {
        let Ok(_g) = self.lock.lock() else {
            return Vec::new();
        };
        let Ok(raw) = fs::read_to_string(&self.path) else {
            return Vec::new();
        };
        let mut items: Vec<HistoryEvent> = raw
            .lines()
            .filter_map(|l| serde_json::from_str::<HistoryEvent>(l).ok())
            .collect();
        items.reverse();
        items.truncate(limit.max(1));
        items
    }
}

#[derive(Serialize)]
pub struct ExportedReport<'a> {
    pub generated_at: String,
    pub product: &'static str,
    pub honest_limitations: &'static str,
    pub status: &'a ServiceStatus,
    pub last_scan: &'a ScanProgress,
    pub quarantine: &'a [QuarantineEntry],
    pub behavior_alerts: &'a [BehaviorAlert],
    pub history: &'a [HistoryEvent],
}

pub fn render_report_string(
    format: ReportFormat,
    status: &ServiceStatus,
    last_scan: &ScanProgress,
    quarantine: &[QuarantineEntry],
    behavior_alerts: &[BehaviorAlert],
    history: &[HistoryEvent],
) -> Result<String> {
    let report = ExportedReport {
        generated_at: Utc::now().to_rfc3339(),
        product: "Tanox CyberShield",
        honest_limitations: HONEST_LIMITATIONS_FR,
        status,
        last_scan,
        quarantine,
        behavior_alerts,
        history,
    };

    let content = match format {
        ReportFormat::Json => serde_json::to_string_pretty(&report)?,
        ReportFormat::Html => render_html_report(&report),
    };
    Ok(content)
}

pub fn export_report(
    format: ReportFormat,
    output_path: &Path,
    status: &ServiceStatus,
    last_scan: &ScanProgress,
    quarantine: &[QuarantineEntry],
    behavior_alerts: &[BehaviorAlert],
    history: &[HistoryEvent],
) -> Result<()> {
    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let content = render_report_string(
        format,
        status,
        last_scan,
        quarantine,
        behavior_alerts,
        history,
    )?;

    fs::write(output_path, content)
        .with_context(|| format!("Écriture du rapport vers {}", output_path.display()))?;
    Ok(())
}

/// Strictly escapes HTML special characters to prevent XSS in exported reports
/// even if a malicious filename contains `<script>` or quotes.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            '/' => out.push_str("&#x2F;"),
            _ => out.push(ch),
        }
    }
    out
}

fn render_html_report(r: &ExportedReport<'_>) -> String {
    let mut html = String::with_capacity(8192);
    html.push_str("<!DOCTYPE html><html lang=\"fr\"><head><meta charset=\"utf-8\">");
    html.push_str("<title>Rapport Tanox CyberShield</title>");
    html.push_str("<style>body{font-family:Segoe UI,Arial,sans-serif;background:#0f172a;color:#e2e8f0;margin:24px;line-height:1.5;}h1,h2{color:#38bdf8;}table{width:100%;border-collapse:collapse;margin:12px 0 24px 0;background:#1e293b;}th,td{border:1px solid #334155;padding:8px 10px;text-align:left;font-size:13px;}th{background:#0f172a;color:#93c5fd;}.box{background:#1e293b;border:1px solid #334155;padding:12px 16px;border-radius:8px;margin-bottom:18px;}.muted{color:#94a3b8;font-size:12px;}</style></head><body>");

    html.push_str("<h1>Rapport de sécurité — Tanox CyberShield</h1>");
    html.push_str(&format!(
        "<p class=\"muted\">Généré le {} | Version {}</p>",
        escape_html(&r.generated_at),
        escape_html(&r.status.app_version)
    ));

    html.push_str("<div class=\"box\"><strong>État de protection :</strong> ");
    html.push_str(&format!(
        "Temps réel : {} | Comportemental : {} | Base signatures : {} ({} YARA-X, {} SHA-256) | Quarantaine : {} élément(s)",
        if r.status.realtime_active { "Actif" } else { "Inactif" },
        if r.status.behavior_active { "Actif" } else { "Inactif" },
        escape_html(&r.status.signature_db.version),
        r.status.signature_db.yara_rules_count,
        r.status.signature_db.hash_signatures_count,
        r.quarantine.len()
    ));
    html.push_str("</div>");

    html.push_str("<h2>Dernière analyse</h2>");
    html.push_str(&format!(
        "<p>Fichiers analysés : {} | Ignorés : {} | Menaces détectées : {}</p>",
        r.last_scan.files_scanned,
        r.last_scan.files_skipped,
        r.last_scan.threats.len()
    ));

    if !r.last_scan.threats.is_empty() {
        html.push_str("<table><thead><tr><th>Menace</th><th>Sévérité</th><th>Moteur</th><th>Chemin</th><th>SHA-256</th></tr></thead><tbody>");
        for t in &r.last_scan.threats {
            html.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>",
                escape_html(&t.threat_name),
                escape_html(t.severity.label_fr()),
                escape_html(&t.engine),
                escape_html(&t.file_path),
                escape_html(&t.sha256)
            ));
        }
        html.push_str("</tbody></table>");
    }

    html.push_str("<h2>Quarantaine chiffrée AES-256-GCM</h2>");
    if r.quarantine.is_empty() {
        html.push_str("<p class=\"muted\">Aucun fichier en quarantaine.</p>");
    } else {
        html.push_str("<table><thead><tr><th>Fichier</th><th>Menace</th><th>Chemin d'origine</th><th>Date</th></tr></thead><tbody>");
        for q in r.quarantine {
            html.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                escape_html(&q.file_name),
                escape_html(&q.threat_name),
                escape_html(&q.original_path),
                escape_html(&q.quarantined_at.to_rfc3339())
            ));
        }
        html.push_str("</tbody></table>");
    }

    html.push_str("<h2>Alertes comportementales</h2>");
    if r.behavior_alerts.is_empty() {
        html.push_str("<p class=\"muted\">Aucune alerte comportementale récente.</p>");
    } else {
        html.push_str("<table><thead><tr><th>Date</th><th>Catégorie</th><th>Sévérité</th><th>Titre</th><th>Description</th></tr></thead><tbody>");
        for a in r.behavior_alerts {
            html.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                escape_html(&a.timestamp.to_rfc3339()),
                escape_html(a.category.label_fr()),
                escape_html(a.severity.label_fr()),
                escape_html(&a.title),
                escape_html(&a.description)
            ));
        }
        html.push_str("</tbody></table>");
    }

    html.push_str(&format!(
        "<div class=\"box muted\">{}</div></body></html>",
        escape_html(r.honest_limitations)
    ));
    html
}
