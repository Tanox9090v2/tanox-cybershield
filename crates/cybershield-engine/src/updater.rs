use crate::hash_db::{parse_hash_content, sha256_bytes, HashDatabase};
use crate::yara_engine::YaraEngine;
use anyhow::{anyhow, bail, Context, Result};
use chrono::Utc;
use cybershield_common::config::UpdateConfig;
use cybershield_common::models::SignatureDbStatus;
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MAX_SIGNATURE_FEED_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB max per feed

pub struct SignatureUpdater {
    data_dir: PathBuf,
    bundled_rules_dir: PathBuf,
    status: Mutex<SignatureDbStatus>,
    update_lock: Mutex<()>,
}

impl SignatureUpdater {
    pub fn new(data_dir: &Path, bundled_rules_dir: &Path) -> Result<Self> {
        let active_dir = data_dir.join("signatures").join("active");
        if !active_dir.exists() {
            // A crash between the two renames leaves the last working base in backup.
            let previous = data_dir.join("signatures/backup");
            if previous.is_dir() {
                fs::rename(previous, &active_dir)?;
            } else {
                copy_dir_recursive(bundled_rules_dir, &active_dir)?;
            }
        }

        let backup_exists = data_dir.join("signatures").join("backup").exists();
        let initial = SignatureDbStatus {
            version: read_manifest_version(&active_dir)
                .unwrap_or_else(|| "bundled-3.0.0".to_string()),
            updated_at: "Hors ligne (base intégrée)".to_string(),
            yara_rules_count: 0,
            hash_signatures_count: 0,
            last_update_result: None,
            can_rollback: backup_exists,
            active_slot: "active".to_string(),
        };

        Ok(Self {
            data_dir: data_dir.to_path_buf(),
            bundled_rules_dir: bundled_rules_dir.to_path_buf(),
            status: Mutex::new(initial),
            update_lock: Mutex::new(()),
        })
    }

    pub fn active_dir(&self) -> PathBuf {
        self.data_dir.join("signatures").join("active")
    }

    pub fn staging_dir(&self) -> PathBuf {
        self.data_dir.join("signatures").join("staging")
    }

    pub fn backup_dir(&self) -> PathBuf {
        self.data_dir.join("signatures").join("backup")
    }

    pub fn status(&self, yara: &YaraEngine, hash_db: &HashDatabase) -> SignatureDbStatus {
        let mut st = self.status.lock().map(|g| g.clone()).unwrap_or_default();
        st.yara_rules_count = yara.rule_count();
        st.hash_signatures_count = hash_db.count();
        st.can_rollback = self.backup_dir().exists();
        st
    }

    /// Downloads configured public feeds into `staging/`, validates SHA-256, format,
    /// and full YARA-X compilation BEFORE atomically swapping into `active/` and backing up previous base.
    /// Operates cleanly offline without damaging the active database.
    pub fn update_from_feeds(
        &self,
        cfg: &UpdateConfig,
        yara: &Arc<YaraEngine>,
        hash_db: &Arc<HashDatabase>,
    ) -> Result<SignatureDbStatus> {
        let _update_guard = self
            .update_lock
            .lock()
            .map_err(|_| anyhow!("Verrou mise à jour corrompu"))?;

        let staging = self.staging_dir();
        if staging.exists() {
            fs::remove_dir_all(&staging)?;
        }
        // Seed staging with current active rules so existing YARA/starter hashes are preserved
        copy_dir_recursive(&self.active_dir(), &staging)?;
        fs::create_dir_all(staging.join("hashes"))?;
        fs::create_dir_all(staging.join("yara"))?;

        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(20))
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("TanoxCyberShield/3.0")
            .build()
            .context("Initialisation client HTTP mise à jour")?;

        let mut downloaded_any = 0usize;
        let mut errors = Vec::new();

        for (idx, src) in cfg.sources.iter().enumerate() {
            if !src.enabled {
                continue;
            }
            if !src.url.trim().to_ascii_lowercase().starts_with("https://") {
                errors.push(format!("{} : HTTPS obligatoire pour les flux de signatures", src.name));
                continue;
            }
            if src.kind == "yara_bundle"
                && src
                    .expected_sha256
                    .as_deref()
                    .map(|s| s.trim().len() != 64)
                    .unwrap_or(true)
            {
                errors.push(format!(
                    "{} : empreinte SHA-256 attendue obligatoire pour les paquets YARA",
                    src.name
                ));
                continue;
            }
            match client.get(&src.url).send() {
                Ok(resp) if resp.status().is_success() => {
                    let mut bytes = Vec::new();
                    if let Err(e) = resp
                        .take(MAX_SIGNATURE_FEED_BYTES + 1)
                        .read_to_end(&mut bytes)
                    {
                        errors.push(format!("{} : lecture échouée ({})", src.name, e));
                        continue;
                    }
                    if bytes.len() as u64 > MAX_SIGNATURE_FEED_BYTES {
                        errors.push(format!(
                            "{} : taille du flux supérieure à {} Mo (rejeté)",
                            src.name,
                            MAX_SIGNATURE_FEED_BYTES / (1024 * 1024)
                        ));
                        continue;
                    }
                    if let Some(expected) = src.expected_sha256.as_deref() {
                        let actual = sha256_bytes(&bytes);
                        if !actual.eq_ignore_ascii_case(expected.trim()) {
                            errors.push(format!(
                                "{} : empreinte SHA-256 invalide (attendu {}, obtenu {})",
                                src.name, expected, actual
                            ));
                            continue;
                        }
                    }

                    if src.kind == "sha256_list" {
                        let text = String::from_utf8_lossy(&bytes);
                        let mut parsed = HashMap::new();
                        parse_hash_content(&text, &src.name, &mut parsed);
                        if parsed.is_empty() {
                            errors.push(format!(
                                "{} : aucune empreinte SHA-256 valide trouvée",
                                src.name
                            ));
                            continue;
                        }
                        let dest = staging.join("hashes").join(format!("feed_{}.txt", idx));
                        fs::write(&dest, &bytes)?;
                        downloaded_any += 1;
                    } else if src.kind == "yara_bundle" {
                        let dest = staging.join("yara").join(format!("feed_{}.yar", idx));
                        fs::write(&dest, &bytes)?;
                        downloaded_any += 1;
                    }
                }
                Ok(resp) => {
                    errors.push(format!("{} : HTTP {}", src.name, resp.status()));
                }
                Err(e) => {
                    errors.push(format!("{} : hors ligne ou inaccessible ({})", src.name, e));
                }
            }
        }

        if downloaded_any == 0 {
            fs::remove_dir_all(&staging)?;
            let msg = if errors.is_empty() {
                "Aucune source de mise à jour activée (fonctionnement hors ligne maintenu)."
                    .to_string()
            } else {
                format!(
                    "Mode hors ligne maintenu (aucune source joignable) : {}",
                    errors.join(" ; ")
                )
            };
            if let Ok(mut st) = self.status.lock() {
                st.last_update_result = Some(msg.clone());
            }
            return Ok(self.status(yara, hash_db));
        }

        self.apply_locked(&staging, yara, hash_db, Some(format!("feed-{}", Utc::now().format("%Y%m%d%H%M"))))
    }

    /// Validates a staged rules directory (YARA-X compilation + hash syntax),
    /// backs up the active database, atomically promotes `staging` -> `active`,
    /// and reloads live `YaraEngine` + `HashDatabase`.
    /// If validation fails, `active` is completely untouched and an error is returned!
    pub fn apply_staged_update(
        &self,
        staging_dir: &Path,
        yara: &Arc<YaraEngine>,
        hash_db: &Arc<HashDatabase>,
        new_version: Option<String>,
    ) -> Result<SignatureDbStatus> {
        let _guard = self.update_lock.lock().map_err(|_| anyhow!("Update lock poisoned"))?;
        self.apply_locked(staging_dir, yara, hash_db, new_version)
    }

    fn apply_locked(
        &self,
        staging_dir: &Path,
        yara: &Arc<YaraEngine>,
        hash_db: &Arc<HashDatabase>,
        new_version: Option<String>,
    ) -> Result<SignatureDbStatus> {
        let staged_yara = staging_dir.join("yara");
        let staged_hashes = staging_dir.join("hashes");

        // 1. Validate YARA-X compilation completely in staging BEFORE touching active!
        let compiled_count = YaraEngine::validate_directory(&staged_yara)
            .context("Validation YARA-X échouée en staging : mise à jour rejetée")?;
        if compiled_count == 0 {
            bail!("Mise à jour rejetée : 0 règle YARA valide dans le paquet staging");
        }

        // 2. Validate hash files in staging
        let temp_hash_db = HashDatabase::load_from_dir(&staged_hashes)?;
        if temp_hash_db.count() == 0 {
            bail!("Mise à jour rejetée : 0 empreinte SHA-256 valide dans le paquet staging");
        }

        // 3. Backup current active base -> backup/
        let active = self.active_dir();
        let backup = self.backup_dir();
        let prev_backup = self.data_dir.join("signatures").join("backup.old");
        if prev_backup.exists() {
            let _ = fs::remove_dir_all(&prev_backup);
        }
        if backup.exists() {
            fs::rename(&backup, &prev_backup)?;
        }
        if active.exists() {
            if let Err(e) = fs::rename(&active, &backup) {
                // Restore old backup if rename failed
                if prev_backup.exists() {
                    let _ = fs::rename(&prev_backup, &backup);
                }
                return Err(e).context("Échec de la sauvegarde de l'ancienne base");
            }
        }

        // 4. Promote staging -> active
        if let Err(e) = fs::rename(staging_dir, &active) {
            // Rollback active from backup immediately!
            if backup.exists() {
                let _ = fs::rename(&backup, &active);
            }
            return Err(e).context("Échec de la bascule atomique staging -> active");
        }

        let _ = fs::remove_dir_all(&prev_backup);

        // 5. Hot-reload engines atomically
        if let Err(e) = yara.reload_from_dir(&active.join("yara")) {
            self.rollback_locked(yara, hash_db).context("Rollback failed after reload failure")?;
            return Err(anyhow!(
                "Erreur rechargement YARA-X après bascule (rollback effectué) : {}",
                e
            ));
        }
        if let Err(e) = hash_db.reload_from_dir(&active.join("hashes")) {
            self.rollback_locked(yara, hash_db).context("Rollback failed after reload failure")?;
            return Err(anyhow!(
                "Erreur rechargement SHA-256 après bascule (rollback effectué) : {}",
                e
            ));
        }

        if let Ok(mut st) = self.status.lock() {
            st.version = new_version
                .or_else(|| read_manifest_version(&active))
                .unwrap_or_else(|| Utc::now().format("custom-%Y%m%d%H%M").to_string());
            st.updated_at = Utc::now().format("%Y-%m-%d %H:%M UTC").to_string();
            st.last_update_result = Some("Mise à jour validée et appliquée avec succès.".to_string());
            st.can_rollback = true;
            st.active_slot = "active".to_string();
        }

        Ok(self.status(yara, hash_db))
    }

    /// Restores the previous signature database from `backup/` (or bundled rules as fallback)
    /// and hot-reloads `YaraEngine` + `HashDatabase`.
    pub fn rollback(
        &self,
        yara: &Arc<YaraEngine>,
        hash_db: &Arc<HashDatabase>,
    ) -> Result<SignatureDbStatus> {
        let _guard = self.update_lock.lock().map_err(|_| anyhow!("Update lock poisoned"))?;
        self.rollback_locked(yara, hash_db)
    }

    fn rollback_locked(
        &self,
        yara: &Arc<YaraEngine>,
        hash_db: &Arc<HashDatabase>,
    ) -> Result<SignatureDbStatus> {
        let active = self.active_dir();
        let backup = self.backup_dir();
        let failed = self.data_dir.join("signatures").join("failed_rollback_tmp");
        let candidate = if backup.exists() {
            backup
        } else {
            let fallback = self.data_dir.join("signatures/bundled_tmp");
            if fallback.exists() {
                fs::remove_dir_all(&fallback)?;
            }
            copy_dir_recursive(&self.bundled_rules_dir, &fallback)?;
            fallback
        };
        // Never discard the working database for an empty or corrupt backup.
        if YaraEngine::validate_directory(&candidate.join("yara"))? == 0
            || HashDatabase::load_from_dir(&candidate.join("hashes"))?.count() == 0
        {
            bail!("Invalid signature backup");
        }
        if failed.exists() {
            fs::remove_dir_all(&failed)?;
        }
        if active.exists() {
            fs::rename(&active, &failed)?;
        }
        if let Err(e) = fs::rename(&candidate, &active) {
            if failed.exists() {
                fs::rename(&failed, &active)?;
            }
            return Err(e).context("Restoring signature backup");
        }

        yara.reload_from_dir(&active.join("yara"))?;
        hash_db.reload_from_dir(&active.join("hashes"))?;

        let _ = fs::remove_dir_all(&failed);
        if let Ok(mut st) = self.status.lock() {
            st.version = read_manifest_version(&active)
                .unwrap_or_else(|| "rollback-restored".to_string());
            st.updated_at = Utc::now().format("%Y-%m-%d %H:%M UTC").to_string();
            st.last_update_result =
                Some("Rollback effectué vers la base de signatures précédente.".to_string());
            st.can_rollback = self.backup_dir().exists();
            st.active_slot = "rollback".to_string();
        }

        Ok(self.status(yara, hash_db))
    }
}

fn read_manifest_version(dir: &Path) -> Option<String> {
    let raw = fs::read_to_string(dir.join("manifest.json")).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    val.get("version")?.as_str().map(|s| s.to_string())
}

pub fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    if !src.exists() {
        return Ok(());
    }
    for entry in walkdir::WalkDir::new(src) {
        let entry = entry?;
        let rel = entry.path().strip_prefix(src)?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let target = dst.join(rel);
        if entry.file_type().is_dir() {
            fs::create_dir_all(&target)?;
        } else if entry.file_type().is_file() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}
