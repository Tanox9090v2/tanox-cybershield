use crate::hash_db::sha256_bytes;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use chrono::Utc;
use cybershield_common::dpapi::{self, DpapiScope};
use cybershield_common::models::{QuarantineEntry, Severity};
use cybershield_common::sanitize::to_extended_length_path;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use uuid::Uuid;

const VAULT_MAGIC: &[u8; 5] = b"TCSQ\x01";
const NONCE_LEN: usize = 12;
const KEY_ENTROPY: &[u8] = b"TanoxCyberShield-QuarantineVault-AES256GCM-v1";
const MAX_QUARANTINE_FILE_BYTES: u64 = 100 * 1024 * 1024; // 100 MiB safety cap

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WalState {
    Staged,
    Committed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineWal {
    pub state: WalState,
    pub entry: QuarantineEntry,
    pub temp_vault_file: String,
}

pub struct QuarantineVault {
    vault_dir: PathBuf,
    master_key: [u8; 32],
    lock: Mutex<Vec<(PathBuf, String, std::time::Instant)>>,
}

impl QuarantineVault {
    /// Opens or initializes the AES-256-GCM quarantine vault under `<data_dir>/quarantine`.
    /// Immediately runs `recover_wal()` to guarantee crash-safety with zero lost files.
    pub fn open(data_dir: &Path, dpapi_scope: DpapiScope) -> Result<Self> {
        let vault_dir = data_dir.join("quarantine");
        fs::create_dir_all(&vault_dir)
            .with_context(|| format!("Création du dossier quarantaine {}", vault_dir.display()))?;

        let master_key = load_or_create_master_key(&vault_dir.join("vault.key"), dpapi_scope)?;
        let vault = Self {
            vault_dir,
            master_key,
            lock: Mutex::new(Vec::new()),
        };
        vault.recover_wal()?;
        Ok(vault)
    }

    pub fn vault_dir(&self) -> &Path {
        &self.vault_dir
    }

    fn index_path(&self) -> PathBuf {
        self.vault_dir.join("index.json")
    }

    fn wal_path(&self) -> PathBuf {
        self.vault_dir.join("wal.json")
    }

    /// Crash-safe recovery on startup:
    /// - If a WAL entry is `Staged` and the original file STILL EXISTS on disk,
    ///   the original file is intact -> remove temporary/partial vault artifacts and clear WAL.
    /// - If a WAL entry is `Staged` and the original file is GONE from disk,
    ///   promote `.vault.tmp` -> `.vault` if needed, verify AES-256-GCM decryption & SHA-256,
    ///   and finalize the entry into `index.json` -> ZERO files lost!
    pub fn recover_wal(&self) -> Result<()> {
        let _guard = self.lock.lock().map_err(|_| anyhow!("Verrou quarantaine corrompu"))?;
        let wal_path = self.wal_path();
        if !wal_path.exists() {
            return Ok(());
        }

        let raw = match fs::read_to_string(&wal_path) {
            Ok(s) => s,
            Err(_) => {
                let _ = fs::remove_file(&wal_path);
                return Ok(());
            }
        };

        let wal: QuarantineWal = match serde_json::from_str(&raw) {
            Ok(w) => w,
            Err(_) => {
                let _ = fs::remove_file(&wal_path);
                return Ok(());
            }
        };

        let orig_path = to_extended_length_path(Path::new(&wal.entry.original_path));
        let tmp_vault_path = self.vault_dir.join(&wal.temp_vault_file);
        let final_vault_path = self.vault_dir.join(&wal.entry.vault_file);

        let mut index = self.read_index_unlocked()?;

        match wal.state {
            WalState::Staged => {
                let intact = !is_reparse_point(&orig_path)
                    && fs::metadata(&orig_path).is_ok_and(|m| m.is_file() && m.len() == wal.entry.original_size)
                    && crate::hash_db::sha256_file(&orig_path)
                        .is_ok_and(|(digest, _)| digest == wal.entry.sha256);
                if intact {
                    // Original file is intact! Roll back partial staging cleanly (including uncommitted index entry).
                    let _ = fs::remove_file(&tmp_vault_path);
                    let had_entry = index.iter().any(|e| e.id == wal.entry.id);
                    if had_entry {
                        index.retain(|e| e.id != wal.entry.id);
                        let _ = self.write_index_atomic_unlocked(&index);
                    }
                    let _ = fs::remove_file(&final_vault_path);
                    tracing::warn!(
                        "WAL quarantaine annulé proprement (fichier original intact) : {}",
                        wal.entry.original_path
                    );
                } else {
                    // Original was already removed before crash -> promote & commit vault!
                    if tmp_vault_path.exists() && !final_vault_path.exists() {
                        fs::rename(&tmp_vault_path, &final_vault_path).with_context(|| {
                            format!(
                                "Finalisation WAL {} -> {}",
                                tmp_vault_path.display(),
                                final_vault_path.display()
                            )
                        })?;
                    }
                    if final_vault_path.exists() {
                        let cipher_blob = fs::read(&final_vault_path)?;
                        let plain = decrypt_blob(&self.master_key, &cipher_blob)?;
                        let actual_sha = sha256_bytes(&plain);
                        if actual_sha == wal.entry.sha256 {
                            if !index.iter().any(|e| e.id == wal.entry.id) {
                                index.push(wal.entry.clone());
                                self.write_index_atomic_unlocked(&index)?;
                            }
                            tracing::info!(
                                "WAL quarantaine récupéré avec succès (zéro perte) : {}",
                                wal.entry.id
                            );
                        }
                    }
                    let _ = fs::remove_file(&tmp_vault_path);
                }
            }
            WalState::Committed => {
                if final_vault_path.exists() && !index.iter().any(|e| e.id == wal.entry.id) {
                    index.push(wal.entry.clone());
                    self.write_index_atomic_unlocked(&index)?;
                }
                let _ = fs::remove_file(&tmp_vault_path);
            }
        }

        let _ = fs::remove_file(&wal_path);
        Ok(())
    }

    /// Atomically quarantines a file using 2-phase WAL + AES-256-GCM encryption.
    /// NEVER deletes without first persisting and fsyncing the encrypted copy!
    pub fn quarantine_file(
        &self,
        source_path: &Path,
        threat_name: &str,
        severity: Severity,
        reason: &str,
    ) -> Result<QuarantineEntry> {
        self.quarantine_matching(source_path, threat_name, severity, reason, None)
    }

    pub(crate) fn quarantine_matching(
        &self,
        source_path: &Path,
        threat_name: &str,
        severity: Severity,
        reason: &str,
        detected_sha: Option<&str>,
    ) -> Result<QuarantineEntry> {
        let mut restored = self.lock.lock().map_err(|_| anyhow!("Verrou quarantaine corrompu"))?;

        let ext_src = to_extended_length_path(source_path);
        if !ext_src.exists() {
            bail!("Fichier introuvable pour mise en quarantaine : {}", source_path.display());
        }
        if is_reparse_point(&ext_src) {
            bail!(
                "Refus de mise en quarantaine d'un lien symbolique / point de jonction : {}",
                source_path.display()
            );
        }
        if is_protected_system_or_app_path(source_path) {
            bail!(
                "Refus de mise en quarantaine d'un fichier système Windows ou interne Tanox protégé : {}",
                source_path.display()
            );
        }
        let meta = fs::metadata(&ext_src)?;
        if !meta.is_file() {
            bail!("La cible n'est pas un fichier standard : {}", source_path.display());
        }
        if meta.len() > MAX_QUARANTINE_FILE_BYTES {
            bail!(
                "Fichier trop volumineux pour la quarantaine ({} Mo > {} Mo).",
                meta.len() / (1024 * 1024),
                MAX_QUARANTINE_FILE_BYTES / (1024 * 1024)
            );
        }

        // Phase 1: Read plaintext (bounded), compute SHA-256, encrypt AES-256-GCM, write .vault.tmp + sync_all
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{
                DELETE, FILE_GENERIC_READ, FILE_SHARE_READ, FILE_FLAG_OPEN_REPARSE_POINT,
            };
            options.access_mode(FILE_GENERIC_READ | DELETE)
                .share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let source = options.open(&ext_src)?;
        anyhow::ensure!(source.metadata()?.is_file(), "Expected an ordinary file");
        let plain = {
            use std::io::Read;
            let f = &source;
            let mut buf = Vec::with_capacity((meta.len() as usize).min(1024 * 1024));
            f.take(MAX_QUARANTINE_FILE_BYTES + 1).read_to_end(&mut buf)?;
            if buf.len() as u64 > MAX_QUARANTINE_FILE_BYTES {
                bail!("Taille maximale de quarantaine dépassée pendant la lecture.");
            }
            buf
        };
        let sha256 = sha256_bytes(&plain);
        if let Some(expected) = detected_sha {
            anyhow::ensure!(expected.eq_ignore_ascii_case(&sha256), "File changed since detection");
            restored.retain(|(_, _, t)| t.elapsed().as_secs() < 5);
            // Suppress only the exact bytes just restored by an administrator.
            if restored.iter().any(|(path, digest, _)| path == source_path && digest == &sha256) {
                bail!("Recently restored file");
            }
        }
        let original_size = plain.len() as u64;
        let encrypted = encrypt_blob(&self.master_key, &plain)?;

        let id = Uuid::new_v4().to_string();
        let file_name = source_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("fichier_inconnu")
            .to_string();
        let vault_file = format!("{}.vault", id);
        let temp_vault_file = format!("{}.vault.tmp", id);

        let tmp_vault_path = self.vault_dir.join(&temp_vault_file);
        let final_vault_path = self.vault_dir.join(&vault_file);

        write_and_sync(&tmp_vault_path, &encrypted)?;

        let entry = QuarantineEntry {
            id: id.clone(),
            original_path: source_path.to_string_lossy().into_owned(),
            file_name,
            threat_name: threat_name.to_string(),
            severity,
            reason: reason.to_string(),
            sha256,
            original_size,
            quarantined_at: Utc::now(),
            vault_file,
        };

        // Phase 2: Write WAL (Staged) + sync_all
        let wal = QuarantineWal {
            state: WalState::Staged,
            entry: entry.clone(),
            temp_vault_file,
        };
        let wal_json = serde_json::to_vec_pretty(&wal)?;
        write_and_sync(&self.wal_path(), &wal_json)?;

        // Phase 3: Atomic rename .vault.tmp -> .vault & atomic index.json update
        fs::rename(&tmp_vault_path, &final_vault_path).with_context(|| {
            format!(
                "Renommage atomique du coffre {} -> {}",
                tmp_vault_path.display(),
                final_vault_path.display()
            )
        })?;

        let mut index = self.read_index_unlocked()?;
        index.push(entry.clone());
        self.write_index_atomic_unlocked(&index)?;

        // Phase 4: Only NOW remove the original file from disk
        #[cfg(windows)]
        let removal = {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Storage::FileSystem::{
                SetFileInformationByHandle, FileDispositionInfo, FILE_DISPOSITION_INFO,
            };
            let disposition = FILE_DISPOSITION_INFO { DeleteFile: 1 };
            let ok = unsafe {
                SetFileInformationByHandle(source.as_raw_handle(), FileDispositionInfo,
                    std::ptr::from_ref(&disposition).cast(), size_of::<FILE_DISPOSITION_INFO>() as u32)
            };
            if ok == 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
        };
        #[cfg(not(windows))]
        let removal = fs::remove_file(&ext_src);
        drop(source);
        if let Err(err) = removal {
            // Rollback cleanly so we never leave orphan state if original could not be removed
            index.retain(|e| e.id != id);
            let _ = self.write_index_atomic_unlocked(&index);
            let _ = fs::remove_file(&final_vault_path);
            let _ = fs::remove_file(self.wal_path());
            return Err(err).with_context(|| {
                format!(
                    "Impossible de déplacer (supprimer l'original) {} après chiffrement",
                    source_path.display()
                )
            });
        }

        // Phase 5: Mark WAL Committed and remove WAL
        let committed = QuarantineWal {
            state: WalState::Committed,
            entry: entry.clone(),
            temp_vault_file: wal.temp_vault_file,
        };
        let _ = write_and_sync(&self.wal_path(), &serde_json::to_vec_pretty(&committed)?);
        let _ = fs::remove_file(self.wal_path());

        Ok(entry)
    }

    pub fn list(&self) -> Result<Vec<QuarantineEntry>> {
        let _guard = self.lock.lock().map_err(|_| anyhow!("Verrou quarantaine corrompu"))?;
        self.read_index_unlocked()
    }

    pub fn count(&self) -> usize {
        self.list().map(|v| v.len()).unwrap_or(0)
    }

    /// Restores a quarantined file to its exact original path after verifying:
    /// 1) Target path and its ancestors are NOT symlink/reparse traps
    /// 2) AES-256-GCM decryption succeeds
    /// 3) Decrypted payload SHA-256 matches the recorded digest exactly.
    pub fn restore(&self, id: &str) -> Result<QuarantineEntry> {
        let mut restored = self.lock.lock().map_err(|_| anyhow!("Verrou quarantaine corrompu"))?;
        let mut index = self.read_index_unlocked()?;
        let pos = index
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| anyhow!("Élément de quarantaine introuvable : {}", id))?;
        let entry = index[pos].clone();

        let vault_path = self.vault_dir.join(&entry.vault_file);
        if !vault_path.exists() {
            bail!("Fichier chiffré absent du coffre : {}", entry.vault_file);
        }

        let target = PathBuf::from(&entry.original_path);
        validate_safe_restore_target(&target)?;

        let encrypted = fs::read(&vault_path)?;
        let plain = decrypt_blob(&self.master_key, &encrypted)
            .context("Échec du déchiffrement AES-256-GCM du fichier en quarantaine")?;

        let actual_sha = sha256_bytes(&plain);
        if actual_sha != entry.sha256 {
            bail!(
                "Intégrité compromise : SHA-256 attendu {}, obtenu {}",
                entry.sha256,
                actual_sha
            );
        }

        let ext_target = to_extended_length_path(&target);
        if let Some(parent) = ext_target.parent() {
            fs::create_dir_all(parent)?;
        }

        // Write via unique CREATE_NEW temporary file (prevents symlink pre-creation TOCTOU) + atomic replace
        let parent_dir = ext_target
            .parent()
            .ok_or_else(|| anyhow!("Dossier parent introuvable pour {}", target.display()))?;
        let restore_tmp = parent_dir.join(format!(".tanox_restore_{}.tmp", Uuid::new_v4()));
        write_new_and_sync(&restore_tmp, &plain)?;
        // Publish without replacing a new file created since quarantine.
        #[cfg(windows)]
        let published = {
            use std::os::windows::ffi::OsStrExt;
            use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_WRITE_THROUGH};
            let from: Vec<_> = restore_tmp.as_os_str().encode_wide().chain(Some(0)).collect();
            let to: Vec<_> = ext_target.as_os_str().encode_wide().chain(Some(0)).collect();
            if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_WRITE_THROUGH) } == 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        };
        #[cfg(not(windows))]
        let published = fs::hard_link(&restore_tmp, &ext_target).and_then(|_| fs::remove_file(&restore_tmp));
        if let Err(e) = published {
            let _ = fs::remove_file(&restore_tmp);
            return Err(e).with_context(|| {
                format!("Échec de la restauration finale vers {}", target.display())
            });
        }

        restored.retain(|(_, _, t)| t.elapsed().as_secs() < 5);
        restored.push((target, actual_sha, std::time::Instant::now()));
        index.remove(pos);
        self.write_index_atomic_unlocked(&index)?;
        let _ = fs::remove_file(&vault_path);

        Ok(entry)
    }

    /// Permanently deletes a quarantined file ONLY if `confirm_token == format!("DELETE:{}", id)`.
    /// There is NO automatic deletion path anywhere in Tanox CyberShield.
    pub fn delete_confirmed(&self, id: &str, confirm_token: &str) -> Result<QuarantineEntry> {
        let expected_token = format!("DELETE:{}", id);
        if confirm_token != expected_token {
            bail!(
                "Suppression refusée : jeton de confirmation invalide (attendu DELETE:<id>)."
            );
        }

        let _guard = self.lock.lock().map_err(|_| anyhow!("Verrou quarantaine corrompu"))?;
        let mut index = self.read_index_unlocked()?;
        let pos = index
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| anyhow!("Élément de quarantaine introuvable : {}", id))?;
        let entry = index.remove(pos);

        self.write_index_atomic_unlocked(&index)?;
        let vault_path = self.vault_dir.join(&entry.vault_file);
        if vault_path.exists() {
            let _ = fs::remove_file(&vault_path);
        }

        Ok(entry)
    }

    /// Test helper: stages a WAL entry without completing Phase 4 (simulates sudden kill/crash).
    #[cfg(test)]
    pub fn simulate_staged_crash_for_test(
        &self,
        source_path: &Path,
        remove_original: bool,
    ) -> Result<QuarantineEntry> {
        let _guard = self.lock.lock().map_err(|_| anyhow!("Verrou quarantaine corrompu"))?;
        let plain = fs::read(source_path)?;
        let sha256 = sha256_bytes(&plain);
        let encrypted = encrypt_blob(&self.master_key, &plain)?;
        let id = Uuid::new_v4().to_string();
        let vault_file = format!("{}.vault", id);
        let temp_vault_file = format!("{}.vault.tmp", id);

        write_and_sync(&self.vault_dir.join(&temp_vault_file), &encrypted)?;

        let entry = QuarantineEntry {
            id,
            original_path: source_path.to_string_lossy().into_owned(),
            file_name: source_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("test.bin")
                .to_string(),
            threat_name: "Test.CrashRecovery".to_string(),
            severity: Severity::High,
            reason: "Simulation de crash WAL".to_string(),
            sha256,
            original_size: plain.len() as u64,
            quarantined_at: Utc::now(),
            vault_file,
        };

        let wal = QuarantineWal {
            state: WalState::Staged,
            entry: entry.clone(),
            temp_vault_file,
        };
        write_and_sync(&self.wal_path(), &serde_json::to_vec_pretty(&wal)?)?;

        if remove_original {
            fs::remove_file(source_path)?;
        }

        Ok(entry)
    }

    fn read_index_unlocked(&self) -> Result<Vec<QuarantineEntry>> {
        let path = self.index_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("Lecture de l'index quarantaine {}", path.display()))?;
        let entries: Vec<QuarantineEntry> = serde_json::from_str(&raw).unwrap_or_default();
        Ok(entries)
    }

    fn write_index_atomic_unlocked(&self, entries: &[QuarantineEntry]) -> Result<()> {
        let index_path = self.index_path();
        let tmp_path = self.vault_dir.join("index.json.tmp");
        let data = serde_json::to_vec_pretty(entries)?;
        write_and_sync(&tmp_path, &data)?;
        atomic_replace_file(&tmp_path, &index_path)?;
        Ok(())
    }
}

fn load_or_create_master_key(key_path: &Path, scope: DpapiScope) -> Result<[u8; 32]> {
    if key_path.exists() {
        let protected = fs::read(key_path)
            .with_context(|| format!("Lecture de la clé coffre {}", key_path.display()))?;
        let raw = dpapi::unprotect_bytes(&protected, KEY_ENTROPY)
            .context("Déchiffrement DPAPI de la clé maître de quarantaine échoué")?;
        if raw.len() != 32 {
            bail!("Taille de clé maître de quarantaine invalide ({} octets)", raw.len());
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&raw);
        return Ok(key);
    }

    let mut key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    let protected = dpapi::protect_bytes(&key, KEY_ENTROPY, scope)
        .context("Chiffrement DPAPI de la clé maître de quarantaine échoué")?;
    let tmp = key_path.with_extension("key.tmp");
    write_and_sync(&tmp, &protected)?;
    fs::rename(&tmp, key_path)?;
    Ok(key)
}

fn encrypt_blob(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| anyhow!("Initialisation AES-256-GCM échouée : {}", e))?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| anyhow!("Chiffrement AES-256-GCM échoué : {}", e))?;

    let mut out = Vec::with_capacity(VAULT_MAGIC.len() + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(VAULT_MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn decrypt_blob(key: &[u8; 32], blob: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < VAULT_MAGIC.len() + NONCE_LEN + 16 {
        bail!("Fichier coffre trop court ou corrompu");
    }
    if &blob[..VAULT_MAGIC.len()] != VAULT_MAGIC {
        bail!("En-tête magique du coffre invalide");
    }
    let nonce_start = VAULT_MAGIC.len();
    let ct_start = nonce_start + NONCE_LEN;
    let nonce = Nonce::from_slice(&blob[nonce_start..ct_start]);
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| anyhow!("Initialisation AES-256-GCM échouée : {}", e))?;
    let plain = cipher
        .decrypt(nonce, &blob[ct_start..])
        .map_err(|_| anyhow!("Authentification AES-256-GCM échouée (coffre altéré ou clé invalide)"))?;
    Ok(plain)
}

fn write_and_sync(path: &Path, data: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
        .with_context(|| format!("Ouverture en écriture {}", path.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

fn write_new_and_sync(path: &Path, data: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .with_context(|| format!("Création exclusive échouée {}", path.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

fn atomic_replace_file(src: &Path, dst: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::GetLastError;
        use windows_sys::Win32::Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        };
        let wide_src: Vec<u16> = src.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let wide_dst: Vec<u16> = dst.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let ok = unsafe {
            MoveFileExW(
                wide_src.as_ptr(),
                wide_dst.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            bail!(
                "MoveFileExW({} -> {}) échoué (code Windows {})",
                src.display(),
                dst.display(),
                err
            );
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        fs::rename(src, dst)?;
        Ok(())
    }
}

fn is_protected_system_or_app_path(path: &Path) -> bool {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let lower = resolved.to_string_lossy().to_ascii_lowercase();
    let stripped = lower.strip_prefix(r"\\?\").unwrap_or(&lower);
    #[cfg(windows)]
    {
        stripped.starts_with(r"c:\windows\")
            || stripped.starts_with(r"c:\program files\tanox cybershield\")
            || stripped.starts_with(r"c:\programdata\tanoxcybershield\")
    }
    #[cfg(not(windows))]
    {
        stripped.starts_with("/bin/")
            || stripped.starts_with("/sbin/")
            || stripped.starts_with("/usr/")
            || stripped.starts_with("/etc/")
            || stripped.starts_with("/system/")
            || stripped.starts_with("/library/")
    }
}

fn validate_safe_restore_target(target: &Path) -> Result<()> {
    use std::path::Component;
    if target.as_os_str().is_empty() || !target.is_absolute() {
        bail!("Chemin de restauration invalide ou non absolu");
    }
    if target
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        bail!(
            "Restauration bloquée : traversée de chemin '..' interdite ({})",
            target.display()
        );
    }
    if is_protected_system_or_app_path(target) {
        bail!(
            "Restauration bloquée vers un dossier système protégé ({})",
            target.display()
        );
    }
    // Check target itself if it already exists
    if target.exists() && is_reparse_point(target) {
        bail!(
            "Restauration bloquée : la cible est un lien symbolique / point de jonction ({})",
            target.display()
        );
    }
    // Check existing parent directories for symlink / junction traps
    // (Allow built-in macOS root OS symlinks `/var` -> `private/var` and `/tmp` -> `private/tmp`)
    let mut cur = target.parent();
    while let Some(dir) = cur {
        #[cfg(target_os = "macos")]
        let is_macos_builtin_symlink = matches!(dir.to_str(), Some("/var") | Some("/tmp"));
        #[cfg(not(target_os = "macos"))]
        let is_macos_builtin_symlink = false;

        if !is_macos_builtin_symlink && dir.exists() && is_reparse_point(dir) {
            bail!(
                "Restauration bloquée : un dossier parent est un lien symbolique / jonction ({})",
                dir.display()
            );
        }
        cur = dir.parent();
    }
    Ok(())
}

pub fn is_reparse_point(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        return (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    }
    #[cfg(not(windows))]
    {
        false
    }
}
