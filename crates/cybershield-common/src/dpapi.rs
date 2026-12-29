use base64::Engine;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DpapiError {
    #[error("Échec du chiffrement DPAPI Windows (code {0})")]
    ProtectFailed(u32),
    #[error("Échec du déchiffrement DPAPI Windows (code {0})")]
    UnprotectFailed(u32),
    #[error("Format Base64 invalide : {0}")]
    InvalidBase64(String),
    #[error("DPAPI n'est disponible que sous Windows")]
    UnsupportedPlatform,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DpapiScope {
    CurrentUser,
    LocalMachine,
}

#[cfg(windows)]
pub fn protect_bytes(plain: &[u8], entropy: &[u8], scope: DpapiScope) -> Result<Vec<u8>, DpapiError> {
    use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let mut input = CRYPT_INTEGER_BLOB {
        cbData: plain.len() as u32,
        pbData: plain.as_ptr() as *mut u8,
    };
    let mut entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: entropy.len() as u32,
        pbData: entropy.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };

    let mut flags = CRYPTPROTECT_UI_FORBIDDEN;
    if scope == DpapiScope::LocalMachine {
        flags |= CRYPTPROTECT_LOCAL_MACHINE;
    }

    let ok = unsafe {
        CryptProtectData(
            &mut input,
            std::ptr::null(),
            if entropy.is_empty() {
                std::ptr::null_mut()
            } else {
                &mut entropy_blob
            },
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            flags,
            &mut output,
        )
    };

    if ok == 0 {
        return Err(DpapiError::ProtectFailed(unsafe { GetLastError() }));
    }

    let result = unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
    unsafe {
        if !output.pbData.is_null() {
            LocalFree(output.pbData as _);
        }
    }
    Ok(result)
}

#[cfg(windows)]
pub fn unprotect_bytes(cipher: &[u8], entropy: &[u8]) -> Result<Vec<u8>, DpapiError> {
    use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let mut input = CRYPT_INTEGER_BLOB {
        cbData: cipher.len() as u32,
        pbData: cipher.as_ptr() as *mut u8,
    };
    let mut entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: entropy.len() as u32,
        pbData: entropy.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };

    let ok = unsafe {
        CryptUnprotectData(
            &mut input,
            std::ptr::null_mut(),
            if entropy.is_empty() {
                std::ptr::null_mut()
            } else {
                &mut entropy_blob
            },
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };

    if ok == 0 {
        return Err(DpapiError::UnprotectFailed(unsafe { GetLastError() }));
    }

    let result = unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
    unsafe {
        if !output.pbData.is_null() {
            LocalFree(output.pbData as _);
        }
    }
    Ok(result)
}

#[cfg(unix)]
mod unix_seal {
    use super::{DpapiError, DpapiScope};
    use aes_gcm::aead::{Aead, KeyInit};
    use aes_gcm::{Aes256Gcm, Nonce};
    use rand::RngCore;
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    const UNIX_MAGIC: &[u8; 4] = b"TUX1";

    fn seal_key_path() -> PathBuf {
        crate::config::default_data_dir().join(".local_seal.key")
    }

    fn load_or_create_unix_key() -> Result<[u8; 32], DpapiError> {
        let path = seal_key_path();
        if let Ok(bytes) = fs::read(&path) {
            if bytes.len() == 32 {
                let mut k = [0u8; 32];
                k.copy_from_slice(&bytes);
                return Ok(k);
            }
        }
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
        let mut k = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut k);
        fs::write(&path, &k).map_err(|_| DpapiError::ProtectFailed(1))?;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        Ok(k)
    }

    fn derive_scoped_key(base: &[u8; 32], entropy: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(base);
        hasher.update(b"|");
        hasher.update(entropy);
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    pub fn protect(plain: &[u8], entropy: &[u8], _scope: DpapiScope) -> Result<Vec<u8>, DpapiError> {
        let base = load_or_create_unix_key()?;
        let derived = derive_scoped_key(&base, entropy);
        let cipher = Aes256Gcm::new_from_slice(&derived).map_err(|_| DpapiError::ProtectFailed(2))?;
        let mut nonce_bytes = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plain)
            .map_err(|_| DpapiError::ProtectFailed(3))?;
        let mut out = Vec::with_capacity(4 + 12 + ct.len());
        out.extend_from_slice(UNIX_MAGIC);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn unprotect(blob: &[u8], entropy: &[u8]) -> Result<Vec<u8>, DpapiError> {
        if blob.len() < 4 + 12 + 16 || &blob[..4] != UNIX_MAGIC {
            return Err(DpapiError::UnprotectFailed(1));
        }
        let base = load_or_create_unix_key()?;
        let derived = derive_scoped_key(&base, entropy);
        let cipher =
            Aes256Gcm::new_from_slice(&derived).map_err(|_| DpapiError::UnprotectFailed(2))?;
        cipher
            .decrypt(Nonce::from_slice(&blob[4..16]), &blob[16..])
            .map_err(|_| DpapiError::UnprotectFailed(3))
    }
}

#[cfg(unix)]
pub fn protect_bytes(plain: &[u8], entropy: &[u8], scope: DpapiScope) -> Result<Vec<u8>, DpapiError> {
    unix_seal::protect(plain, entropy, scope)
}

#[cfg(unix)]
pub fn unprotect_bytes(cipher: &[u8], entropy: &[u8]) -> Result<Vec<u8>, DpapiError> {
    unix_seal::unprotect(cipher, entropy)
}

#[cfg(all(not(windows), not(unix)))]
pub fn protect_bytes(_plain: &[u8], _entropy: &[u8], _scope: DpapiScope) -> Result<Vec<u8>, DpapiError> {
    Err(DpapiError::UnsupportedPlatform)
}

#[cfg(all(not(windows), not(unix)))]
pub fn unprotect_bytes(_cipher: &[u8], _entropy: &[u8]) -> Result<Vec<u8>, DpapiError> {
    Err(DpapiError::UnsupportedPlatform)
}

const API_KEY_ENTROPY: &[u8] = b"TanoxCyberShield-DPAPI-ApiKey-v1";

pub fn protect_api_key_b64(plain_key: &str, scope: DpapiScope) -> Result<String, DpapiError> {
    let bytes = protect_bytes(plain_key.as_bytes(), API_KEY_ENTROPY, scope)?;
    Ok(base64::engine::general_purpose::STANDARD.encode(bytes))
}

pub fn unprotect_api_key_b64(encoded: &str) -> Result<String, DpapiError> {
    let cipher = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .map_err(|e| DpapiError::InvalidBase64(e.to_string()))?;
    let plain = unprotect_bytes(&cipher, API_KEY_ENTROPY)?;
    String::from_utf8(plain).map_err(|e| DpapiError::InvalidBase64(e.to_string()))
}
