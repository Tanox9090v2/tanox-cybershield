use anyhow::{anyhow, bail, Context, Result};
use chrono::Utc;
use cybershield_common::models::AppUpdateInfo;
use reqwest::redirect::Policy;
use reqwest::Url;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const GITHUB_LATEST_RELEASE_URL: &str =
    "https://api.github.com/repos/Tanox9090v2/tanox-cybershield/releases/latest";
const GITHUB_RELEASES_FALLBACK_URL: &str =
    "https://github.com/Tanox9090v2/tanox-cybershield/releases";

const ALLOWED_DOWNLOAD_HOSTS: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

const API_TIMEOUT: Duration = Duration::from_secs(10);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_SHA256SUMS_BYTES: u64 = 1024 * 1024; // 1 MiB
pub const MAX_APP_UPDATE_BYTES: u64 = 100 * 1024 * 1024; // 100 MiB
const MAX_GITHUB_REDIRECTS: usize = 5;

#[derive(Debug, Deserialize)]
struct GitHubRelease {
    tag_name: String,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    assets: Vec<GitHubAsset>,
}

#[derive(Debug, Deserialize)]
struct GitHubAsset {
    name: String,
    browser_download_url: String,
}

/// Returns the expected release asset filename for a given `(os, arch)` pair.
pub fn expected_asset_name(os: &str, arch: &str) -> Option<&'static str> {
    match (os, arch) {
        ("windows", "x86_64") => Some("TanoxCyberShield-Setup-Windows-x64.exe"),
        ("linux", "x86_64") => Some("TanoxCyberShield-Linux-x64.tar.gz"),
        ("linux", "aarch64") => Some("TanoxCyberShield-Linux-arm64.tar.gz"),
        ("macos", "aarch64") => Some("TanoxCyberShield-macOS-arm64.tar.gz"),
        ("macos", "x86_64") => Some("TanoxCyberShield-macOS-x64.tar.gz"),
        _ => None,
    }
}

/// Returns the expected release asset filename for the current compiled OS and architecture.
pub fn expected_asset_name_for_current_platform() -> Option<&'static str> {
    expected_asset_name(std::env::consts::OS, std::env::consts::ARCH)
}

/// Strictly validates that a download URL uses HTTPS on an official GitHub release host.
pub fn validate_github_download_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw.trim()).with_context(|| format!("URL invalide : {}", raw))?;
    if !url.scheme().eq_ignore_ascii_case("https") {
        bail!("HTTPS strictement obligatoire pour les mises à jour ({})", raw);
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("Identifiants interdits dans l'URL de mise à jour");
    }
    if let Some(port) = url.port() {
        if port != 443 {
            bail!("Port non standard interdit pour les mises à jour : {}", port);
        }
    }
    let host = url
        .host_str()
        .ok_or_else(|| anyhow!("Hôte manquant dans l'URL de mise à jour"))?;
    let host_allowed = ALLOWED_DOWNLOAD_HOSTS
        .iter()
        .any(|allowed| host.eq_ignore_ascii_case(allowed));
    if !host_allowed {
        bail!(
            "Hôte non autorisé pour la mise à jour (GitHub officiel requis) : {}",
            host
        );
    }
    Ok(url)
}

fn is_valid_sha256_hex(s: &str) -> bool {
    let trimmed = s.trim();
    trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_safe_asset_name(name: &str) -> Result<&str> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('\0')
    {
        bail!("Nom de fichier de mise à jour invalide : {}", name);
    }
    Ok(trimmed)
}

/// Parses a `SHA256SUMS.txt` file and extracts the lowercase 64-char SHA-256 hex digest
/// matching `asset_name`.
pub fn parse_sha256sums(content: &str, asset_name: &str) -> Option<String> {
    let target = asset_name.trim();
    if target.is_empty() {
        return None;
    }

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, |c: char| c.is_ascii_whitespace());
        let hash = parts.next()?.trim();
        let rest = parts.next()?.trim();
        if !is_valid_sha256_hex(hash) || rest.is_empty() {
            continue;
        }

        let cleaned = rest.trim_start_matches('*').trim_start_matches("./").trim();
        let basename = cleaned
            .rsplit(|c| c == '/' || c == '\\')
            .next()
            .unwrap_or(cleaned);

        if cleaned.eq_ignore_ascii_case(target) || basename.eq_ignore_ascii_case(target) {
            return Some(hash.to_ascii_lowercase());
        }
    }

    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedSemver {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Option<Vec<String>>,
}

fn parse_semver(raw: &str) -> Option<ParsedSemver> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    if trimmed.is_empty() {
        return None;
    }
    // Strip build metadata (+...)
    let without_build = trimmed.split('+').next()?;
    let (core_str, pre_str) = match without_build.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (without_build, None),
    };

    let mut nums = core_str.split('.');
    let major = nums.next()?.parse::<u64>().ok()?;
    let minor = match nums.next() {
        Some(s) => s.parse::<u64>().ok()?,
        None => 0,
    };
    let patch = match nums.next() {
        Some(s) => s.parse::<u64>().ok()?,
        None => 0,
    };
    if nums.next().is_some() {
        return None;
    }

    let pre = pre_str.map(|p| {
        p.split('.')
            .filter(|part| !part.is_empty())
            .map(|part| part.to_string())
            .collect::<Vec<_>>()
    });
    let pre = pre.filter(|v| !v.is_empty());

    Some(ParsedSemver {
        major,
        minor,
        patch,
        pre,
    })
}

fn compare_prerelease(a: &[String], b: &[String]) -> Ordering {
    for (left, right) in a.iter().zip(b.iter()) {
        let ord = match (left.parse::<u64>(), right.parse::<u64>()) {
            (Ok(ln), Ok(rn)) => ln.cmp(&rn),
            (Ok(_), Err(_)) => Ordering::Less, // SemVer 2.0: numeric < alphanumeric
            (Err(_), Ok(_)) => Ordering::Greater,
            (Err(_), Err(_)) => left.cmp(right),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

/// Returns `true` if `latest` is strictly newer than `current` according to SemVer 2.0.
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    let (Some(cur), Some(lat)) = (parse_semver(current), parse_semver(latest)) else {
        return false;
    };

    let core_ord = (lat.major, lat.minor, lat.patch).cmp(&(cur.major, cur.minor, cur.patch));
    if core_ord != Ordering::Equal {
        return core_ord == Ordering::Greater;
    }

    match (&cur.pre, &lat.pre) {
        (Some(_), None) => true,  // stable > prerelease
        (None, Some(_)) => false, // prerelease < stable
        (None, None) => false,    // equal
        (Some(c), Some(l)) => compare_prerelease(l, c) == Ordering::Greater,
    }
}

fn github_download_redirect_policy() -> Policy {
    Policy::custom(|attempt| {
        if attempt.previous().len() >= MAX_GITHUB_REDIRECTS {
            return attempt.error("Trop de redirections lors du téléchargement GitHub");
        }
        match validate_github_download_url(attempt.url().as_str()) {
            Ok(_) => attempt.follow(),
            Err(e) => attempt.error(e.to_string()),
        }
    })
}

fn build_github_api_client(current_version: &str) -> Result<reqwest::blocking::Client> {
    reqwest::blocking::Client::builder()
        .timeout(API_TIMEOUT)
        .connect_timeout(API_TIMEOUT)
        .https_only(true)
        .redirect(Policy::none())
        .user_agent(format!("TanoxCyberShield/{}", current_version))
        .build()
        .context("Initialisation client HTTP GitHub Releases API")
}

fn build_github_download_client(
    current_version: &str,
    timeout: Duration,
) -> Result<reqwest::blocking::Client> {
    reqwest::blocking::Client::builder()
        .timeout(timeout)
        .connect_timeout(API_TIMEOUT)
        .https_only(true)
        .redirect(github_download_redirect_policy())
        .user_agent(format!("TanoxCyberShield/{}", current_version))
        .build()
        .context("Initialisation client HTTP téléchargement GitHub")
}

/// Queries GitHub Releases API (`releases/latest`) over strict HTTPS to check for a newer
/// Tanox CyberShield version and fetches its expected SHA-256 from `SHA256SUMS.txt`.
pub fn check_for_app_update(current_version: &str) -> Result<AppUpdateInfo> {
    let api_client = build_github_api_client(current_version)?;
    let resp = api_client
        .get(GITHUB_LATEST_RELEASE_URL)
        .header("Accept", "application/vnd.github+json")
        .send()
        .context("Impossible de contacter GitHub Releases API")?;

    if !resp.status().is_success() {
        bail!(
            "GitHub Releases API a répondu HTTP {}",
            resp.status().as_u16()
        );
    }

    let release: GitHubRelease = resp
        .json()
        .context("Réponse JSON invalide depuis GitHub Releases API")?;

    let latest_version = release
        .tag_name
        .trim()
        .trim_start_matches(['v', 'V'])
        .to_string();
    let update_available = is_newer_version(current_version, &latest_version);

    let release_url = if release
        .html_url
        .trim()
        .to_ascii_lowercase()
        .starts_with("https://github.com/")
    {
        release.html_url.trim().to_string()
    } else {
        GITHUB_RELEASES_FALLBACK_URL.to_string()
    };

    let wanted_asset = expected_asset_name_for_current_platform();
    let mut asset_name = wanted_asset.unwrap_or_default().to_string();
    let mut download_url = String::new();

    if let Some(expected_name) = wanted_asset {
        if let Some(asset) = release
            .assets
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case(expected_name))
        {
            let validated = validate_github_download_url(&asset.browser_download_url)?;
            asset_name = asset.name.clone();
            download_url = validated.to_string();
        }
    }

    // Fetch SHA256SUMS.txt from the same release if present
    let mut expected_sha256 = None;
    if !asset_name.is_empty() {
        if let Some(sums_asset) = release
            .assets
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case("SHA256SUMS.txt"))
        {
            let sums_url = validate_github_download_url(&sums_asset.browser_download_url)?;
            let dl_client = build_github_download_client(current_version, API_TIMEOUT)?;
            let sums_resp = dl_client
                .get(sums_url)
                .send()
                .context("Téléchargement de SHA256SUMS.txt échoué")?;
            if sums_resp.status().is_success() {
                let mut buf = Vec::new();
                sums_resp
                    .take(MAX_SHA256SUMS_BYTES + 1)
                    .read_to_end(&mut buf)
                    .context("Lecture de SHA256SUMS.txt échouée")?;
                if (buf.len() as u64) <= MAX_SHA256SUMS_BYTES {
                    let text = String::from_utf8_lossy(&buf);
                    expected_sha256 = parse_sha256sums(&text, &asset_name);
                }
            }
        }
    }

    Ok(AppUpdateInfo {
        current_version: current_version.to_string(),
        latest_version,
        update_available,
        release_url,
        download_url,
        asset_name,
        expected_sha256,
        published_at: release.published_at,
        checked_at: Utc::now(),
        last_error: None,
        downloaded_installer_path: None,
    })
}

/// Downloads the verified update asset to `dest_dir` using strict HTTPS + GitHub host validation,
/// enforces a 100 MiB size cap, verifies the SHA-256 digest against `info.expected_sha256`,
/// deletes the `.part` file on any error/mismatch, and atomically renames on exact match.
/// NEVER executes the downloaded file.
pub fn download_and_verify_update(info: &AppUpdateInfo, dest_dir: &Path) -> Result<PathBuf> {
    let url = validate_github_download_url(&info.download_url)?;
    let expected_hash = info
        .expected_sha256
        .as_deref()
        .map(str::trim)
        .filter(|h| is_valid_sha256_hex(h))
        .ok_or_else(|| {
            anyhow!("Empreinte SHA-256 attendue manquante ou invalide : téléchargement refusé")
        })?;
    let safe_name = validate_safe_asset_name(&info.asset_name)?;

    let client = build_github_download_client(&info.current_version, DOWNLOAD_TIMEOUT)?;
    let resp = client
        .get(url)
        .send()
        .context("Échec du téléchargement de la mise à jour depuis GitHub")?;

    if !resp.status().is_success() {
        bail!(
            "Téléchargement refusé par GitHub (HTTP {})",
            resp.status().as_u16()
        );
    }

    verify_and_commit_stream(resp, expected_hash, dest_dir, safe_name, MAX_APP_UPDATE_BYTES)
}

fn verify_and_commit_stream<R: Read>(
    mut reader: R,
    expected_sha256: &str,
    dest_dir: &Path,
    asset_name: &str,
    max_bytes: u64,
) -> Result<PathBuf> {
    if !is_valid_sha256_hex(expected_sha256) {
        bail!("Empreinte SHA-256 attendue invalide");
    }
    let safe_name = validate_safe_asset_name(asset_name)?;
    fs::create_dir_all(dest_dir)
        .with_context(|| format!("Création dossier mise à jour {}", dest_dir.display()))?;

    let part_path = dest_dir.join(format!("{}.part", safe_name));
    let final_path = dest_dir.join(safe_name);

    let write_res = (|| -> Result<String> {
        let mut file = File::create(&part_path)
            .with_context(|| format!("Création fichier temporaire {}", part_path.display()))?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut total_bytes: u64 = 0;

        loop {
            let n = reader
                .read(&mut buf)
                .context("Erreur lecture flux de mise à jour")?;
            if n == 0 {
                break;
            }
            total_bytes = total_bytes.saturating_add(n as u64);
            if total_bytes > max_bytes {
                bail!(
                    "Taille du fichier de mise à jour supérieure à la limite de {} Mio",
                    max_bytes / (1024 * 1024)
                );
            }
            file.write_all(&buf[..n])
                .context("Erreur écriture fichier temporaire de mise à jour")?;
            hasher.update(&buf[..n]);
        }

        file.flush()?;
        file.sync_all()?;
        Ok(hex::encode(hasher.finalize()))
    })();

    let actual_sha256 = match write_res {
        Ok(h) => h,
        Err(e) => {
            let _ = fs::remove_file(&part_path);
            return Err(e);
        }
    };

    if !actual_sha256.eq_ignore_ascii_case(expected_sha256.trim()) {
        let _ = fs::remove_file(&part_path);
        bail!(
            "Vérification SHA-256 échouée : attendu {}, obtenu {}",
            expected_sha256.trim().to_ascii_lowercase(),
            actual_sha256
        );
    }

    if final_path.exists() {
        let _ = fs::remove_file(&final_path);
    }
    if let Err(e) = fs::rename(&part_path, &final_path) {
        let _ = fs::remove_file(&part_path);
        return Err(e).context("Échec du renommage atomique du fichier de mise à jour");
    }

    Ok(final_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use uuid::Uuid;

    #[test]
    fn semver_comparison_handles_stable_prerelease_and_v_prefix() {
        assert!(is_newer_version("3.0.2", "3.0.3"));
        assert!(is_newer_version("3.0.2", "v3.1.0"));
        assert!(is_newer_version("v3.0.2", "4.0.0"));
        assert!(is_newer_version("3.0.2-rc.1", "3.0.2"));
        assert!(is_newer_version("3.0.2-rc.1", "3.0.2-rc.2"));
        assert!(is_newer_version("3.0.2-beta.2", "3.0.2-beta.10"));

        assert!(!is_newer_version("3.0.2", "3.0.2"));
        assert!(!is_newer_version("3.0.2", "v3.0.2"));
        assert!(!is_newer_version("3.0.2", "3.0.1"));
        assert!(!is_newer_version("3.1.0", "3.0.9"));
        assert!(!is_newer_version("3.0.2", "3.0.2-rc.1"));
        assert!(!is_newer_version("3.0.2", "invalid-version"));
        assert!(!is_newer_version("invalid", "3.0.3"));
    }

    #[test]
    fn parse_sha256sums_supports_standard_and_binary_formats() {
        let hash_win = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let hash_lin = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
        let sums = format!(
            "# Tanox CyberShield Release Checksums\n\
             {}  TanoxCyberShield-Setup-Windows-x64.exe\n\
             {} *./dist/TanoxCyberShield-Linux-x64.tar.gz\n\
             not_a_hash  TanoxCyberShield-macOS-arm64.tar.gz\n",
            hash_win, hash_lin
        );

        assert_eq!(
            parse_sha256sums(&sums, "TanoxCyberShield-Setup-Windows-x64.exe").as_deref(),
            Some(hash_win)
        );
        assert_eq!(
            parse_sha256sums(&sums, "TanoxCyberShield-Linux-x64.tar.gz").as_deref(),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
        assert_eq!(
            parse_sha256sums(&sums, "TanoxCyberShield-macOS-arm64.tar.gz"),
            None
        );
        assert_eq!(parse_sha256sums(&sums, "nonexistent.exe"), None);
    }

    #[test]
    fn host_validation_accepts_only_https_official_github_hosts() {
        assert!(validate_github_download_url(
            "https://github.com/Tanox9090v2/tanox-cybershield/releases/download/v3.0.3/TanoxCyberShield-Setup-Windows-x64.exe"
        )
        .is_ok());
        assert!(validate_github_download_url(
            "https://objects.githubusercontent.com/github-production-release-asset-123/asset.exe"
        )
        .is_ok());
        assert!(validate_github_download_url(
            "https://release-assets.githubusercontent.com/github-production-release-asset-123/asset.exe"
        )
        .is_ok());

        // Reject HTTP, non-GitHub hosts, lookalike domains, credentials, and non-443 ports
        for bad in [
            "http://github.com/Tanox9090v2/tanox-cybershield/releases/download/v3.0.3/setup.exe",
            "https://tanox.fr/downloads/setup.exe",
            "https://evil-github.com/setup.exe",
            "https://github.com.evil.com/setup.exe",
            "https://user:pass@github.com/setup.exe",
            "https://github.com:8443/setup.exe",
            "file:///C:/Windows/System32/calc.exe",
        ] {
            assert!(
                validate_github_download_url(bad).is_err(),
                "URL should be rejected: {}",
                bad
            );
        }
    }

    #[test]
    fn download_refuses_missing_sha256_or_bad_host_before_network() {
        let temp_dir = std::env::temp_dir().join(format!("tanox_appupd_{}", Uuid::new_v4()));
        let missing_hash = AppUpdateInfo {
            current_version: "3.0.2".into(),
            latest_version: "3.0.3".into(),
            update_available: true,
            release_url: "https://github.com/Tanox9090v2/tanox-cybershield/releases/tag/v3.0.3"
                .into(),
            download_url: "https://github.com/Tanox9090v2/tanox-cybershield/releases/download/v3.0.3/TanoxCyberShield-Setup-Windows-x64.exe"
                .into(),
            asset_name: "TanoxCyberShield-Setup-Windows-x64.exe".into(),
            expected_sha256: None,
            published_at: None,
            checked_at: Utc::now(),
            last_error: None,
            downloaded_installer_path: None,
        };
        assert!(download_and_verify_update(&missing_hash, &temp_dir).is_err());

        let bad_host = AppUpdateInfo {
            expected_sha256: Some(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            ),
            download_url: "https://tanox.fr/TanoxCyberShield-Setup-Windows-x64.exe".into(),
            ..missing_hash
        };
        assert!(download_and_verify_update(&bad_host, &temp_dir).is_err());
    }

    #[test]
    fn verify_and_commit_stream_rejects_mismatch_and_oversize_and_commits_exact_match() {
        let temp_dir = std::env::temp_dir().join(format!("tanox_stream_{}", Uuid::new_v4()));
        let payload = b"TANOX-UPDATE-INSTALLER-TEST-BYTES-12345";
        let expected_hash = hex::encode(Sha256::digest(payload));
        let asset = "TanoxCyberShield-Setup-Windows-x64.exe";

        // 1. Mismatch must fail and leave neither .part nor final file
        let wrong_hash = "0000000000000000000000000000000000000000000000000000000000000000";
        assert!(verify_and_commit_stream(
            Cursor::new(payload),
            wrong_hash,
            &temp_dir,
            asset,
            1024
        )
        .is_err());
        assert!(!temp_dir.join(format!("{}.part", asset)).exists());
        assert!(!temp_dir.join(asset).exists());

        // 2. Oversize must fail and clean up .part
        assert!(verify_and_commit_stream(
            Cursor::new(payload),
            &expected_hash,
            &temp_dir,
            asset,
            10
        )
        .is_err());
        assert!(!temp_dir.join(format!("{}.part", asset)).exists());
        assert!(!temp_dir.join(asset).exists());

        // 3. Exact match atomically commits final file
        let committed = verify_and_commit_stream(
            Cursor::new(payload),
            &expected_hash,
            &temp_dir,
            asset,
            1024,
        )
        .unwrap();
        assert_eq!(committed, temp_dir.join(asset));
        assert!(!temp_dir.join(format!("{}.part", asset)).exists());
        assert_eq!(fs::read(&committed).unwrap(), payload);

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn platform_asset_mapping_covers_all_supported_targets() {
        assert_eq!(
            expected_asset_name("windows", "x86_64"),
            Some("TanoxCyberShield-Setup-Windows-x64.exe")
        );
        assert_eq!(
            expected_asset_name("linux", "x86_64"),
            Some("TanoxCyberShield-Linux-x64.tar.gz")
        );
        assert_eq!(
            expected_asset_name("linux", "aarch64"),
            Some("TanoxCyberShield-Linux-arm64.tar.gz")
        );
        assert_eq!(
            expected_asset_name("macos", "aarch64"),
            Some("TanoxCyberShield-macOS-arm64.tar.gz")
        );
        assert_eq!(
            expected_asset_name("macos", "x86_64"),
            Some("TanoxCyberShield-macOS-x64.tar.gz")
        );
        assert_eq!(expected_asset_name("freebsd", "x86_64"), None);
    }
}
