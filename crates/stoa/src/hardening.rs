//! Optional hardening profile, off by default.
//!
//! Enabled by `STOA_HARDENING_MASTER_KEY_FILE`: a file holding a master key
//! outside the data and secrets directories. With it set, new webhook signing
//! secrets are derived as `HMAC-SHA256(master, label, version)`, so the
//! database keeps only a version marker per subscriber and never the secret.
//! Rotating the version changes the secret. Unset, nothing here runs and the
//! stored random secrets of the default install are unchanged.
//!
//! The master key is read, never written: the server refuses a key file that
//! lies inside the data or secrets directory, so it cannot land in the data
//! volume.

use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use hmac::{Hmac, Mac};
use sha2::Sha256;

/// Shortest master key accepted, in bytes after trimming the file.
pub const MIN_MASTER_KEY_BYTES: usize = 32;

/// Stored form of a derived webhook secret: `derived:<version>`.
const DERIVED_PREFIX: &str = "derived:";

const DERIVATION_CONTEXT: &[u8] = b"stoa.webhook-secret.v1\0";

/// The master key. Its `Debug` output is redacted; it is never printed.
#[derive(Clone)]
pub struct MasterKey(Vec<u8>);

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey(<redacted>)")
    }
}

/// An absolute path with symlinks and `..` resolved as far as the path
/// exists; the part that does not exist yet is normalised lexically.
fn resolve(path: &Path) -> PathBuf {
    use std::path::Component;
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut existing = abs.clone();
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    let mut resolved = loop {
        if let Ok(real) = existing.canonicalize() {
            break real;
        }
        match (existing.file_name(), existing.parent()) {
            (Some(name), Some(parent)) => {
                rest.push(name.to_os_string());
                existing = parent.to_path_buf();
            }
            _ => break abs.clone(),
        }
    };
    for name in rest.into_iter().rev() {
        match Path::new(&name).components().next() {
            Some(Component::ParentDir) => {
                resolved.pop();
            }
            _ => resolved.push(name),
        }
    }
    resolved
}

/// Refuse a master key file inside the data or secrets directory. Both sides
/// are resolved first (relative paths, `..` and symlinks included), so none of
/// them can slip the key into the data volume.
pub fn check_key_location(
    key: &Path,
    data_dir: &Path,
    secrets_dir: Option<&Path>,
) -> anyhow::Result<()> {
    let key = resolve(key);
    let mut dirs: Vec<PathBuf> = vec![resolve(data_dir)];
    dirs.extend(secrets_dir.map(resolve));
    if dirs.iter().any(|d| key.starts_with(d)) {
        bail!(
            "STOA_HARDENING_MASTER_KEY_FILE must be outside STOA_DATA_DIR and STOA_SECRETS_DIR, \
             so the master key is never stored in the data volume"
        );
    }
    Ok(())
}

impl MasterKey {
    /// A master key from raw bytes; refused when shorter than the minimum.
    pub fn from_bytes(bytes: Vec<u8>) -> anyhow::Result<Self> {
        if bytes.len() < MIN_MASTER_KEY_BYTES {
            bail!("master key is too short (at least {MIN_MASTER_KEY_BYTES} bytes)");
        }
        Ok(MasterKey(bytes))
    }
}

/// Read the master key file (surrounding whitespace is ignored). `None` when
/// the profile is off.
pub fn load_master_key(path: Option<&Path>) -> anyhow::Result<Option<MasterKey>> {
    let Some(path) = path else {
        return Ok(None);
    };
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("master key file {} cannot be read", path.display()))?;
    let key = MasterKey::from_bytes(raw.trim().as_bytes().to_vec())
        .with_context(|| format!("master key file {}", path.display()))?;
    Ok(Some(key))
}

/// The derived signing secret for a subscriber label at a version, in the
/// Standard Webhooks form `whsec_<base64>`.
pub fn derive_webhook_secret(key: &MasterKey, label: &str, version: u64) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(&key.0).expect("hmac accepts any key length");
    mac.update(DERIVATION_CONTEXT);
    mac.update(label.as_bytes());
    mac.update(b"\0");
    mac.update(&version.to_be_bytes());
    format!("whsec_{}", B64.encode(mac.finalize().into_bytes()))
}

/// The stored marker for a derived secret at `version`.
pub fn derived_marker(version: u64) -> String {
    format!("{DERIVED_PREFIX}{version}")
}

/// The version a stored marker names, or `None` for a stored secret value.
pub fn parse_derived_marker(stored: &str) -> Option<u64> {
    stored.strip_prefix(DERIVED_PREFIX)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_inside_the_data_or_secrets_directory_is_refused() {
        let data = Path::new("/var/lib/stoa/data");
        let secrets = Path::new("/var/lib/stoa/secrets");
        assert!(check_key_location(&data.join("master.key"), data, None).is_err());
        assert!(check_key_location(&secrets.join("master.key"), data, Some(secrets)).is_err());
        assert!(check_key_location(Path::new("/etc/stoa/master.key"), data, Some(secrets)).is_ok());
    }

    #[test]
    fn key_location_check_sees_through_dotdot_and_relative_paths() {
        let data = Path::new("/var/lib/stoa/data");
        let sneaky = Path::new("/var/lib/stoa/other/../data/master.key");
        assert!(check_key_location(sneaky, data, None).is_err());
        let dir = std::env::temp_dir().join(format!("stoa-hardening-rel-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("data")).unwrap();
        let rel_data = dir.join("data/../data");
        assert!(check_key_location(&dir.join("data/master.key"), &rel_data, None).is_err());
        assert!(check_key_location(&dir.join("master.key"), &rel_data, None).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn key_location_check_sees_through_symlinks() {
        let dir = std::env::temp_dir().join(format!("stoa-hardening-sym-{}", std::process::id()));
        let data = dir.join("data");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("master.key"), "k").unwrap();
        // A key path outside the data directory that links into it.
        let link = dir.join("link.key");
        std::os::unix::fs::symlink(data.join("master.key"), &link).unwrap();
        assert!(check_key_location(&link, &data, None).is_err());
        // A data directory reached through a symlink.
        let data_link = dir.join("data-link");
        std::os::unix::fs::symlink(&data, &data_link).unwrap();
        assert!(check_key_location(&data.join("master.key"), &data_link, None).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn master_key_debug_output_is_redacted() {
        let key = MasterKey::from_bytes(b"0123456789abcdef0123456789abcdef".to_vec()).unwrap();
        let shown = format!("{key:?}");
        assert!(!shown.contains("0123"), "{shown}");
    }

    #[test]
    fn short_master_keys_are_refused() {
        assert!(MasterKey::from_bytes(vec![1; MIN_MASTER_KEY_BYTES - 1]).is_err());
        assert!(MasterKey::from_bytes(vec![1; MIN_MASTER_KEY_BYTES]).is_ok());
    }

    #[test]
    fn derived_marker_round_trips_and_plain_secrets_are_not_markers() {
        assert_eq!(parse_derived_marker(&derived_marker(7)), Some(7));
        assert_eq!(parse_derived_marker("whsec_abc"), None);
    }
}
