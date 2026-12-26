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

/// Refuse a master key file inside the data or secrets directory. Paths are
/// compared as absolute paths, so a relative configuration cannot slip past.
pub fn check_key_location(
    key: &Path,
    data_dir: &Path,
    secrets_dir: Option<&Path>,
) -> anyhow::Result<()> {
    let abs = |p: &Path| std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    let key = abs(key);
    let mut dirs: Vec<PathBuf> = vec![abs(data_dir)];
    dirs.extend(secrets_dir.map(abs));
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
