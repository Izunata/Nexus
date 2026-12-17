use crate::ExtensionError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Component, Path, PathBuf};

pub const VALID_PERMISSIONS: &[&str] = &[
    "process_execution",
    "workspace_read",
    "network_access",
    "file_read",
    "file_write",
    "secrets_access",
    "security_testing",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionCommandDef {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub accepts_input: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub api_version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub supported_os: Vec<String>,
    pub runtime: String,
    pub entry_point: String,
    #[serde(default)]
    pub entry_sha256: Option<String>,
    #[serde(default)]
    pub commands: Vec<ExtensionCommandDef>,
    #[serde(default)]
    pub permissions: Vec<String>,
}

pub fn compute_file_sha256(path: &Path) -> Result<String, ExtensionError> {
    let bytes = fs::read(path)?;
    let digest = Sha256::digest(&bytes);
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

pub fn sanitize_relative_entry(rel: &str) -> Result<PathBuf, ExtensionError> {
    let trimmed = rel.trim().replace('/', "\\");
    if trimmed.is_empty() {
        return Err(ExtensionError::InvalidManifest(
            "entryPoint wajib diisi.".to_string(),
        ));
    }
    let mut clean = PathBuf::new();
    for comp in Path::new(&trimmed).components() {
        match comp {
            Component::Normal(p) => clean.push(p),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ExtensionError::InvalidManifest(format!(
                    "entryPoint '{rel}' tidak boleh keluar dari direktori ekstensi."
                )));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(ExtensionError::InvalidManifest(
            "entryPoint tidak valid.".to_string(),
        ));
    }
    Ok(clean)
}

pub fn validate_manifest(
    manifest: &ExtensionManifest,
    base_dir: &Path,
) -> Result<(PathBuf, String), ExtensionError> {
    let id = manifest.id.trim();
    if id.len() < 3
        || id.len() > 64
        || !id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-' | '_'))
        || !id.contains('.')
    {
        return Err(ExtensionError::InvalidManifest(
            "ID ekstensi harus huruf kecil ASCII bertanda titik (misal: acme.helper).".to_string(),
        ));
    }

    if manifest.name.trim().is_empty() || manifest.version.trim().is_empty() {
        return Err(ExtensionError::InvalidManifest(
            "Nama dan versi ekstensi wajib diisi.".to_string(),
        ));
    }

    if !matches!(manifest.api_version.trim(), "1" | "1.0") {
        return Err(ExtensionError::InvalidManifest(format!(
            "apiVersion '{}' tidak didukung (hanya API v1 / 1.0).",
            manifest.api_version
        )));
    }

    if !manifest
        .supported_os
        .iter()
        .any(|os| os.trim().eq_ignore_ascii_case("windows"))
    {
        return Err(ExtensionError::InvalidManifest(
            "Manifest harus mencantumkan 'windows' di supportedOs.".to_string(),
        ));
    }

    if !matches!(
        manifest.runtime.trim(),
        "python" | "node" | "powershell" | "native_exe"
    ) {
        return Err(ExtensionError::InvalidManifest(format!(
            "Runtime '{}' tidak valid (pilih python, node, powershell, atau native_exe).",
            manifest.runtime
        )));
    }

    if manifest.commands.is_empty() {
        return Err(ExtensionError::InvalidManifest(
            "Manifest harus mendaftarkan minimal satu perintah di 'commands'.".to_string(),
        ));
    }

    for perm in &manifest.permissions {
        if !VALID_PERMISSIONS.contains(&perm.as_str()) {
            return Err(ExtensionError::InvalidManifest(format!(
                "Izin '{perm}' tidak dikenal oleh kontrak ekstensi NEXUS."
            )));
        }
    }

    let base_canon = fs::canonicalize(base_dir).map_err(|_| {
        ExtensionError::InvalidManifest(format!(
            "Direktori ekstensi tidak ditemukan: {}",
            base_dir.display()
        ))
    })?;
    let rel = sanitize_relative_entry(&manifest.entry_point)?;
    let entry_abs = fs::canonicalize(base_canon.join(rel)).map_err(|_| {
        ExtensionError::InvalidManifest(format!(
            "File entryPoint '{}' tidak ditemukan di direktori ekstensi.",
            manifest.entry_point
        ))
    })?;
    if !entry_abs.starts_with(&base_canon) || !entry_abs.is_file() {
        return Err(ExtensionError::InvalidManifest(
            "File entryPoint berada di luar folder ekstensi atau bukan file reguler.".to_string(),
        ));
    }

    let integrity_status = match manifest.entry_sha256.as_deref().map(str::trim) {
        Some(expected) if !expected.is_empty() => {
            if expected.len() != 64 || !expected.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(ExtensionError::InvalidManifest(
                    "entrySha256 harus berupa 64 karakter hex SHA-256.".to_string(),
                ));
            }
            let actual = compute_file_sha256(&entry_abs)?;
            if !actual.eq_ignore_ascii_case(expected) {
                return Err(ExtensionError::IntegrityMismatch(format!(
                    "Checksum SHA-256 tidak cocok (diharapkan {expected}, aktual {actual})."
                )));
            }
            "verified_sha256".to_string()
        }
        _ => "unverified".to_string(),
    };

    Ok((entry_abs, integrity_status))
}
