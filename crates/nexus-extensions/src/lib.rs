pub mod host;
pub mod manifest;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ExtensionError {
    #[error("Manifest ekstensi tidak valid: {0}")]
    InvalidManifest(String),
    #[error("Verifikasi integritas ekstensi gagal: {0}")]
    IntegrityMismatch(String),
    #[error("Ekstensi '{0}' belum dipercaya atau masih dinonaktifkan.")]
    UntrustedOrDisabled(String),
    #[error("Izin tidak mencukupi: {0}")]
    MissingPermission(String),
    #[error("Eksekusi ekstensi '{0}' gagal: {1}")]
    ExecutionFailed(String, String),
    #[error("Kesalahan I/O: {0}")]
    Io(#[from] std::io::Error),
}
