pub mod credentials;
pub mod files;
pub mod git;
pub mod runtimes;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum DevError {
    #[error("Akses ditolak: path berada di luar folder workspace aktif ({0})")]
    PathOutsideWorkspace(String),
    #[error("File atau folder tidak ditemukan: {0}")]
    NotFound(String),
    #[error("Input tidak valid: {0}")]
    InvalidInput(String),
    #[error("File terlalu besar untuk editor ({0} bytes, maks {1} bytes)")]
    FileTooLarge(u64, u64),
    #[error("File bukan teks UTF-8 yang valid")]
    NotUtf8Text,
    #[error("Git tidak terpasang di sistem ini")]
    GitMissing,
    #[error("Perintah Git gagal: {0}")]
    GitFailed(String),
    #[error("Gagal mengakses Windows Credential Manager: {0}")]
    CredentialFailed(String),
    #[error("Error IO: {0}")]
    Io(#[from] std::io::Error),
}
