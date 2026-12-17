pub mod adapters;
pub mod passive;
pub mod scope;
pub mod tools;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum SecurityError {
    #[error("Scope keamanan tidak valid: {0}")]
    InvalidScope(String),
    #[error("Aksi ditolak oleh Scope Gate: {0}")]
    ScopeDenied(String),
    #[error("Konfirmasi pengguna eksplisit diperlukan sebelum menjalankan pengujian aktif.")]
    ConfirmationRequired,
    #[error("Tool '{0}' tidak tersedia atau belum terpasang: {1}")]
    ToolUnavailable(String, String),
    #[error("Input target atau parameter tidak valid: {0}")]
    InvalidInput(String),
    #[error("Run keamanan '{0}' tidak ditemukan atau sudah selesai.")]
    RunNotFound(String),
    #[error("Gagal menjalankan '{0}': {1}")]
    ExecutionFailed(String, String),
    #[error("Kesalahan I/O: {0}")]
    Io(#[from] std::io::Error),
}
