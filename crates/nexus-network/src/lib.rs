pub mod adapters;
pub mod diagnostics;
pub mod ports;
pub mod tshark;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum NetworkError {
    #[error("Target jaringan tidak valid: {0}")]
    InvalidTarget(String),
    #[error("Perintah '{0}' gagal dijalankan: {1}")]
    CommandFailed(String, String),
    #[error("TShark tidak tersedia: {0}")]
    TSharkUnavailable(String),
    #[error("Parameter TShark tidak valid: {0}")]
    InvalidFilter(String),
    #[error("Capture dengan ID '{0}' tidak ditemukan atau sudah berhenti")]
    CaptureNotFound(String),
    #[error("Gagal memanggil Windows IP Helper API: {0}")]
    Win32(String),
    #[error("Kesalahan I/O: {0}")]
    Io(#[from] std::io::Error),
}
