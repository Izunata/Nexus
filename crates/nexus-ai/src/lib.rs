pub mod prompts;
pub mod provider;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum AiError {
    #[error("AI Assistant saat ini dinonaktifkan oleh pengguna.")]
    DisabledByUser,
    #[error("Konfigurasi AI provider tidak valid: {0}")]
    InvalidConfig(String),
    #[error("Kunci API belum disimpan untuk provider '{0}'. Tambahkan kunci di pengaturan Credential Manager.")]
    MissingApiKey(String),
    #[error("Gagal menghubungi AI provider '{0}': {1}")]
    RequestFailed(String, String),
    #[error("Respons AI tidak dapat diproses: {0}")]
    ParseFailed(String),
    #[error("Kesalahan I/O: {0}")]
    Io(#[from] std::io::Error),
}
