# Architecture — NEXUS

## 1. Gambaran Umum
NEXUS menggunakan arsitektur desktop **Tauri 2**:
- **Frontend (`apps/desktop/src`)**: React + TypeScript + Vite + Tailwind CSS + `xterm.js`. Bertugas hanya untuk UI, state tampilan, dan komunikasi IPC bertipe.
- **Tauri Host (`apps/desktop/src-tauri`)**: Mengelola window lifecycle, capabilities minimal, command registry IPC, serta event streaming output PTY ke frontend.
- **Core & PTY Crates (`crates/nexus-core`, `crates/nexus-terminal`)**:
  - `nexus-core`: Deteksi profil shell Windows yang tersedia secara nyata (tanpa path statis buta), tipe pesan IPC tervalidasi, dan aturan keamanan dasar.
  - `nexus-terminal`: Sesi terminal interaktif nyata memakai **Windows ConPTY**, streaming output via thread pembaca non-blocking berkapasitas terbatas, dukungan resize kolom/baris, sinyal `Ctrl+C` / terminasi pohon proses yang aman saat tab atau aplikasi ditutup.

## 2. Batas Keamanan Antar Lapisan
- Frontend **tidak memiliki** akses shell atau filesystem bebas (`shell`/`fs` plugin terbuka tidak diaktifkan untuk WebView).
- Semua pemanggilan backend melalui command Tauri bertipe (`detect_shell_profiles`, `create_terminal_session`, `write_terminal_input`, `resize_terminal_session`, `send_terminal_interrupt`, `close_terminal_session`).
- Input terminal mentah dikirim langsung ke PTY shell yang dipilih; NEXUS tidak berpura-pura menyadap atau memvalidasi setiap keystroke di dalam shell interaktif.
