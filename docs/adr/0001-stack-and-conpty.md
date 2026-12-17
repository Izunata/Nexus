# ADR 0001: Stack Desktop Tauri 2 + React + Windows ConPTY

- **Status:** Diterima (Milestone 0)
- **Konteks:** NEXUS membutuhkan antarmuka desktop modern di Windows dengan terminal interaktif nyata (warna ANSI, Unicode, resize, Ctrl+C, dan dukungan program CLI interaktif seperti Python/Git/PowerShell) serta batas keamanan ketat antara UI dan sistem operasi.
- **Keputusan:**
  - Desktop shell: **Tauri 2** dengan backend **Rust**.
  - Frontend: **React + TypeScript + Vite + Tailwind CSS + xterm.js**.
  - PTY Windows: **Windows ConPTY** melalui crate Rust yang mendukung ConPTY (`portable-pty`) dengan manajemen sesi terisolasi di `crates/nexus-terminal`.
- **Konsekuensi:**
  - Membutuhkan toolchain Rust (`rustc`/`cargo`) serta Microsoft C++ Build Tools (MSVC + Windows SDK) pada mesin build Windows.
  - Memberi boundary IPC bertipe antara WebView dan proses sistem, sekaligus mempertahankan performa tinggi dan penggunaan memori rendah.
