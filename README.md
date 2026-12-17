# NEXUS — Personal Developer & Cybersecurity Workstation

NEXUS adalah aplikasi desktop *local-first* untuk Windows yang menyatukan terminal interaktif berbasis **Windows ConPTY** (`xterm.js`), manajemen workspace, pencatatan riwayat eksekusi di SQLite, *task runner* terstruktur, *checkpoint* progres kerja, alat pengembang (File Explorer, Monaco Editor offline, Git, deteksi runtime, profil SSH), Logs Center, Network/TShark Center, Authorized Security Lab Workspace, serta Extensions & AI Assistant.

> **Status Saat Ini:** Milestone 0–7 selesai (siap rilis dengan hard-coded scope gate, migrasi SQLite v7, threat model & panduan troubleshooting).

## Struktur Monorepo
- `apps/desktop/` — Aplikasi desktop Tauri 2 (`src/` React + TypeScript + Vite + xterm.js + Monaco Editor, `src-tauri/` Rust host)
- `crates/nexus-core/` — Model domain, deteksi profil shell nyata, dan command registry `nexus ...`
- `crates/nexus-terminal/` — Manajemen sesi terminal berbasis Windows ConPTY + rekaman transkrip opsional
- `crates/nexus-store/` — Lapisan SQLite dengan migrasi berversi (v1–v7), FTS5 search + backfill, workspace, sessions, tasks, checkpoints, snippets, SSH profiles, log/security metadata, ekstensi & AI provider metadata, serta diagnostik integritas
- `crates/nexus-history/` — Penyensoran rahasia (*secret redaction*) dan pembersihan kode ANSI
- `crates/nexus-process/` — *Task runner* non-interaktif dengan array argumen terstruktur & Windows Job Objects
- `crates/nexus-dev/` — File explorer aman (terbatas di root workspace), integrasi Git CLI, deteksi runtime, dan Windows Credential Manager
- `crates/nexus-logs/` — Pembaca log streaming (bounded tail, poll append, search), Windows Event Log read-only (`Application`/`System`), bookmark & ekspor
- `crates/nexus-network/` — Win32 adapter & IP/port+PID enumerator (`iphlpapi.dll` + Toolhelp32), Ping/DNS/Traceroute, dan inspeksi PCAP/live capture TShark opsional
- `crates/nexus-security/` — Scope Gate fail-closed, inspeksi pasif (HTTP headers & TLS cert), adapter Nmap/ZAP/mitmproxy terotorisasi, Emergency Stop, Findings & Markdown report generator
- `crates/nexus-extensions/` — Host ekstensi out-of-process JSON-RPC (`stdin/stdout`), validasi manifest API v1, integritas SHA-256, dan kontrak izin eksplisit
- `crates/nexus-ai/` — Abstraksi provider AI (OpenAI-compatible, Anthropic, Gemini, Ollama lokal), redaksi rahasia + pratinjau konteks terpilih, serta pemisahan proposal perintah & tool terotorisasi
- `docs/` — ADR ([0001](docs/adr/0001-stack-and-conpty.md), [0002](docs/adr/0002-sqlite-and-shell-tracking.md)), [Threat Model](docs/security/THREAT_MODEL.md), dan [Panduan Pengguna & Troubleshooting](docs/USER_AND_TROUBLESHOOTING_GUIDE.md)

## Prasyarat Build (Windows 10 1809+ / Windows 11 x64)
- Node.js & npm (`npm.cmd` jika PowerShell ExecutionPolicy memblokir `npm.ps1`)
- Rust (`rustup`, `rustc`, `cargo`)
- Microsoft Visual Studio C++ Build Tools (MSVC + Windows SDK)
- WebView2 Runtime (bawaan Windows 11)
- Opsional: Wireshark (`tshark.exe`) + Npcap, Nmap, OWASP ZAP, dan mitmproxy (tidak diinstal diam-diam); Python/Node.js untuk menjalankan ekstensi JSON-RPC

## Catatan Arsitektur & Batasan Terdokumentasi
- Pelacakan perintah per-baris di dalam terminal interaktif didukung penuh untuk **Windows PowerShell / PowerShell 7** (melalui hook prompt NEXUS) dan **Task Runner**. Untuk `cmd.exe`, `Git Bash`, dan `WSL`, NEXUS secara eksplisit mencatat metadata sesi serta transkrip opsional.
- Lihat [THREAT_MODEL.md](docs/security/THREAT_MODEL.md) untuk rincian batas kepercayaan WebView/ConPTY/Extensions/AI serta [USER_AND_TROUBLESHOOTING_GUIDE.md](docs/USER_AND_TROUBLESHOOTING_GUIDE.md) untuk lokasi penyimpanan dan pemecahan masalah.
