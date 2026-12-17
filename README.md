# NEXUS — Personal Developer & Authorized Cybersecurity Workstation

**NEXUS** adalah aplikasi desktop *local-first* untuk Windows 10/11 (x64) yang menggabungkan terminal Windows nyata berbasis **ConPTY**, riwayat eksekusi terstruktur di SQLite, *task runner* terkelola, editor kode *offline*, diagnostik jaringan & paket, lab keamanan siber terotorisasi (*scope-gated*), host ekstensi JSON-RPC *out-of-process*, serta asisten AI dengan kontrol konteks dan penyimpanan kredensial aman.

> **Platform:** Windows 10 (1809+) / Windows 11 x64 · **Arsitektur:** Tauri 2 + Rust + React/TypeScript + Vite + SQLite

---

## Fitur Utama

### 1. Terminal Interaktif & Pelacakan Eksekusi
- **Multi-Tab Terminal Nyata:** Menjalankan `cmd.exe`, **Windows PowerShell**, dan (jika terpasang) **PowerShell 7**, **Git Bash**, serta **WSL** melalui **Windows ConPTY** dan `xterm.js`.
- **Hybrid Command System:** Perintah biasa berjalan langsung di shell aktif; perintah `nexus ...` dan `Ctrl+Shift+P` (*Command Palette*) memicu aksi desktop terstruktur.
- **Structured Task Runner:** Menjalankan executable/proses latar dengan array argumen terstruktur (tanpa `cmd /c`), dikawal **Windows Job Objects** (`KILL_ON_JOB_CLOSE`) sehingga pembatalan/penutupan bersih tanpa *orphan process*.
- **History, FTS5 & Checkpoints:** Riwayat perintah tersensor (*secret redaction*), pencarian full-text **SQLite FTS5**, bookmark, catatan, snippet, dan *checkpoints* progres kerja per workspace.
- *Catatan transparansi:* Pelacakan perintah per-baris didukung untuk PowerShell (melalui hook prompt NEXUS) dan Task Runner; shell lain (`cmd.exe`, Git Bash, WSL) dicatat pada level metadata sesi + rekaman transkrip opsional.

### 2. Developer Center
- **File Explorer & Offline Monaco Editor:** Penjelajahan & penyuntingan file yang dibatasi di dalam root workspace terdaftar (anti *path traversal*), dengan worker Monaco Editor terbundel *offline*.
- **Git Workflow:** Status staged/unstaged, diff, commit history, stage/unstage, commit, checkout branch, dan stash via `git.exe`.
- **Environment & SSH Profiles:** Deteksi nyata `Git`, `Python`, `Node.js`, `Rust/Cargo`, `OpenSSH`, `Docker/Podman`, serta profil SSH dengan penyimpanan rahasia di **Windows Credential Manager**.

### 3. Logs Center (`Ctrl+Shift+L`)
- Pembacaan log berukuran besar dengan *bounded tail* (maks. 256 KB dari EOF), *Live Tail* (play/pause), pencarian *streaming* `BufReader`, filter severity, bookmark baris, ekspor, serta pembacaan *Windows Event Log* mode *read-only non-Admin* (`Application` dan `System`).
- Hanya mengakses transkrip/output internal NEXUS, file log workspace yang diizinkan, dan file eksternal yang disetujui eksplisit oleh pengguna.

### 4. Network & TShark Center
- **Win32 IP Helper API:** Daftar adapter lokal (`GetAdaptersAddresses`), tabel port TCP/UDP IPv4 & IPv6 + PID & nama proses (`GetExtendedTcpTable`, `GetExtendedUdpTable`, Toolhelp32).
- **Diagnostik:** `ping.exe`, DNS lookup, dan `tracert.exe` dengan validasi target ketat.
- **TShark / PCAP Opsional:** Deteksi biner `tshark.exe` & status driver `npcap` (tanpa instalasi driver diam-diam), inspeksi `.pcap`/`.pcapng` dengan *display filter* (`-Y`) + *Protocol Hierarchy* (`io,phs`), serta *live capture* Start/Stop eksplisit yang dikawal Job Object.

### 5. Authorized Cybersecurity Lab Workspace
- Ditujukan khusus untuk pengujian defensif, pembelajaran, dan lab lokal/terotorisasi.
- **Fail-Closed Scope Gate:** Memerlukan record scope tersimpan (bukti otorisasi atau deklarasi *owned lab*, *allowlist* target, *exclusions*, jenis tes diizinkan, jendela waktu RFC3339, batas laju `1–20/s`, serta konfirmasi eksplisit sebelum pengujian aktif — tanpa opsi *bypass scope*).
- **Pemeriksaan Pasif Built-in:** Audit HTTP Security Headers (`curl.exe` + penyensoran cookie) dan sertifikat TLS/SSL (`openssl.exe`).
- **Tool Adapters & Emergency Stop:** Adapter terotorisasi untuk `Nmap` (inventori aman `-sn` / `-sT -sV`), `OWASP ZAP Baseline`, dan `mitmproxy` (`127.0.0.1`), dilengkapi tombol **Emergency Stop** serta jejak audit SQLite dan ekspor laporan Markdown.

### 6. Extension System & AI Assistant
- **Extensions Host:** Ekstensi berjalan *out-of-process* via JSON-RPC `stdin/stdout` dengan validasi manifest API v1, verifikasi opsional SHA-256, status *disabled/untrusted* secara default, persetujuan izin eksplisit (`secrets_access` *deny by default*), serta tanpa injeksi JS jarak jauh ke WebView. *(Catatan: out-of-process, bukan OS/Wasm sandbox).*
- **AI Assistant:** Mendukung *OpenAI-compatible*, *Anthropic*, *Google Gemini*, dan *Ollama Lokal*. Kunci API disimpan di **Windows Credential Manager**, konteks yang dikirim hanya cuplikan pilihan pengguna yang sudah disensor (dengan pratinjau penuh sebelum dikirim), serta memisahkan saran perintah dari eksekusi.

---

## Struktur Proyek

```text
nexus/
├── apps/desktop/                 # Frontend React/TS/Tailwind + Host Tauri 2 (src-tauri)
├── crates/
│   ├── nexus-core/               # Domain types, deteksi profil shell & command registry
│   ├── nexus-terminal/           # Windows ConPTY session manager & transcript recorder
│   ├── nexus-store/              # SQLite + migrasi v1–v7 + FTS5 + diagnostik integritas
│   ├── nexus-history/            # Redaksi rahasia & pembersihan ANSI
│   ├── nexus-process/            # Task runner non-interaktif + Windows Job Objects
│   ├── nexus-dev/                # Workspace-confined files, Git, runtimes & Credential Manager
│   ├── nexus-logs/               # Streaming log tail/search, Win Event Viewer & export
│   ├── nexus-network/            # Win32 adapters, ports+PID, diagnostics & TShark adapter
│   ├── nexus-security/           # Scope Gate, HTTP/TLS passive audit, tool adapters & audit
│   ├── nexus-extensions/         # JSON-RPC out-of-process extension host & SHA-256 check
│   └── nexus-ai/                 # AI provider gateway, redaksi konteks & tool allowlist
└── docs/                         # ADR, Threat Model & Panduan Troubleshooting
```

---

## Build dari Source (Windows)

### Prasyarat
- Node.js + npm (gunakan `npm.cmd` jika PowerShell `ExecutionPolicy` memblokir `npm.ps1`)
- Rust (`rustup`, `rustc`, `cargo`)
- Microsoft Visual Studio C++ Build Tools (MSVC + Windows SDK)
- WebView2 Runtime (bawaan Windows 11)

### Menjalankan Verifikasi & Build
```powershell
cd apps\desktop
npm.cmd install
npm.cmd run build

cd ..\..
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

cd apps\desktop
npx.cmd tauri build --bundles nsis
```

---

## Keamanan & Dokumentasi Tambahan
- [Security Policy](SECURITY.md) & [Threat Model](docs/security/THREAT_MODEL.md)
- [Panduan Pengguna & Troubleshooting](docs/USER_AND_TROUBLESHOOTING_GUIDE.md)
- [Architecture Decisions](docs/adr/0001-stack-and-conpty.md)
