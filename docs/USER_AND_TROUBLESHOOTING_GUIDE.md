# Panduan Pengguna, Rilis & Troubleshooting NEXUS

## 1. Lokasi Data Aplikasi
Semua data lokal NEXUS disimpan di `%LOCALAPPDATA%\NEXUS` (`C:\Users\<USER>\AppData\Local\NEXUS`):
- `nexus.sqlite` — Database SQLite berversi (riwayat perintah teredaksi, workspace, checkpoints, task metadata, SSH profiles, security scopes/findings/audit logs, extensions, AI provider metadata).
- `transcripts/` — Rekaman transkrip terminal opsional (hanya jika `Rekam: ON` diaktifkan).
- `task-outputs/` — Output log dari *Task Runner*.
- `captures/` — File `.pcapng` hasil live capture `tshark.exe` lokal.
- `extensions/` — Salinan ekstensi JSON-RPC lokal yang dipasang pengguna.
- `exports/` — Ekspor laporan sesi, temuan keamanan Markdown, dan hasil filter log.

> **Catatan Kredensial**: Rahasia SSH dan API Key AI **tidak pernah** disimpan di `nexus.sqlite`, melainkan di **Windows Credential Manager** dengan prefiks `NEXUS/ssh/...` dan `NEXUS/ai_provider/...`.

## 2. Pintasan Keyboard Utama
- `Ctrl+Shift+P` — Buka Command Palette (`nexus ...`)
- `Ctrl+Shift+T` — Buka tab terminal baru sesuai profil terpilih
- `Ctrl+Shift+F` — Cari teks di terminal aktif
- `Ctrl+Shift+L` — Buka panel **Logs Center**

## 3. Troubleshooting Umum

### A. Shell `PowerShell 7`, `Git Bash`, atau `WSL` tertulis `Tidak Terpasang` / `Requires Setup`
NEXUS mendeteksi biner nyata pada sistem tanpa path palsu:
- Pastikan biner (`pwsh.exe`, `C:\Program Files\Git\bin\bash.exe`, atau `wsl.exe` + distro terpasang) memang ada, lalu tekan **Pindai Ulang / Refresh** di halaman **Profil Shell**.

### B. `TShark`, `Nmap`, `OWASP ZAP`, atau `mitmproxy` berstatus Tidak Tersedia
- NEXUS tidak pernah menginstal driver (`Npcap`) atau biner pihak ketiga secara diam-diam.
- Anda dapat menginstal secara manual menggunakan perintah `winget`/`scoop` yang ditampilkan di UI, atau mengisi path executable secara langsung pada panel **Security Lab → Tools & Paths**.

### C. Live Capture TShark gagal karena akses interface
- Pastikan driver **Npcap** aktif (`sc.exe query npcap` menunjukkan `RUNNING`) dan akun Windows Anda memiliki izin capture Npcap lokal (saat instalasi Npcap, opsi non-admin restriction dapat membatasi capture ke akun Administrator).

### D. Perintah di `cmd.exe` atau `Git Bash` tidak muncul satu per satu di History Search
- Pelacakan perintah per-baris di dalam terminal interaktif didukung penuh melalui hook PowerShell (`Windows PowerShell` & `PowerShell 7`) serta melalui **Task Runner**. Untuk `cmd.exe`, `Git Bash`, dan `WSL`, NEXUS mencatat metadata sesi dan menyediakan rekaman transkrip opsional (`Rekam: ON`).

### E. Upgrade Database Saat Pembaruan Versi Aplikasi
- Skema database menggunakan migrasi berversi (`schema_migrations` versi `1` hingga `7`) dalam transaksi SQLite sehingga upgrade menjaga seluruh `workspaces`, `app_settings`, riwayat, serta profil tetap utuh.
- Periksa kesehatan database kapan saja lewat menu **Ringkasan & Status → Diagnostik Storage & Keamanan**.
