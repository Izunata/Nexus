# NEXUS Threat Model & Security Hardening Review (Milestone 7)

Dokumen ini merangkum batas kepercayaan (*trust boundaries*), permukaan serangan, mitigasi yang diimplementasikan di NEXUS, serta batasan arsitektur yang perlu dipahami pengguna.

## 1. Trust Boundaries

1. **WebView (React/Vite) ↔ Host Backend (Tauri/Rust)**
   - **Konfigurasi**: `apps/desktop/src-tauri/tauri.conf.json` memberlakukan Content Security Policy (`default-src 'self'; script-src 'self'; worker-src 'self' blob:; connect-src 'self'`) serta capability minimal `core:default` (`apps/desktop/src-tauri/capabilities/default.json`).
   - **Mitigasi**: WebView tidak memiliki akses filesystem atau shell mentah secara bebas. Akses file dibatasi per root workspace (`crates/nexus-dev/src/files.rs`), sumber log/PCAP yang disetujui (`approved_log_sources`), atau folder internal `%LOCALAPPDATA%\NEXUS`.

2. **Interactive ConPTY Terminal vs Structured Tools**
   - **Batasan Penting (Jujur)**: Ketika pengguna mengetik perintah di dalam sesi shell interaktif (`cmd.exe`, `powershell.exe`, `pwsh.exe`, `bash.exe`, `wsl.exe`), perintah tersebut berjalan langsung di bawah akun pengguna Windows dengan hak akses OS yang dimiliki akun tersebut. Hook/kebijakan NEXUS **tidak dapat menjamin pencegahan penuh** atas perintah yang diketik langsung ke shell mentah.
   - **Mitigasi**:
     - Aplikasi berjalan tanpa hak Administrator secara default (`is_process_elevated` diverifikasi di diagnostik).
     - Rekaman transkrip terminal bersifat opsional (mati secara default) dan tidak mencatat *keystroke* mentah ke database; riwayat menggunakan redaksi rahasia (`crates/nexus-history`).
     - *Task Runner* (`crates/nexus-process`), adapter jaringan (`crates/nexus-network`), dan modul keamanan (`crates/nexus-security`) memakai `Command::new(exe)` dengan array argumen terstruktur (tanpa `cmd /c`) dan terikat ke **Windows Job Object** (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`).

3. **Logs Center (`crates/nexus-logs`) & Network/TShark (`crates/nexus-network`)**
   - Pembacaan file log menggunakan ekor (*tail*) terbatas maksimal 256 KB dan pencarian streaming `BufReader` agar file ratusan MB tidak membebani memori.
   - Akses *Windows Event Log* dibatasi ke mode read-only non-Admin untuk channel `Application` dan `System`.
   - Target `ping`/`nslookup`/`tracert` memblokir karakter kontrol maupun metakarakter shell.
   - `tshark.exe` tidak menginstal driver Npcap secara diam-diam; *live capture* harus dimulai dan dihentikan eksplisit dengan batas durasi (`5–300` detik) dan diawasi Job Object.

4. **Authorized Cybersecurity Lab (`crates/nexus-security`)**
   - **Fail-Closed Scope Gate**: Pengujian pasif maupun aktif wajib memiliki `security_scopes` tersimpan dengan bukti otorisasi/`owned_lab`, *allowlist* target, `exclusions` (yang selalu mengalahkan *allowlist*), jendela waktu, dan batas laju (`1–20/detik`).
   - Tidak ada tombol *bypass scope*, dan tidak ada alat peretasan sandi (*brute force*) maupun modul eksploitasi.
   - Pengujian aktif (`Nmap`, `OWASP ZAP`, `mitmproxy`) wajib mendapat konfirmasi pengguna eksplisit sebelum proses dijalankan dan seluruh aksi dicatat di `security_audit_logs`.

5. **Extension System (`crates/nexus-extensions`)**
   - Ekstensi baru atau ekstensi yang diperbarui selalu disetel `enabled = false`, `trust_state = 'untrusted'`, dan `granted_permissions = []`.
   - Integritas file `entryPoint` diverifikasi via SHA-256 (`sha2`) saat instalasi dan sebelum eksekusi apabila manifest mencantumkan `entrySha256`.
   - Ekstensi berjalan **out-of-process** via protokol JSON-RPC `stdin/stdout` dengan batas waktu 15 detik dan Job Object — **bukan** sandbox OS/WebAssembly. WebView tidak pernah memuat JS jarak jauh dari ekstensi.

6. **AI Assistant (`crates/nexus-ai`)**
   - Kunci API hanya disimpan di **Windows Credential Manager** (`CredWriteW`/`CredReadW`) dan dikirim melalui stdin `curl.exe --config -` sehingga tidak muncul di argumen baris perintah atau database SQLite.
   - Hanya item konteks yang dipilih eksplisit oleh pengguna (maksimal 24 KB total) yang dikirim setelah melewati `redact_secrets`, dengan pratinjau penuh sebelum dikirim.
   - Konteks dibungkus `<untrusted_context>` sebagai perlindungan terhadap *prompt injection*. Saran perintah hanya ditaruh sebagai proposal; pemanggilan 4 tool read-only (`git_status`, `list_network_ports`, `network_ping`, `tail_nexus_log`) mewajibkan konfirmasi pengguna eksplisit.
