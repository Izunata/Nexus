# Security Policy & Boundaries — NEXUS

## Prinsip Keamanan
1. **Least Privilege:** NEXUS tidak dijalankan sebagai Administrator secara default.
2. **Minimal Capabilities:** Window Tauri hanya diberi izin minimal (`core:default` / window lifecycle) dan tidak mengekspos API eksekusi proses bebas ke WebView.
3. **No Silent Elevation or Installs:** NEXUS tidak menginstall driver (mis. Npcap), menaikkan hak akses, atau menjalankan biner unduhan secara diam-diam.
4. **Authorized Security Testing Only (Milestone 5+):** Modul keamanan dirancang khusus untuk pembelajaran sah, penilaian defensif, dan lingkungan lab milik sendiri dengan catatan ruang lingkup eksplisit.
5. **No Secret Leakage:** Tidak menyimpan password/token/kredensial ke SQLite, log aplikasi, maupun konteks AI.

## Batasan Kejujuran Teknis
Sesi terminal interaktif ConPTY menjalankan shell nyata (`cmd.exe`, `powershell.exe`, dll.) dengan hak akses akun Windows pengguna. Perintah yang diketik pengguna langsung di dalam shell dapat melakukan apa saja yang diizinkan oleh sistem operasi untuk akun tersebut.
