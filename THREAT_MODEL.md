# Threat Model — NEXUS (Milestone 0 & 1)

## Aset yang Dilindungi
- Integritas proses & filesystem akun Windows pengguna
- Kredensial & rahasia pengguna di lingkungan lokal
- Ketersediaan sistem (mencegah kebocoran memori dari output terminal atau *orphan child processes*)

## Ancaman Utama & Mitigasi (Milestone 0–1)
1. **Penyalahgunaan WebView / XSS ke Eksekusi OS**
   - *Mitigasi:* Tidak mengaktifkan plugin shell/fs bebas di Tauri capabilities; IPC hanya menerima ID sesi UUID dan payload tervalidasi; tidak ada remote script di WebView.
2. **Memory Exhaustion dari Output Terminal Masif**
   - *Mitigasi:* Reader PTY membaca dalam potongan buffer tetap (`4096`–`8192` byte) dan membatasi scrollback `xterm.js` di frontend.
3. **Orphan Processes saat Tab atau App Ditutup**
   - *Mitigasi:* Setiap sesi PTY melacak handle child process dan memanggil terminasi + cleanup eksplisit saat tab ditutup maupun event shutdown aplikasi.
4. **Profile Executable Spoofing / Path Tidak Valid**
   - *Mitigasi:* Deteksi profil memeriksa lokasi standar Windows (`System32`, lokasi install Git, dll.) dan memverifikasi file biner ada sebelum diluncurkan, dengan error jelas bila hilang.
