# ADR 0002: SQLite Migrations, Windows Job Objects & Pelacakan Perintah Shell

- **Status:** Diterima (Milestone 2)
- **Konteks:** Milestone 2 membutuhkan penyimpanan lokal persisten untuk riwayat perintah, task non-interaktif, workspace, checkpoints, dan snippet, tanpa membajak shell native atau mengklaim pelacakan perintah yang mustahil untuk PTY mentah.
- **Keputusan:**
  1. **SQLite dengan Migrasi Berversi (`crates/nexus-store`):** Menggunakan `rusqlite` (`bundled` native C SQLite3) dengan tabel `schema_migrations`, WAL mode, foreign keys, dan indeks pencarian `FTS5` pada `command_records`.
  2. **Secret Redaction (`crates/nexus-history`):** Semua teks perintah, catatan, snippet, transkrip opsional, dan output task melewati `redact_secrets()` sebelum ditulis ke SQLite atau file log.
  3. **Task Runner dengan Windows Job Objects (`crates/nexus-process`):** Menjalankan proses non-interaktif menggunakan executable + `Vec<String>` argumen (tanpa `cmd /c`) dan mengaitkannya ke Win32 `CreateJobObjectW` (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) sehingga pembatalan/shutdown membersihkan seluruh pohon proses anak.
  4. **Adapter Shell Jujur (`shell_integration.rs`):** Untuk PowerShell/pwsh, NEXUS menyisipkan hook `prompt` opsional yang menulis metadata perintah (`Get-History`, `$LASTEXITCODE`, `$PWD`) ke file `.events.jsonl` sesi; untuk CMD/Bash/WSL, NEXUS hanya mencatat sesi dan transkrip opsional jika diaktifkan pengguna.
