# Contributing to NEXUS

## Alur Pengembangan Bertahap
1. Bangun dan verifikasi satu *vertical slice* per milestone.
2. Jalankan pemeriksaan sebelum menandai fitur selesai:
   - Frontend: `npm.cmd run build` / TypeScript check
   - Rust: `cargo fmt --check`, `cargo clippy`, `cargo test`
3. Jangan menambahkan tombol *placeholder* atau data sampel palsu di UI produksi.
4. Dokumentasikan batasan nyata setiap fitur di `README.md` atau ADR terkait.
