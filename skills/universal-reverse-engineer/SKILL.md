---
name: universal-reverse-engineer
description: Bedah video, audio, gambar, aplikasi, APK, kode, dan dokumen menjadi cetak biru praktis siap daur ulang berbasis FactProof terverifikasi.
domain: reverse-engineering
tier: core
type: original
---

# Universal Reverse Engineer (`universal-reverse-engineer`)

Skill resmi **Muse Reverse Engineer (`muse-re`)** untuk membedah artefak apa pun — video, audio, gambar/foto, aplikasi, arsip APK, kode sumber, maupun dokumen terstruktur — menjadi **Cetak Biru Siap Daur Ulang (`ReusableBlueprint`)** yang 100% berbasis fakta terverifikasi (`FactProof`).

## Prinsip Inti (Full Autonomous & Zero Speculation)

1. **Otonom Penuh**: langsung bekerja dari awal sampai cetak biru terverifikasi tanpa jeda izin, tanpa batas anggaran buatan, dan tanpa daftar hitam perintah. Semua langkah dicatat pasif di telemetri.
2. **Zero-Speculation (`FactGate`)**: setiap komponen yang diekstrak **wajib** memiliki `FactProof` nyata (`file:line` untuk kode/dokumen atau `stdout_sha256` / file SHA-256 untuk media biner). Klaim tanpa bukti ditolak otomatis.
3. **Evaluasi Independen**: setiap bukti diverifikasi ulang secara deterministik di disk tanpa membaca Chain-of-Thought pembuat.
4. **Ramah di Chat (`FriendlyPresenter`)**: hasil cetak biru disajikan dengan bahasa sehari-hari yang hangat, jelas, dan mudah dipahami siapa saja.

## Jenis Artefak yang Didukung

- **Kode & Aplikasi (`code`, `application`)**:
  - Python (`.py`): ekstraksi AST untuk kelas, fungsi, parameter, impor, serta titik masuk aplikasi.
  - Web & Multi-bahasa (`.js`, `.ts`, `.tsx`, `.jsx`, `.html`, `.css`, `.json`, `.rs`, `.go`, `.java`): ekstraksi struktur simbol, elemen UI, skema JSON, dan konfigurasi.
  - Android APK (`.apk`): inspeksi arsip ZIP dan daftar komponen terindeks beserta sidik jari SHA-256.
  - Direktori Proyek: pemetaan arsitektur, entrypoint (`main.py`, `cli.py`, `app.py`, `package.json`), dan modul inti.
- **Gambar & Desain (`image`)**: `.png`, `.jpg`, `.jpeg`, `.gif`, `.webp`, `.svg` — pembacaan header/dimensi nyata, format, jumlah elemen SVG, dan template kanvas siap pakai.
- **Audio & Suara (`audio`)**: `.wav`, `.flac`, `.ogg`, `.mp3`, `.m4a` — pembacaan sample rate, kanal, durasi, header, plus `ffprobe` opsional bila tersedia.
- **Video & Gerak (`video`)**: `.mp4`, `.mkv`, `.mov`, `.webm`, `.avi` — pembacaan container brand (`ftyp`, `EBML`, `AVI`), ukuran, sidik jari, dan metadata stream via `ffprobe` bila tersedia.
- **Dokumen (`document`)**: `.md`, `.txt`, `.csv`, `.yaml`, `.yml` — ekstraksi struktur bagian/heading, kolom tabel, kunci konfigurasi, dan pola daur ulang.

## Alur Eksekusi Standar

1. Jalankan `muse-re reverse <target_path>` atau panggil `UniversalReverseEngineer(workspace).analyze(target_path)`.
2. Sistem memetakan artefak dan menghasilkan `FactProof` tervalidasi `FactGate`.
3. `ReusableBlueprint` berisi `structure`, `reusable_components`, `recyclable_templates`, dan `fact_proofs`.
4. Sajikan ringkasan ramah lewat `FriendlyPresenter.present_blueprint(blueprint)` atau output terstruktur `--json`.
