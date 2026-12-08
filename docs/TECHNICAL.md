# Muse Reverse Engineer (`muse-re`)

**Mesin Reverse Engineering & Swarm Otonom Penuh Berbasis Fakta Terverifikasi** — tanpa jeda izin buatan, tanpa batas anggaran `$0`, tanpa tebakan (*zero speculation*), dan selalu menyajikan hasil dengan bahasa yang ramah serta mudah dipahami siapa saja.

Dibangun 100% menggunakan **stdlib Python >= 3.10** (nol dependensi eksternal).

---

## Ringkasan Cepat (Truth Layer)

- **Skill Tersedia:** **250** entri di `config/skills_registry.json` (**13** skill lokal di `skills/`, termasuk `universal-reverse-engineer` dan seluruh skill hasil migrasi `musechiper` dengan **0 autonomy blockers**).
- **Skala Swarm Elastis:** `1..100` pekerja paralel (rekomendasi **60** pekerja, batas keras **100** pekerja, gelombang maksimal `25`, batas proses serentak `24`, batas ringkasan bukti `8192` byte).
- **Perawatan Memori Otomatis:** pemangkasan memori usang tiap **10** jam (menjaga fakta aktif tetap utuh) & peringkasan seluruh sesi percakapan tiap **24** jam.
- **Mode Otonom Penuh:** `full_autonomous: true` — bebas `$0 spend cap`, bebas jeda persetujuan A5, dan bebas `command denylist` (semua aksi dicatat pasif di telemetri).

---

## Fitur Unggulan

1. **Otonomi Penuh dengan Telemetri Pasif (`config/autonomy.yaml`)**
   - Bekerja langsung dari awal hingga terverifikasi tanpa berhenti meminta izin manusia.
   - `HookBridge` (`on_session_start`, `on_pre_invocation`, `on_pre_tool_use`, `on_post_tool_use`, `on_stop`) selalu non-blocking (`allowed=True`) dan mencatat telemetri operasional secara pasif.

2. **Zero-Speculation `FactGate` & Evaluasi Independen**
   - Setiap klaim wajib ditopang `FactProof` nyata (`file:line` di workspace atau perintah + exit code + `stdout_sha256`).
   - Klaim tanpa bukti ditolak otomatis sebagai `SpeculationRejected` dan dicatat ke L1 `dead_ends.jsonl`.
   - `IndependentEvaluator` memverifikasi ulang seluruh bukti di disk tanpa membaca Chain-of-Thought pembuat (*CoT-blind*).

3. **Deep Predictive Path Planner + Auto-Pivot**
   - Menilai rute kandidat berdasarkan `Speed x Verification Strength` sebelum eksekusi.
   - Otomatis berpindah rute (*Auto-Pivot*) jika sebuah strategi gagal **3** kali, serta menghindari rute buntu yang tercatat di L1.

4. **Elastic Swarm (1–100 Pekerja) & Immediate Resource Reaper**
   - `ComplexityScaler` menghitung kompleksitas tugas `0..100` dan mengalokasikan pekerja secara elastis (`auto` 1..100 atau angka kustom `1..100`).
   - `ResourceReaper` menutup tab browser, menghentikan subproses, menghapus folder sementara, dan memanggil `gc.collect()` **seketika** begitu tiap pekerja selesai (tidak menunggu pekerja lambat).

5. **Universal Reverse Engineer (`universal-reverse-engineer`)**
   - Membedah **video** (`.mp4`, `.mkv`, `.mov`, `.webm`, `.avi`), **audio** (`.wav`, `.flac`, `.ogg`, `.mp3`, `.m4a`), **gambar** (`.png`, `.jpg`, `.gif`, `.webp`, `.svg`), **aplikasi & kode** (`.py`, `.js`, `.ts`, `.apk`, direktori proyek), serta **dokumen** (`.md`, `.csv`, `.yaml`) menjadi `ReusableBlueprint` berbasis `FactProof`.

6. **Memori L1–L4 & Perawatan Mandiri (10h / 24h)**
   - **L1** (`dead_ends.jsonl`, JSON state <= 16 KB), **L2** (append-only JSONL + SQLite FTS5 BM25), **L3** (peta struktural <= 120 baris + diff baseline), **L4** (`facts`/`rules`/`sim` terkurasi + Sticky Taint Guard).
   - `run_due_maintenance` memangkas catatan tidak relevan tiap **10** jam (menjaga fakta aktif) dan meringkas seluruh sesi percakapan tiap **24** jam.

7. **Penyajian Ramah di Chat (`FriendlyPresenter`)**
   - Menerjemahkan istilah teknis menjadi bahasa sehari-hari yang hangat dan rapi dengan 5 bagian jelas: *Ringkasan Singkat*, *Fakta yang Terbukti*, *Solusi & Hasil*, *Pembersihan RAM/Tab*, dan *Bukti Ringkas*.

---

## Quickstart

Pastikan berada di direktori `Muse Reverse Engineer` dengan Python `>= 3.10`:

```bash
# 1. [Opsional] Re-migrasi & sanitasi skill dari repo `musechiper` lokal
#    (tidak wajib dijalankan: 13 skill lokal & 250 entri katalog `config/skills_registry.json` sudah tersedia langsung di repo ini)
python3 scripts/migrate_skills.py

# 2. Jalankan analisis penuh pada ruang kerja saat ini
python3 -m muse_re.cli run "Audit struktur dan verifikasi kode" --workspace . --workers auto

# 3. Bedah berkas/aplikasi/media menjadi cetak biru siap daur ulang
python3 -m muse_re.cli reverse muse_re/cli.py

# 4. Cari skill dengan HybridRouter (BM25 + alias dwibahasa ID/EN)
python3 -m muse_re.cli skills "bedah video mp4 dan apk menjadi cetak biru"
```

Atau pasang ke agen pilihan Anda (`antigravity`, `claude`, `cursor`, `codex`, `opencode`, `generic`):

```bash
python3 scripts/install.py --platform antigravity --dry-run
python3 scripts/install.py --platform antigravity --yes
```

---

## Cara Pakai CLI (`muse-re`)

Setiap subperintah mendukung flag `--json` untuk integrasi mesin serta output ramah `FriendlyPresenter` secara bawaan:

- `run` — `python3 -m muse_re.cli run "<goal>" [--workers auto|N] [--adapter mock|local|antigravity|api]`
  Menjalankan siklus penuh: Hook sesi → Swarm → FactGate → Reducer → Evaluator → ReproGate → WitnessTracker → Ringkasan Ramah.
- `swarm` — `python3 -m muse_re.cli swarm "<goal>" --workers 60 --adapter mock`
  Menjalankan orkestrator swarm paralel elastis (`1..100` pekerja).
- `reverse` — `python3 -m muse_re.cli reverse <target_path>`
  Menjalankan `UniversalReverseEngineer` untuk menghasilkan cetak biru praktis berbasis bukti.
- `plan` — `python3 -m muse_re.cli plan "<goal>"`
  Menjalankan `PredictivePlanner` + `ComplexityScaler` + rekomendasi skill dari `HybridRouter`.
- `verify` — `python3 -m muse_re.cli verify <workspace> [--cmd ...]`
  Memeriksa ulang seluruh `FactProof` di L2 dan status `WitnessTracker` (`ATTESTED` / `STALE` / `FAILED`).
- `facts` — `python3 -m muse_re.cli facts [--query "<kata kunci>"]`
  Menampilkan fakta terverifikasi dari memori L2 dan L4.
- `maintain` — `python3 -m muse_re.cli maintain --once` (atau `--daemon`)
  Menjalankan perampingan memori 10 jam & peringkasan sesi chat 24 jam.
- `skills` — `python3 -m muse_re.cli skills "<query>"`
  Mencari skill relevan lewat `HybridRouter`.
- `status` — `python3 -m muse_re.cli status`
  Menampilkan status otonomi, witness, taint, memori, dan telemetri.
- `stop` — `python3 -m muse_re.cli stop [--clear]`
  Menulis atau menghapus penanda henti aman `.muse-cipher/STOP`.

---

## Arsitektur Singkat

```text
muse_re/
├── core/        # schemas, config_loader, predictive_planner, complexity_scaler
├── engine/      # fact_gate, reducer, evaluator, solution_pipeline, universal_re, friendly_presenter
├── memory/      # l1_state, l2_ledger (FTS5), l3_index, l4_curated, maintenance (10h/24h)
├── security/    # taint_guard, scrubber, repro_gate (bwrap/clean-copy), telemetry_audit
├── swarm/       # supervisor, pool, reaper, adapters (mock, local, antigravity, provider_api)
├── router/      # autonomy_sanitizer, hybrid_router (BM25 + alias ID/EN)
├── hooks/       # witness (ATTESTED/STALE/FAILED), hook_bridge
└── cli.py       # entrypoint `muse-re`
```

---

## Hasil Benchmark Swarm (Adapter Mock)

Diukur langsung dengan `scripts/benchmark_swarm.py` pada mesin ini:

| Pekerja | Waktu (`wall_time_s`) | Throughput | Tab Browser Ditutup | Folder Sisa | Ukuran Digest | RSS Delta |
|---:|---:|---:|---:|---:|---:|---:|
| **60** | `0.2184 s` | `274.73 /s` | `60 / 60` (100%) | `0` | `8086 B` (<= 8192 B) | `+444 KB` |
| **100** | `0.3744 s` | `267.09 /s` | `100 / 100` (100%) | `0` | `8087 B` (<= 8192 B) | `+552 KB` |

---

## Truth Layer & Verifikasi

```bash
# Bangun & cek Truth Layer (facts.json)
python3 scripts/gen_facts.py
python3 scripts/gen_facts.py --check

# Cek konsistensi antara facts.json, config/*.yaml, skills_registry.json, dan docs/TECHNICAL.md
python3 scripts/drift_check.py

# Jalankan seluruh suite pengujian otomatis (10 berkas test)
python3 -m unittest discover -s tests -v
```
