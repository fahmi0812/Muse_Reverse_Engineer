# MEMORY.md — Ingatan Aktif Otonomus Limitless × Muse Reverse Engineer

Ingatan aktif ini menjaga agar **Otonomus Limitless** dan **Muse Reverse Engineer** selalu fokus pada **GOALS**, mengingat jalur tercepat yang sudah terbukti berhasil, menghindari jalan buntu, dan menjaga ruang ingatan tetap ramping.

---

## 1. Aturan Pengelolaan Ingatan (`GOALS` + 4 Peran)
1. **Pisahkan Fakta dari Asumsi Mentah:** Hanya temuan yang lolos verifikasi siklus **Thinking → Search → Build → Review** dan memiliki bukti nyata yang disimpan sebagai fakta permanen.
2. **Catat Jalur Tercepat yang Berhasil:** Simpan pola perintah, alur kerja, atau kombinasi skill yang terbukti paling cepat menyelesaikan tujuan agar bisa langsung dipakai ulang.
3. **Catat Jalan Buntu (*Dead Ends*):** Setiap strategi yang gagal dicatat agar **Thinking** tidak mengulang kesalahan yang sama saat melakukan *Auto-Pivot*.
4. **Dukung Pembersihan Otomatis:**
   - **Perampingan Memori tiap 10 jam:** Otomatis membuang catatan usang, duplikat, atau tidak relevan sambil tetap menjaga fakta penting dan tujuan aktif tetap utuh.
   - **Peringkasan Sesi Obrolan tiap 24 jam:** Otomatis merangkum seluruh percakapan menjadi intisari padat berbasis fakta agar konteks tetap ringan dan tajam.

---

## 2. Fokus Tujuan Aktif (`GOALS`)
- **Misi Utama:** Menyelesaikan target pengguna secepat mungkin sebagai Orchestrator paralel berbasis fakta nyata (`Thinking → Search → Build → Review`).
- **Standar Output:** Ramah, sederhana, jujur, dan ringkas di chat; terverifikasi penuh di balik layar.

## 3. Fakta Terverifikasi (*Verified Facts*)
- Agen aktif: **Otonomus Limitless** terintegrasi dengan **Muse Reverse Engineer** (`skills/`: 13 skill lokal + `config/skills_registry.json`: 250 entri rujukan).
- Skala orkestrator paralel elastis: adaptif hingga 60–100 subagent dengan penutupan tab & pembersihan RAM otomatis setelah tiap subagent selesai.
- Jadwal perawatan otomatis: perampingan memori setiap **10 jam** dan peringkasan sesi obrolan setiap **24 jam**.

## 4. Jalur Tercepat yang Terbukti (*Winning Fast Paths*)
- Gunakan **HybridRouter** untuk memetakan kebutuhan ke katalog 250 rujukan & 13 skill lokal sebelum menulis ulang dari nol.
- Pecah audit/riset/eksekusi menjadi batch subagent paralel dengan target spesifik, lalu gabungkan hanya hasil yang lolos **Review** independen.

## 5. Daftar Jalan Buntu (*Dead Ends — Jangan Diulang*)
- Mengajukan klaim tanpa bukti verifikasi nyata (`FactProof`) → ditolak otomatis.
- Membiarkan tab browser atau subproses subagent tetap terbuka setelah selesai → wajib langsung dibersihkan untuk menjaga RAM.

## 6. Log Perawatan Terjadwal (`10h Prune` / `24h Compact`)
- Siklus pemangkasan memori: setiap **10 jam** (`memory_prune_interval_hours: 10`).
- Siklus ringkasan sesi obrolan: setiap **24 jam** (`session_compact_interval_hours: 24`).
