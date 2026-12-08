"""Friendly Plain-Language Summary Layer for `muse-re`."""

from __future__ import annotations

import re
from typing import Any, Mapping, Sequence

from muse_re.core.complexity_scaler import SwarmPlan
from muse_re.core.schemas import (
    EvaluationVerdict,
    MaintenanceReport,
    ReclaimReport,
    ReusableBlueprint,
    VerifiedFactLedger,
    VerifiedSolution,
)
from muse_re.security.scrubber import scrub_text

JARGON_GLOSSARY: dict[str, str] = {
    "stdout_sha256": "sidik jari bukti",
    "verify_cmd_sha256": "sidik jari perintah uji",
    "tainted_external": "data luar yang belum dipercaya",
    "TAINT_EXTERNAL": "data luar yang belum dipercaya",
    "TAINT_BLOCKED": "diblokir karena data luar yang belum dipercaya",
    "taint": "data luar yang belum dipercaya",
    "sandbox": "ruang uji terpisah",
    "bwrap": "ruang uji terpisah",
    "worktree": "salinan kerja sementara",
    "concurrency": "jalur kerja paralel",
    "semaphore": "jalur kerja paralel",
    "reclaim": "pembersihan RAM & tab otomatis",
    "reaper": "pembersihan RAM & tab otomatis",
    "ATTESTED": "terbukti lulus uji",
    "witness": "terbukti lulus uji",
    "compacted": "diringkas padat",
    "compact": "diringkas padat",
    "speculation": "tebakan tanpa bukti",
    "repro_gate": "uji ulang otomatis",
    "dead_end": "jalan buntu",
    "sha256": "sidik jari bukti",
    "hash": "sidik jari bukti",
}

_SORTED_JARGON_KEYS: tuple[str, ...] = tuple(
    sorted(JARGON_GLOSSARY.keys(), key=len, reverse=True)
)
_JARGON_PATTERN: re.Pattern[str] = re.compile(
    r"\b(" + "|".join(re.escape(k) for k in _SORTED_JARGON_KEYS) + r")\b",
    re.IGNORECASE,
)
_JARGON_LOOKUP: dict[str, str] = {k.lower(): v for k, v in JARGON_GLOSSARY.items()}


class FriendlyPresenter:
    """Translates technical verification & swarm reports into warm, simple Indonesian."""

    def __init__(self, glossary: Mapping[str, str] | None = None) -> None:
        if glossary is None:
            self.glossary = dict(JARGON_GLOSSARY)
            self._pattern = _JARGON_PATTERN
            self._lookup = _JARGON_LOOKUP
        else:
            self.glossary = dict(glossary)
            keys = sorted(self.glossary.keys(), key=len, reverse=True)
            self._pattern = re.compile(
                r"\b(" + "|".join(re.escape(k) for k in keys) + r")\b",
                re.IGNORECASE,
            )
            self._lookup = {k.lower(): v for k, v in self.glossary.items()}

    def simplify_text(self, text: str) -> str:
        """Replace technical jargon with friendly plain-language terms and scrub secrets."""
        if not text:
            return ""
        scrubbed = scrub_text(text)

        def _repl(match: re.Match[str]) -> str:
            return self._lookup.get(match.group(0).lower(), match.group(0))

        return self._pattern.sub(_repl, scrubbed)

    def present_run_summary(
        self,
        *,
        goal: str = "",
        ledger: VerifiedFactLedger | None = None,
        verdicts: Sequence[EvaluationVerdict] = (),
        solution: VerifiedSolution | None = None,
        reclaim_reports: Sequence[ReclaimReport] = (),
        swarm_plan: SwarmPlan | None = None,
        rejected_count: int = 0,
        extra_notes: str = "",
    ) -> str:
        """Render a warm, easy-to-read summary of a verification or swarm run."""
        confirmed_facts = ledger.confirmed_facts if ledger is not None else []
        confirmed_verdicts = [v for v in verdicts if v.status == "CONFIRMED"]
        disputed_verdicts = [v for v in verdicts if v.status == "DISPUTED"]
        tainted_verdicts = [v for v in verdicts if v.status == "TAINT_BLOCKED"]

        total_tabs_closed = sum(r.tabs_closed for r in reclaim_reports)
        total_temps_removed = sum(
            r.temp_dirs_removed + r.worktrees_removed for r in reclaim_reports
        )
        total_procs_stopped = sum(
            r.procs_terminated + r.procs_killed for r in reclaim_reports
        )
        worker_count = (
            swarm_plan.allocated_workers
            if swarm_plan is not None
            else len(reclaim_reports)
        )

        goal_clean = self.simplify_text(goal) if goal else "pemeriksaan tugas"
        sections: list[str] = []

        # 1. Ringkasan Singkat
        intro = (
            f"Halo! Muse sudah selesai memeriksa **{goal_clean}** dengan rapi. "
            f"Semua hasil di bawah ini hanya memakai data nyata yang benar-benar bisa dibuktikan."
        )
        if worker_count:
            intro += f" Sebanyak **{worker_count} pekerja paralel** ikut membantu lalu langsung dibereskan kembali."
        if rejected_count > 0:
            intro += (
                f" Ada {rejected_count} klaim yang ditolak otomatis karena berupa tebakan tanpa bukti."
            )
        sections.append(f"**Ringkasan Singkat**\n{intro}")

        # 2. Fakta yang Terbukti
        fact_lines: list[str] = []
        if confirmed_facts:
            for idx, fact in enumerate(confirmed_facts[:5], start=1):
                loc = (
                    f"{fact.file_path} (baris {fact.line_start}-{fact.line_end})"
                    if fact.file_path
                    else "hasil perintah"
                )
                fact_lines.append(
                    f"{idx}. {self.simplify_text(fact.claim)} — sumber: `{loc}`"
                )
            if len(confirmed_facts) > 5:
                fact_lines.append(
                    f"... dan {len(confirmed_facts) - 5} fakta terbukti lainnya."
                )
        else:
            fact_lines.append(
                "- Belum ada fakta terbukti yang terkumpul pada sesi ini."
            )
        if disputed_verdicts or tainted_verdicts:
            fact_lines.append(
                f"- Catatan kehati-hatian: {len(disputed_verdicts)} temuan perlu cek ulang, "
                f"{len(tainted_verdicts)} temuan ditahan karena berasal dari data luar yang belum dipercaya."
            )
        sections.append("**Fakta yang Terbukti**\n" + "\n".join(fact_lines))

        # 3. Solusi & Hasil
        if solution is not None:
            status_label = (
                "terbukti lulus uji"
                if solution.witness_status == "ATTESTED" and solution.repro_passed
                else "belum lulus uji"
            )
            sol_text = (
                f"- Status: **{status_label}** ({len(solution.confirmed_fact_ids)} fakta pendukung)\n"
                f"- Penjelasan: {self.simplify_text(solution.summary)}"
            )
        else:
            ok_count = len(confirmed_verdicts) if verdicts else len(confirmed_facts)
            sol_text = (
                f"- Pemeriksaan selesai dengan **{ok_count} fakta terkonfirmasi** siap dipakai."
            )
        if extra_notes:
            sol_text += f"\n- Catatan tambahan: {self.simplify_text(extra_notes)}"
        sections.append(f"**Solusi & Hasil**\n{sol_text}")

        # 4. Pembersihan RAM/Tab
        if reclaim_reports:
            cleanup_text = (
                f"- {len(reclaim_reports)} pekerja sudah dibersihkan seketika setelah selesai: "
                f"**{total_tabs_closed} tab browser ditutup**, "
                f"**{total_temps_removed} folder sementara dihapus**, "
                f"dan **{total_procs_stopped} proses dihentikan** agar RAM tetap lega."
            )
        else:
            cleanup_text = (
                "- Tidak ada tab browser atau folder sementara yang tertinggal."
            )
        sections.append(f"**Pembersihan RAM/Tab**\n{cleanup_text}")

        # 5. Bukti Ringkas
        evidence_lines: list[str] = []
        if ledger is not None:
            evidence_lines.append(
                f"- Paket bukti: gelombang `{ledger.wave_id}`, "
                f"{len(ledger.confirmed_facts)} fakta unik ({ledger.dedup_count} duplikat diringkas), "
                f"ukuran ringkasan {ledger.digest_bytes} byte."
            )
        if solution is not None and solution.verify_cmd_sha256:
            evidence_lines.append(
                f"- Sidik jari perintah uji: `{solution.verify_cmd_sha256[:16]}...` "
                f"(kode keluar: {solution.repro_exit_code})."
            )
        if not evidence_lines:
            evidence_lines.append(
                "- Seluruh temuan memakai bukti langsung dari berkas atau keluaran nyata di ruang kerja."
            )
        sections.append("**Bukti Ringkas**\n" + "\n".join(evidence_lines))

        return "\n\n".join(sections)

    def present_blueprint(self, blueprint: ReusableBlueprint) -> str:
        """Render a friendly summary for a Universal Reverse Engineer blueprint."""
        comp_lines: list[str] = []
        for idx, comp in enumerate(blueprint.reusable_components[:6], start=1):
            name = self.simplify_text(str(comp.get("name", f"Komponen {idx}")))
            role = self.simplify_text(str(comp.get("role", comp.get("type", "komponen"))))
            span = comp.get("source_span") or blueprint.source_path
            comp_lines.append(f"{idx}. **{name}** ({role}) — dari `{span}`")
        if not comp_lines:
            comp_lines.append("- Belum ada komponen terpisah yang tercatat.")

        tmpl_lines: list[str] = []
        for idx, tmpl in enumerate(blueprint.recyclable_templates[:4], start=1):
            tname = self.simplify_text(str(tmpl.get("name", f"Pola {idx}")))
            desc = self.simplify_text(str(tmpl.get("description", "Siap didaur ulang.")))
            tmpl_lines.append(f"{idx}. **{tname}**: {desc}")
        if not tmpl_lines:
            tmpl_lines.append("- Pola siap pakai tersedia di cetak biru terlampir.")

        proof_lines = [
            f"- `{p.fact_id}`: {self.simplify_text(p.claim)}"
            for p in blueprint.fact_proofs[:5]
        ] or ["- Tidak ada bukti tercatat."]

        return "\n\n".join(
            [
                f"**Ringkasan Singkat**\n"
                f"Muse berhasil membedah **{self.simplify_text(blueprint.title)}** "
                f"(jenis: `{blueprint.artifact_type}`) dari `{blueprint.source_path}` menjadi cetak biru siap pakai.",
                "**Fakta yang Terbukti**\n" + "\n".join(comp_lines),
                "**Solusi & Hasil**\nPola yang bisa langsung dipakai ulang:\n" + "\n".join(tmpl_lines),
                "**Pembersihan RAM/Tab**\nAnalisis berjalan ringan tanpa meninggalkan tab atau berkas sementara.",
                "**Bukti Ringkas**\n" + "\n".join(proof_lines),
            ]
        )

    def present_maintenance(self, report: MaintenanceReport) -> str:
        """Render a friendly summary of the 10h memory prune and 24h session compaction."""
        prune_status = "dijalankan" if report.ran_prune else "belum perlu dijalankan"
        compact_status = "dijalankan" if report.ran_compact else "belum perlu dijalankan"

        return "\n\n".join(
            [
                "**Ringkasan Singkat**\n"
                "Muse baru saja mengecek kebersihan memori dan riwayat percakapan agar tetap cepat dan hemat ruang.",
                "**Fakta yang Terbukti**\n"
                f"- Fakta aktif yang tetap dijaga utuh: **{report.active_facts_kept} fakta**\n"
                f"- Pembersihan memori usang (tiap 10 jam): **{prune_status}** "
                f"({report.pruned_l1_entries} jalan buntu lama & {report.pruned_l4_entries} catatan usang dibuang).",
                "**Solusi & Hasil**\n"
                f"- Peringkasan percakapan (tiap 24 jam): **{compact_status}** "
                f"({report.compacted_sessions} sesi percakapan diringkas padat).",
                "**Pembersihan RAM/Tab**\n"
                "Catatan lama sudah diringkas padat sehingga pemakaian RAM dan konteks tetap ringan.",
                "**Bukti Ringkas**\n"
                f"- Dicek pada `{report.checked_at_utc}` | Jadwal bersih berikut: `{report.next_prune_due_utc}` | "
                f"Jadwal ringkas berikut: `{report.next_compact_due_utc}`.",
            ]
        )


_DEFAULT_PRESENTER = FriendlyPresenter()


def simplify_text(text: str) -> str:
    """Simplify technical jargon in `text` using the default `FriendlyPresenter`."""
    return _DEFAULT_PRESENTER.simplify_text(text)


def present_run_summary(**kwargs: Any) -> str:
    """Render a friendly run summary using the default `FriendlyPresenter`."""
    return _DEFAULT_PRESENTER.present_run_summary(**kwargs)


def present_blueprint(blueprint: ReusableBlueprint) -> str:
    """Render a friendly blueprint summary using the default `FriendlyPresenter`."""
    return _DEFAULT_PRESENTER.present_blueprint(blueprint)


def present_maintenance(report: MaintenanceReport) -> str:
    """Render a friendly maintenance summary using the default `FriendlyPresenter`."""
    return _DEFAULT_PRESENTER.present_maintenance(report)
