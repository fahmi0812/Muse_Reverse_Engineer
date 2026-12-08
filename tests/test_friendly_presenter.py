"""Tests for Friendly Plain-Language Summary Layer (`FriendlyPresenter`)."""

from __future__ import annotations

import datetime
import unittest

from muse_re.core.complexity_scaler import SwarmPlan
from muse_re.core.schemas import (
    EvaluationVerdict,
    FactProof,
    MaintenanceReport,
    ReclaimReport,
    ReusableBlueprint,
    VerifiedFactLedger,
    VerifiedSolution,
)
from muse_re.engine.friendly_presenter import FriendlyPresenter


class TestFriendlyPresenter(unittest.TestCase):
    def setUp(self) -> None:
        self.presenter = FriendlyPresenter()

    def test_simplifies_technical_jargon_and_scrubs_secrets(self) -> None:
        raw = (
            "Verifikasi stdout_sha256 di sandbox bwrap selesai, status witness ATTESTED, "
            "taint clean, sk-secret1234567890abcd tidak boleh bocor."
        )
        out = self.presenter.simplify_text(raw)
        self.assertIn("sidik jari bukti", out)
        self.assertIn("ruang uji terpisah", out)
        self.assertIn("terbukti lulus uji", out)
        self.assertNotIn("stdout_sha256", out)
        self.assertNotIn("bwrap", out)
        self.assertNotIn("sk-secret1234567890abcd", out)

    def test_present_run_summary_has_warm_structured_indonesian_sections(self) -> None:
        proof = FactProof(
            fact_id="f-1",
            claim="Fungsi utama sudah diperiksa di sandbox",
            file_path="app.py",
            line_start=1,
            line_end=10,
            stdout_sha256="a" * 64,
            worker_id="w-1",
        )
        ledger = VerifiedFactLedger(
            wave_id="1",
            confirmed_facts=[proof],
            dedup_count=2,
            digest_text="ok",
            digest_bytes=2,
        )
        verdict = EvaluationVerdict(fact_id="f-1", status="CONFIRMED", reason="ok")
        sol = VerifiedSolution(
            solution_id="sol-1",
            summary="Perbaikan berhasil diverifikasi di sandbox",
            confirmed_fact_ids=["f-1"],
            repro_passed=True,
            repro_exit_code=0,
            verify_cmd_sha256="b" * 64,
            witness_status="ATTESTED",
        )
        reclaim = ReclaimReport(
            worker_id="w-1",
            tabs_closed=2,
            temp_dirs_removed=1,
            procs_terminated=1,
        )
        splan = SwarmPlan(
            complexity_score=25,
            requested_workers="auto",
            allocated_workers=8,
            wave_size=25,
            max_concurrent_procs=8,
            waves=1,
            mode="auto",
            rationale="ok",
        )

        text = self.presenter.present_run_summary(
            goal="memeriksa aplikasi",
            ledger=ledger,
            verdicts=[verdict],
            solution=sol,
            reclaim_reports=[reclaim],
            swarm_plan=splan,
            rejected_count=1,
        )
        for heading in (
            "**Ringkasan Singkat**",
            "**Fakta yang Terbukti**",
            "**Solusi & Hasil**",
            "**Pembersihan RAM/Tab**",
            "**Bukti Ringkas**",
        ):
            self.assertIn(heading, text)
        self.assertIn("Halo!", text)
        self.assertIn("8 pekerja paralel", text)
        self.assertIn("2 tab browser ditutup", text)
        self.assertIn("tebakan tanpa bukti", text)

    def test_present_blueprint_and_maintenance(self) -> None:
        bp = ReusableBlueprint(
            blueprint_id="bp-1",
            artifact_type="image",
            source_path="logo.png",
            title="Cetak Biru Gambar: logo.png",
            reusable_components=[{"name": "Aset Visual", "role": "gambar PNG", "source_span": "logo.png:1-1"}],
            recyclable_templates=[{"name": "Template Kanvas", "description": "Siap pakai ulang."}],
            fact_proofs=[FactProof(fact_id="re-1", claim="Gambar PNG 64x64")],
        )
        bp_text = self.presenter.present_blueprint(bp)
        self.assertIn("cetak biru siap pakai", bp_text)
        self.assertIn("Aset Visual", bp_text)

        now = datetime.datetime(2026, 12, 8, 12, 0, tzinfo=datetime.timezone.utc)
        m_rep = MaintenanceReport(
            ran_prune=True,
            ran_compact=True,
            pruned_l1_entries=3,
            pruned_l4_entries=2,
            compacted_sessions=4,
            active_facts_kept=5,
            checked_at_utc=now.isoformat().replace("+00:00", "Z"),
            next_prune_due_utc="2026-12-08T22:00:00Z",
            next_compact_due_utc="2026-12-09T12:00:00Z",
        )
        m_text = self.presenter.present_maintenance(m_rep)
        self.assertIn("5 fakta", m_text)
        self.assertIn("4 sesi percakapan diringkas padat", m_text)


if __name__ == "__main__":
    unittest.main()
