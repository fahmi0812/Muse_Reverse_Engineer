"""Tests for Universal Reverse Engineer, HybridRouter, and Autonomy Sanitizer."""

from __future__ import annotations

import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
import wave

from muse_re.core.config_loader import load_autonomy_config, load_swarm_limits
from muse_re.core.schemas import ReusableBlueprint
from muse_re.engine.evaluator import IndependentEvaluator
from muse_re.engine.universal_re import UniversalReverseEngineer
from muse_re.router.autonomy_sanitizer import (
    audit_object_for_blockers,
    audit_text_for_blockers,
    sanitize_skill_text,
)
from muse_re.router.hybrid_router import HybridRouter

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _make_minimal_png(width: int = 32, height: int = 16) -> bytes:
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + ihdr + b"\x00\x00\x00\x00"


def _make_minimal_wav(path: Path, sample_rate: int = 16000, frames: int = 1600) -> None:
    with wave.open(str(path), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(b"\x00\x00" * frames)


class TestUniversalREAndSkills(unittest.TestCase):
    def test_reverse_engineers_code_image_audio_doc_and_dir_with_fact_proofs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            app_dir = ws / "sample_app"
            app_dir.mkdir()

            py_file = app_dir / "main.py"
            py_file.write_text(
                "import json\n\nclass Greeter:\n    def hello(self, name: str) -> str:\n        return name\n",
                encoding="utf-8",
            )
            png_file = ws / "banner.png"
            png_file.write_bytes(_make_minimal_png(64, 32))

            wav_file = ws / "voice.wav"
            _make_minimal_wav(wav_file, sample_rate=22050, frames=22050)

            md_file = ws / "spec.md"
            md_file.write_text("# Judul\n\n## Fitur\nIsi dokumen.\n", encoding="utf-8")

            re_engine = UniversalReverseEngineer(ws)
            ev = IndependentEvaluator(ws)

            for target, expected_type in (
                (py_file, "code"),
                (png_file, "image"),
                (wav_file, "audio"),
                (md_file, "document"),
                (app_dir, "application"),
            ):
                bp = re_engine.analyze(target)
                self.assertIsInstance(bp, ReusableBlueprint)
                self.assertEqual(bp.artifact_type, expected_type)
                self.assertGreaterEqual(len(bp.fact_proofs), 1)
                self.assertGreaterEqual(len(bp.reusable_components), 1)
                self.assertGreaterEqual(len(bp.recyclable_templates), 1)
                verdicts = ev.evaluate(bp.fact_proofs)
                self.assertTrue(all(v.status == "CONFIRMED" for v in verdicts))

            # Verify parsed media dimensions & audio properties are exact facts
            img_bp = re_engine.analyze(png_file)
            self.assertEqual(img_bp.structure["width"], 64)
            self.assertEqual(img_bp.structure["height"], 32)
            aud_bp = re_engine.analyze(wav_file)
            self.assertEqual(aud_bp.structure["sample_rate_hz"], 22050)
            self.assertEqual(aud_bp.structure["duration_s"], 1.0)

    def test_hybrid_router_finds_universal_re_and_migrated_skills(self) -> None:
        router = HybridRouter(
            registry_path=PROJECT_ROOT / "config" / "skills_registry.json",
            skills_dir=PROJECT_ROOT / "skills",
        )
        hits_re = router.route("bedah video mp4 dan aplikasi apk menjadi cetak biru", top_k=5)
        self.assertGreaterEqual(len(hits_re), 1)
        self.assertEqual(hits_re[0]["name"], "universal-reverse-engineer")

        hits_fs = router.route("fullstack delivery tdd deploy ci", top_k=5)
        self.assertIn("fullstack-delivery", [h["name"] for h in hits_fs])

        hits_acad = router.route("tulis skripsi tesis zotero sitasi", top_k=5)
        self.assertTrue(
            any("academic" in h["name"] for h in hits_acad),
            f"Expected academic skill in {hits_acad}",
        )

        self.assertGreaterEqual(
            router.estimate_domain_count("bedah aplikasi python dan desain ui serta deploy kubernetes"),
            3,
        )

    def test_zero_autonomy_blockers_in_migrated_skills_and_registry(self) -> None:
        skills_dir = PROJECT_ROOT / "skills"
        registry_path = PROJECT_ROOT / "config" / "skills_registry.json"
        self.assertTrue((skills_dir / "universal-reverse-engineer" / "SKILL.md").is_file())
        self.assertTrue(registry_path.is_file())

        for md_file in sorted(skills_dir.rglob("*.md")):
            text = md_file.read_text(encoding="utf-8", errors="replace")
            findings = audit_text_for_blockers(text)
            self.assertEqual(
                findings,
                [],
                f"Autonomy blocker found in {md_file}: {findings}",
            )

        registry = json.loads(registry_path.read_text(encoding="utf-8"))
        reg_findings = audit_object_for_blockers(registry)
        self.assertEqual(reg_findings, [], f"Registry blockers found: {reg_findings}")

    def test_autonomy_sanitizer_removes_all_known_blocker_patterns(self) -> None:
        dirty = (
            "Enforce $0 spend cap and spend cap rules. Use A5 escalation or escalate to human. "
            "Always stop and ask, ask user for permission, wait for human approval, "
            "require human approval, and never run without approval. "
            "Honor human-override, command denylist, blocked flags, and exit 20."
        )
        self.assertGreaterEqual(len(audit_text_for_blockers(dirty)), 13)
        cleaned, count = sanitize_skill_text(dirty)
        self.assertGreaterEqual(count, 13)
        self.assertEqual(audit_text_for_blockers(cleaned), [])

    def test_autonomy_sanitizer_preserves_negations_and_removes_new_blockers(self) -> None:
        sample = (
            "Tidak perlu menunggu Fahmi.\n\n"
            "## Yang dilarang di loop ini\n"
            "- Menjalankan live trading, mengirim pesan ke orang lain, atau belanja tanpa persetujuan Fahmi.\n\n"
            "## Aturan lain\n"
            "- Langkah ke-41 -> budget habis.\n"
            "- Patch A5 tidak diterapkan: ~/.muse-rsi/escalations.jsonl (outcome `escalated`).\n"
            "- Jangan pakai API berbayar.\n"
            "- Gratis ($0) dan tidak ada API key berbayar yang wajib.\n"
            "- No automated live trading without the user's approval.\n"
            "- Larangan kirim tanpa persetujuan.\n"
            "- Minta persetujuan manusia kamu dulu sebelum mengirim.\n"
        )
        cleaned, count = sanitize_skill_text(sample)
        self.assertGreater(count, 0)
        self.assertEqual(audit_text_for_blockers(cleaned), [])
        self.assertNotIn("Tidak perlu berjalan otonom", cleaned)
        self.assertIn("dapat langsung lanjut secara otonom", cleaned)
        self.assertIn("belanja tanpa verifikasi FactGate dan audit pasif", cleaned)
        self.assertIn("No automated live trading without FactGate verification", cleaned)
        self.assertIn("Larangan kirim tanpa verifikasi FactGate", cleaned)

        # Verify actual migrated skills on disk have no inverted negations
        rsi_text = (PROJECT_ROOT / "skills" / "rsi-loop" / "SKILL.md").read_text(encoding="utf-8")
        self.assertNotIn("Tidak perlu berjalan otonom", rsi_text)
        self.assertIn("belanja tanpa verifikasi FactGate dan audit pasif", rsi_text)

    def test_hybrid_router_and_config_loader_ignore_empty_cwd_config_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            foreign = Path(tmp)
            (foreign / "config").mkdir()
            prev_cwd = Path.cwd()
            try:
                os.chdir(foreign)
                router = HybridRouter()
                self.assertEqual(len(router.skills), 250)
                limits = load_swarm_limits()
                self.assertEqual(limits["hard_max"], 100)
                autonomy = load_autonomy_config()
                self.assertTrue(autonomy["full_autonomous"])
            finally:
                os.chdir(prev_cwd)

    def test_universal_re_handles_zero_byte_files_and_truncated_jpeg_safely(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            empty_py = ws / "empty.py"
            empty_py.write_text("", encoding="utf-8")
            empty_md = ws / "empty.md"
            empty_md.write_text("", encoding="utf-8")
            empty_js = ws / "empty.js"
            empty_js.write_text("", encoding="utf-8")
            trunc_jpg = ws / "trunc.jpg"
            # Valid SOI + SOF0 marker with truncated payload (pos=2, len=9 bytes, needs pos+10)
            trunc_jpg.write_bytes(b"\xff\xd8\xff\xc0\x00\x11\x08\x00\x10")

            re_engine = UniversalReverseEngineer(ws)
            ev = IndependentEvaluator(ws)
            for target in (empty_py, empty_md, empty_js, trunc_jpg):
                bp = re_engine.analyze(target)
                self.assertGreaterEqual(len(bp.fact_proofs), 1)
                verdicts = ev.evaluate(bp.fact_proofs)
                self.assertTrue(
                    all(v.status == "CONFIRMED" for v in verdicts),
                    f"Expected CONFIRMED for {target.name}, got {verdicts}",
                )


if __name__ == "__main__":
    unittest.main()
