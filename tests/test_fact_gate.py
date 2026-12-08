"""Tests for Zero-Speculation FactGate (`muse_re.engine.fact_gate`)."""

from __future__ import annotations

import hashlib
from pathlib import Path
import tempfile
import unittest

from muse_re.core.schemas import FactProof, SpeculationRejected
from muse_re.engine.evaluator import IndependentEvaluator
from muse_re.engine.fact_gate import validate_claim
from muse_re.memory import l1_state


class TestFactGate(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self._tmp.name)
        self.sample = self.ws / "app.py"
        self.sample.write_text("line1 = 1\nline2 = 2\nline3 = 3\n", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_valid_code_span_returns_fact_proof(self) -> None:
        res = validate_claim(
            {
                "claim": "Variable line2 is defined",
                "kind": "code_span",
                "worker_id": "w-001",
                "proof_id": "p-001",
                "file_path": "app.py",
                "line_start": 2,
                "line_end": 2,
                "snippet": "line2 = 2",
            },
            self.ws,
        )
        self.assertIsInstance(res, FactProof)
        assert isinstance(res, FactProof)
        self.assertEqual(res.file_path, "app.py")
        self.assertEqual(res.line_start, 2)
        self.assertEqual(res.line_end, 2)

    def test_rejects_missing_proof_and_logs_to_l1(self) -> None:
        res = validate_claim(
            {
                "claim": "Pure speculation without proof id or timestamp",
                "kind": "code_span",
                "worker_id": "w-002",
                "file_path": "app.py",
                "line_start": 1,
                "line_end": 1,
            },
            self.ws,
            l1_store=l1_state,
        )
        self.assertIsInstance(res, SpeculationRejected)
        assert isinstance(res, SpeculationRejected)
        self.assertEqual(res.reason, "missing_proof_id_or_timestamp")
        dead_ends = l1_state.read_dead_ends(self.ws)
        self.assertEqual(len(dead_ends), 1)
        self.assertEqual(dead_ends[0]["status"], "speculation_rejected")

    def test_rejects_path_traversal_outside_workspace(self) -> None:
        res = validate_claim(
            {
                "claim": "Outside file",
                "kind": "code_span",
                "worker_id": "w-003",
                "proof_id": "p-003",
                "file_path": "../../etc/passwd",
                "line_start": 1,
                "line_end": 1,
            },
            self.ws,
        )
        self.assertIsInstance(res, SpeculationRejected)
        assert isinstance(res, SpeculationRejected)
        self.assertEqual(res.reason, "path_outside_workspace")

    def test_rejects_out_of_bounds_line_range(self) -> None:
        res = validate_claim(
            {
                "claim": "Bad lines",
                "kind": "code_span",
                "worker_id": "w-004",
                "proof_id": "p-004",
                "file_path": "app.py",
                "line_start": 1,
                "line_end": 99,
            },
            self.ws,
        )
        self.assertIsInstance(res, SpeculationRejected)
        assert isinstance(res, SpeculationRejected)
        self.assertEqual(res.reason, "line_range_out_of_bounds")

    def test_rejects_stdout_sha256_mismatch_and_truncates_long_snippet(self) -> None:
        bad = validate_claim(
            {
                "claim": "Forged sha",
                "kind": "command_output",
                "worker_id": "w-005",
                "proof_id": "p-005",
                "command": "echo hi",
                "output_snippet": "hello",
                "stdout_sha256": "0" * 64,
            },
            self.ws,
            raw_stdout="actual",
        )
        self.assertIsInstance(bad, SpeculationRejected)
        assert isinstance(bad, SpeculationRejected)
        self.assertEqual(bad.reason, "stdout_sha256_mismatch")

        big_out = "x" * 3000
        good = validate_claim(
            {
                "claim": "Big output sk-secret1234567890",
                "kind": "command_output",
                "worker_id": "w-006",
                "proof_id": "p-006",
                "command": "cat big",
                "stdout_sha256": hashlib.sha256(big_out.encode("utf-8")).hexdigest(),
            },
            self.ws,
            raw_stdout=big_out,
            max_snippet_bytes=1536,
        )
        self.assertIsInstance(good, FactProof)
        assert isinstance(good, FactProof)
        self.assertLessEqual(good.snippet_bytes(), 1536)
        self.assertNotIn("sk-secret1234567890", good.claim)

    def test_rejects_empty_ast_edge_diff_hunk_media_metadata_and_non_hex_sha256(self) -> None:
        for kind in ("ast_edge", "diff_hunk", "media_metadata"):
            res = validate_claim(
                {
                    "claim": f"Empty {kind} without file_path or hash",
                    "kind": kind,
                    "worker_id": "w-empty",
                    "proof_id": f"p-{kind}",
                },
                self.ws,
            )
            self.assertIsInstance(res, SpeculationRejected, f"{kind} must be rejected")

        # Non-hex sha256 rejected by FactGate
        non_hex = validate_claim(
            {
                "claim": "Non-hex hash",
                "kind": "command_output",
                "worker_id": "w-hex",
                "proof_id": "p-hex",
                "command": "echo ok",
                "stdout_sha256": "z" * 64,
            },
            self.ws,
            raw_stdout="ok\n",
        )
        self.assertIsInstance(non_hex, SpeculationRejected)
        assert isinstance(non_hex, SpeculationRejected)
        self.assertEqual(non_hex.reason, "invalid_stdout_sha256_format")

        # Non-hex sha256 rejected by IndependentEvaluator even if FactProof constructed directly
        ev = IndependentEvaluator(self.ws)
        forged_cmd_proof = FactProof(
            fact_id="f-nonhex-1",
            claim="Forged non-hex command",
            command="echo ok",
            snippet="ok",
            stdout_sha256="z" * 64,
            worker_id="w-1",
        )
        verdict_cmd = ev.verify_proof(forged_cmd_proof)
        self.assertEqual(verdict_cmd.status, "DISPUTED")

        forged_file_proof = FactProof(
            fact_id="f-nonhex-2",
            claim="Forged non-hex file",
            file_path="app.py",
            line_start=1,
            line_end=1,
            stdout_sha256="z" * 64,
            worker_id="w-1",
        )
        verdict_file = ev.verify_proof(forged_file_proof)
        self.assertEqual(verdict_file.status, "DISPUTED")

    def test_rejects_forged_code_span_snippet_in_fact_gate_and_evaluator(self) -> None:
        # FactGate rejects extra fake text appended to real span
        bad_gate = validate_claim(
            {
                "claim": "Forged extra snippet",
                "kind": "code_span",
                "worker_id": "w-span",
                "proof_id": "p-span-1",
                "file_path": "app.py",
                "line_start": 2,
                "line_end": 2,
                "output_snippet": "line2 = 2\nFAKE_INJECTED_LINE",
            },
            self.ws,
        )
        self.assertIsInstance(bad_gate, SpeculationRejected)
        assert isinstance(bad_gate, SpeculationRejected)
        self.assertEqual(bad_gate.reason, "snippet_content_mismatch")

        # Blank line on disk with non-empty forged snippet must fail FactGate & Evaluator
        blank_file = self.ws / "blank.py"
        blank_file.write_text("x = 1\n\ny = 2\n", encoding="utf-8")
        bad_blank_gate = validate_claim(
            {
                "claim": "Claim on blank line",
                "kind": "code_span",
                "worker_id": "w-blank",
                "proof_id": "p-blank",
                "file_path": "blank.py",
                "line_start": 2,
                "line_end": 2,
                "output_snippet": "forged_code = True",
            },
            self.ws,
        )
        self.assertIsInstance(bad_blank_gate, SpeculationRejected)

        ev = IndependentEvaluator(self.ws)
        forged_blank_proof = FactProof(
            fact_id="f-blank",
            claim="Forged blank line",
            file_path="blank.py",
            line_start=2,
            line_end=2,
            snippet="forged_code = True",
            worker_id="w-1",
        )
        self.assertEqual(ev.verify_proof(forged_blank_proof).status, "DISPUTED")

        forged_superset_proof = FactProof(
            fact_id="f-superset",
            claim="Forged superset snippet",
            file_path="app.py",
            line_start=2,
            line_end=2,
            snippet="line2 = 2\nFAKE_EXTRA_CODE",
            worker_id="w-1",
        )
        self.assertEqual(ev.verify_proof(forged_superset_proof).status, "DISPUTED")

    def test_command_output_requires_command_and_allows_empty_stdout_with_matching_sha256(self) -> None:
        empty_sha = hashlib.sha256(b"").hexdigest()
        no_cmd = validate_claim(
            {
                "claim": "Command output missing command",
                "kind": "command_output",
                "worker_id": "w-cmd",
                "proof_id": "p-cmd-1",
                "stdout_sha256": empty_sha,
            },
            self.ws,
            raw_stdout="",
        )
        self.assertIsInstance(no_cmd, SpeculationRejected)

        ev = IndependentEvaluator(self.ws)
        self.assertEqual(
            ev.verify_proof(
                FactProof(
                    fact_id="f-nocmd",
                    claim="No command",
                    command="",
                    snippet="",
                    stdout_sha256=empty_sha,
                    worker_id="w-1",
                )
            ).status,
            "DISPUTED",
        )

        # Valid empty stdout command_output passes FactGate & IndependentEvaluator
        ok_empty = validate_claim(
            {
                "claim": "True command exited 0 silently",
                "kind": "command_output",
                "worker_id": "w-cmd",
                "proof_id": "p-cmd-ok",
                "command": "true",
                "stdout_sha256": empty_sha,
            },
            self.ws,
            raw_stdout="",
        )
        self.assertIsInstance(ok_empty, FactProof)
        assert isinstance(ok_empty, FactProof)
        self.assertEqual(ev.verify_proof(ok_empty).status, "CONFIRMED")


if __name__ == "__main__":
    unittest.main()
