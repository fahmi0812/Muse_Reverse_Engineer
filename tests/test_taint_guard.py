"""Tests for Sticky Taint Guard & Scrubber (`muse_re.security`)."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from muse_re.core.schemas import FactProof
from muse_re.engine.evaluator import IndependentEvaluator
from muse_re.memory import l4_curated
from muse_re.security.scrubber import scrub_obj, scrub_text, strip_raw_cot_keys
from muse_re.security.taint_guard import (
    TAINT_CLEAN,
    TAINT_EXIT_CODE,
    TAINT_EXTERNAL,
    TaintViolationError,
    propagate_ledger_taint,
    propagate_worker_taint,
    read_taint,
    write_taint,
)


class TestTaintGuard(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_monotonic_sticky_taint_cannot_downgrade(self) -> None:
        self.assertEqual(read_taint(self.ws), TAINT_CLEAN)
        self.assertEqual(write_taint(self.ws, TAINT_EXTERNAL, source="web"), TAINT_EXTERNAL)
        # Attempt to reset to clean must remain tainted_external
        self.assertEqual(write_taint(self.ws, TAINT_CLEAN, source="attempt-clear"), TAINT_EXTERNAL)
        self.assertEqual(read_taint(self.ws), TAINT_EXTERNAL)

    def test_transitive_worker_and_ledger_taint_propagation(self) -> None:
        self.assertEqual(
            propagate_worker_taint(TAINT_CLEAN, [TAINT_CLEAN, TAINT_EXTERNAL]),
            TAINT_EXTERNAL,
        )
        self.assertEqual(
            propagate_worker_taint(TAINT_CLEAN, [TAINT_CLEAN], external_inputs=True),
            TAINT_EXTERNAL,
        )
        self.assertEqual(
            propagate_ledger_taint(TAINT_CLEAN, TAINT_EXTERNAL),
            TAINT_EXTERNAL,
        )

    def test_l4_commit_blocked_when_tainted_with_exit_12(self) -> None:
        write_taint(self.ws, TAINT_EXTERNAL, source="untrusted-fetch")
        l4_curated.stage_proposal(
            self.ws,
            "run-taint-1",
            "facts",
            "fact-1",
            {"id": "fact-1", "claim": "Untrusted claim"},
        )
        with self.assertRaises(TaintViolationError) as ctx:
            l4_curated.commit_proposals(self.ws, "run-taint-1")
        self.assertEqual(ctx.exception.exit_code, TAINT_EXIT_CODE)

    def test_evaluator_blocks_tainted_fact_proof(self) -> None:
        proof = FactProof(
            fact_id="f-taint",
            claim="External web claim",
            command="curl example.com",
            stdout_sha256="a" * 64,
            worker_id="w-1",
            taint_state=TAINT_EXTERNAL,
        )
        verdicts = IndependentEvaluator(self.ws).evaluate([proof])
        self.assertEqual(len(verdicts), 1)
        self.assertEqual(verdicts[0].status, "TAINT_BLOCKED")

    def test_scrubber_and_cot_stripper(self) -> None:
        txt = "api_key=my_secret_value Bearer abcdef1234567890 sk-1234567890abcdef"
        cleaned = scrub_text(txt)
        self.assertNotIn("my_secret_value", cleaned)
        self.assertNotIn("abcdef1234567890", cleaned)
        self.assertNotIn("sk-1234567890abcdef", cleaned)

        meta = {
            "worker": "w-1",
            "thinking": "secret chain of thought",
            "raw_cot": "hidden",
            "nested": {"reasoning_trace": "hidden2", "ok": "yes"},
            "api_key": "supersecret",
        }
        stripped = strip_raw_cot_keys(scrub_obj(meta))
        self.assertNotIn("thinking", stripped)
        self.assertNotIn("raw_cot", stripped)
        self.assertNotIn("reasoning_trace", stripped["nested"])
        self.assertEqual(stripped["nested"]["ok"], "yes")
        self.assertEqual(stripped["api_key"], "[REDACTED:secret]")


if __name__ == "__main__":
    unittest.main()
