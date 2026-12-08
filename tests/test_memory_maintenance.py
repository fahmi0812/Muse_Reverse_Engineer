"""Tests for 10h Memory Slimming & 24h Chat Session Compaction (`muse_re.memory.maintenance`)."""

from __future__ import annotations

import datetime
import json
from pathlib import Path
import tempfile
import unittest

from muse_re.memory import l1_state, l4_curated
from muse_re.memory.maintenance import (
    compact_all_sessions,
    prune_irrelevant_memory,
    run_due_maintenance,
)
from muse_re.security.taint_guard import TAINT_EXTERNAL, write_taint


class TestMemoryMaintenance(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self._tmp.name)
        self.t0 = datetime.datetime(2026, 12, 1, 0, 0, 0, tzinfo=datetime.timezone.utc)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _iso(self, dt: datetime.datetime) -> str:
        return dt.isoformat(timespec="seconds").replace("+00:00", "Z")

    def test_10h_prune_drops_irrelevant_and_preserves_active_facts(self) -> None:
        # Seed L1 dead ends: 1 old (>10h), 1 resolved, 1 fresh (<10h)
        l1_state.replace_dead_ends(
            self.ws,
            [
                {
                    "fingerprint": "old1",
                    "hypothesis": "stale route",
                    "error_sig": "timeout",
                    "status": "blocked",
                    "timestamp_utc": self._iso(self.t0 - datetime.timedelta(hours=15)),
                },
                {
                    "fingerprint": "res1",
                    "hypothesis": "resolved issue",
                    "error_sig": "fixed",
                    "status": "resolved",
                    "timestamp_utc": self._iso(self.t0 - datetime.timedelta(hours=1)),
                },
                {
                    "fingerprint": "fresh1",
                    "hypothesis": "active dead end",
                    "error_sig": "err",
                    "status": "blocked",
                    "timestamp_utc": self._iso(self.t0 - datetime.timedelta(hours=2)),
                },
            ],
        )

        # Seed L4 facts: 2 active unique facts, 1 duplicate, 1 disputed, 1 stale
        l4_curated.write_store_entries(
            self.ws,
            "facts",
            [
                {"id": "f1", "claim": "Active fact A", "status": "active", "verdict": "CONFIRMED"},
                {"id": "f2", "claim": "Active fact B", "status": "active", "verdict": "CONFIRMED"},
                {"id": "f3", "claim": "active fact a", "status": "active", "verdict": "CONFIRMED"},
                {"id": "f4", "claim": "Bad guess", "status": "active", "verdict": "DISPUTED"},
                {"id": "f5", "claim": "Old fact", "status": "stale", "verdict": "CONFIRMED"},
            ],
        )

        res = prune_irrelevant_memory(self.ws, now_utc=self.t0, interval_hours=10)
        self.assertEqual(res["pruned_l1_entries"], 2)
        self.assertEqual(res["pruned_l4_entries"], 3)
        self.assertEqual(res["active_facts_kept"], 2)

        kept_l1 = l1_state.read_dead_ends(self.ws)
        self.assertEqual([x["fingerprint"] for x in kept_l1], ["fresh1"])

        kept_l4 = l4_curated.read_store(self.ws, "facts")
        self.assertEqual([x["id"] for x in kept_l4], ["f1", "f2"])

    def test_24h_compact_all_sessions_and_simulated_clock_schedule(self) -> None:
        sessions_dir = self.ws / ".muse-cipher" / "sessions"
        sessions_dir.mkdir(parents=True, exist_ok=True)

        old_ts = self._iso(self.t0 + datetime.timedelta(hours=1))
        recent_ts = self._iso(self.t0 + datetime.timedelta(hours=23))

        # Session 1 (.json) - old (>24h at t0+26h)
        (sessions_dir / "chat_alpha.json").write_text(
            json.dumps(
                {
                    "session_id": "chat_alpha",
                    "updated_at": old_ts,
                    "messages": [
                        {"role": "user", "content": "Tolong cek bug router"},
                        {"role": "assistant", "content": "Keputusan: gunakan HybridRouter BM25"},
                        {"role": "fact", "verified_fact": "HybridRouter lulus 100% uji"},
                    ],
                }
            ),
            encoding="utf-8",
        )
        # Session 2 (.jsonl) - old (>24h at t0+26h)
        (sessions_dir / "chat_beta.jsonl").write_text(
            "\n".join(
                [
                    json.dumps({"timestamp_utc": old_ts, "decision": "Auto-pivot aktif 3x"}),
                    json.dumps({"timestamp_utc": old_ts, "verified_fact": "Reaper menutup 100% tab"}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        # Session 3 (.json) - recent (only 3h old at t0+26h)
        (sessions_dir / "chat_recent.json").write_text(
            json.dumps({"session_id": "chat_recent", "updated_at": recent_ts, "messages": []}),
            encoding="utf-8",
        )

        # Initialize maintenance baseline at t0
        rep0 = run_due_maintenance(self.ws, now_utc=self.t0, prune_hours=10, compact_hours=24)
        self.assertTrue(rep0.ran_prune)
        self.assertTrue(rep0.ran_compact)

        # At t0 + 5h: neither prune nor compact is due
        rep_5h = run_due_maintenance(
            self.ws,
            now_utc=self.t0 + datetime.timedelta(hours=5),
            prune_hours=10,
            compact_hours=24,
        )
        self.assertFalse(rep_5h.ran_prune)
        self.assertFalse(rep_5h.ran_compact)

        # At t0 + 10h: prune runs, compact does not
        rep_10h = run_due_maintenance(
            self.ws,
            now_utc=self.t0 + datetime.timedelta(hours=10),
            prune_hours=10,
            compact_hours=24,
        )
        self.assertTrue(rep_10h.ran_prune)
        self.assertFalse(rep_10h.ran_compact)

        # At t0 + 26h: compact runs on both old sessions (chat_alpha & chat_beta), leaving chat_recent intact
        rep_26h = run_due_maintenance(
            self.ws,
            now_utc=self.t0 + datetime.timedelta(hours=26),
            prune_hours=10,
            compact_hours=24,
        )
        self.assertTrue(rep_26h.ran_prune)
        self.assertTrue(rep_26h.ran_compact)
        self.assertEqual(rep_26h.compacted_sessions, 2)

        alpha_compacted = json.loads((sessions_dir / "chat_alpha.json").read_text(encoding="utf-8"))
        self.assertTrue(alpha_compacted["compacted"])
        self.assertIn("HybridRouter lulus 100% uji", alpha_compacted["verified_facts"])
        self.assertTrue((sessions_dir / "compacted" / "chat_beta.compact.json").is_file())

        recent_obj = json.loads((sessions_dir / "chat_recent.json").read_text(encoding="utf-8"))
        self.assertNotIn("compacted", recent_obj)

        # Running compact again immediately skips already compacted sessions
        again = compact_all_sessions(self.ws, now_utc=self.t0 + datetime.timedelta(hours=26))
        self.assertEqual(again["compacted_sessions"], 0)

    def test_10h_prune_does_not_count_l4_pruned_when_tainted(self) -> None:
        l4_curated.write_store_entries(
            self.ws,
            "facts",
            [
                {"id": "f1", "claim": "Active fact", "status": "active", "verdict": "CONFIRMED"},
                {"id": "f2", "claim": "Stale fact", "status": "stale", "verdict": "CONFIRMED"},
            ],
        )
        write_taint(self.ws, TAINT_EXTERNAL, source="external-web")
        res = prune_irrelevant_memory(self.ws, now_utc=self.t0, interval_hours=10)
        self.assertEqual(res["pruned_l4_entries"], 0)
        self.assertEqual(len(l4_curated.read_store(self.ws, "facts")), 2)


if __name__ == "__main__":
    unittest.main()
