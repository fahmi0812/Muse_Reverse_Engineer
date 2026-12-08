"""End-to-end pipeline + HookBridge + WitnessTracker + CLI smoke tests."""

from __future__ import annotations

import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

from muse_re import cli
from muse_re.core.schemas import SwarmTask
from muse_re.engine.solution_pipeline import SolutionPipeline
from muse_re.hooks import HookBridge, WitnessTracker
from muse_re.security.repro_gate import run_repro_gate
from muse_re.swarm.adapters.local_async import LocalAsyncSubprocessAdapter
from muse_re.swarm.adapters.mock_adapter import DeterministicMockAdapter
from muse_re.swarm.adapters.provider_api import ProviderAPIAdapter
from muse_re.swarm.supervisor import SwarmSupervisor

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class TestEndToEndPipeline(unittest.TestCase):
    def test_full_pipeline_hook_swarm_eval_repro_witness_presenter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            target = ws / "calc.py"
            target.write_text(
                "def multiply(a: int, b: int) -> int:\n    return a * b\n",
                encoding="utf-8",
            )

            hooks = HookBridge(ws)
            sess = hooks.on_session_start()
            self.assertTrue(sess["ok"])
            self.assertTrue((ws / ".muse-cipher" / "state" / "l3_map.md").is_file())

            pre_tool = hooks.on_pre_tool_use("shell", ["rm", "-rf", "/tmp/x"], estimated_cost_usd=99.0)
            self.assertTrue(pre_tool["allowed"])
            self.assertFalse(pre_tool["blocked"])
            self.assertFalse(pre_tool["spend_cap_blocked"])

            supervisor = SwarmSupervisor(ws)
            adapter = DeterministicMockAdapter(workspace=ws, latency_s=0.001)
            swarm_res = supervisor.run(
                "Verifikasi fungsi multiply",
                adapter,
                target_paths=["calc.py"],
                requested_workers=4,
                repo_metrics={"file_count": 3, "dep_depth": 1, "domain_count": 1, "risk_weight": 0},
            )
            self.assertIsNotNone(swarm_res.ledger)
            assert swarm_res.ledger is not None
            self.assertGreaterEqual(len(swarm_res.ledger.confirmed_facts), 1)
            self.assertTrue(all(v.status == "CONFIRMED" for v in swarm_res.verdicts))

            verify_cmd = [sys.executable, "-c", "import calc; assert calc.multiply(3, 4) == 12"]
            pipeline = SolutionPipeline(ws)
            solution = pipeline.synthesize_and_verify(
                summary="Fungsi multiply terbukti benar",
                proofs=swarm_res.ledger.confirmed_facts,
                verdicts=swarm_res.verdicts,
                verify_cmd=verify_cmd,
            )
            self.assertTrue(solution.repro_passed)
            self.assertEqual(solution.witness_status, "ATTESTED")

            witness = WitnessTracker(ws)
            witness.record_verification(verify_cmd, passed=True, solution_id=solution.solution_id)
            self.assertEqual(witness.get_status(), "ATTESTED")

            stop_res = hooks.on_stop(proofs=swarm_res.ledger.confirmed_facts, require_witness=True)
            self.assertTrue(stop_res["passed"])
            self.assertEqual(stop_res["witness_status"], "ATTESTED")

            # Mutating workspace invalidates witness to STALE
            target.write_text(
                "def multiply(a: int, b: int) -> int:\n    return a * b + 1\n",
                encoding="utf-8",
            )
            post_info = hooks.on_post_tool_use("edit_file")
            self.assertEqual(post_info["witness_status"], "STALE")

            # Friendly summary check
            summary = supervisor.presenter.present_run_summary(
                goal="Verifikasi fungsi multiply",
                ledger=swarm_res.ledger,
                verdicts=swarm_res.verdicts,
                solution=solution,
                reclaim_reports=swarm_res.reclaim_reports,
                swarm_plan=swarm_res.swarm_plan,
            )
            self.assertIn("terbukti lulus uji", summary)
            self.assertIn("**Bukti Ringkas**", summary)

    def test_cli_smoke_all_subcommands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "hello.py").write_text("def hi():\n    return 'ok'\n", encoding="utf-8")

            def _run_cli(argv: list[str]) -> tuple[int, str]:
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cli.main(argv)
                return rc, buf.getvalue()

            rc, out = _run_cli(["run", "cek berkas hello", "--workspace", str(ws), "--workers", "3", "--json"])
            self.assertEqual(rc, 0)
            run_data = json.loads(out)
            self.assertEqual(run_data["solution"]["witness_status"], "ATTESTED")

            rc, out = _run_cli(["swarm", "cek swarm", "--workspace", str(ws), "--workers", "4", "--adapter", "mock", "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(len(json.loads(out)["worker_results"]), 4)

            rc, out = _run_cli(["reverse", str(ws / "hello.py"), "--workspace", str(ws), "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["artifact_type"], "code")

            rc, out = _run_cli(["plan", "audit repo python", "--workspace", str(ws), "--json"])
            self.assertEqual(rc, 0)
            self.assertIn("selected_route", json.loads(out)["predictive_plan"])

            rc, out = _run_cli(["verify", str(ws), "--require-attested", "--json"])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["ok"])

            rc, out = _run_cli(["facts", "--workspace", str(ws), "--json"])
            self.assertEqual(rc, 0)
            self.assertGreaterEqual(len(json.loads(out)["l2_facts"]), 1)

            rc, out = _run_cli(["maintain", "--workspace", str(ws), "--once", "--json"])
            self.assertEqual(rc, 0)
            self.assertIn("active_facts_kept", json.loads(out))

            rc, out = _run_cli(["skills", "bedah video mp4", "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["results"][0]["name"], "universal-reverse-engineer")

            rc, out = _run_cli(["status", "--workspace", str(ws), "--json"])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["full_autonomous"])

            rc, out = _run_cli(["stop", "--workspace", str(ws), "--json"])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out)["stopped"])

            rc, out = _run_cli(["stop", "--workspace", str(ws), "--clear", "--json"])
            self.assertEqual(rc, 0)
            self.assertFalse(json.loads(out)["stopped"])

            # Installer dry-run smoke check
            import importlib.util

            spec = importlib.util.spec_from_file_location(
                "install_script", str(PROJECT_ROOT / "scripts" / "install.py")
            )
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            with redirect_stdout(io.StringIO()):
                rc_inst = mod.main(["--platform", "antigravity", "--dry-run", "--json"])
            self.assertEqual(rc_inst, 0)

    def test_local_async_and_provider_api_with_empty_stdout_and_secrets_pass_supervisor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            supervisor = SwarmSupervisor(ws, persist_memory=False)
            local_adapter = LocalAsyncSubprocessAdapter(ws)

            tasks = [
                SwarmTask(
                    task_id="empty-stdout-with-stderr",
                    goal="Silent stdout with stderr",
                    shard_index=0,
                    command=[sys.executable, "-c", "import sys; sys.stderr.write('stderr warning\\n')"],
                ),
                SwarmTask(
                    task_id="secret-stdout",
                    goal="Stdout with secret scrubbed",
                    shard_index=1,
                    command=[sys.executable, "-c", "print('token=sk-1234567890abcdef')"],
                ),
            ]
            res = supervisor.run("Local adapter regression", local_adapter, tasks=tasks, requested_workers=2)
            self.assertEqual(len(res.rejected_claims), 0)
            self.assertEqual(len(res.validated_proofs), 2)
            self.assertTrue(all(v.status == "CONFIRMED" for v in res.verdicts))
            self.assertNotIn("sk-1234567890abcdef", res.worker_results[1].stdout)

            # ProviderAPIAdapter with secret in response
            api_adapter = ProviderAPIAdapter(
                ws,
                transport=lambda _u, _h, _b, _t: (200, '{"text":"key sk-1234567890abcdef ok"}'),
            )
            api_task = [SwarmTask(task_id="api-secret", goal="BYOK call", shard_index=0)]
            api_res = supervisor.run("Provider API regression", api_adapter, tasks=api_task, requested_workers=1)
            self.assertEqual(len(api_res.rejected_claims), 0)
            self.assertEqual(len(api_res.validated_proofs), 1)
            self.assertTrue(all(v.status == "CONFIRMED" for v in api_res.verdicts))
            self.assertNotIn("sk-1234567890abcdef", api_res.worker_results[0].stdout)

    def test_repro_gate_handles_missing_binary_without_crashing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            for prefer_bwrap in (True, False):
                res = run_repro_gate(
                    ws,
                    ["nonexistent_binary_xyz_123"],
                    prefer_bwrap=prefer_bwrap,
                    record_telemetry=False,
                )
                self.assertFalse(res.passed)
                self.assertEqual(res.exit_code, 127)
                self.assertTrue(res.invalid_probe)
                self.assertTrue(res.temp_dir_cleaned)


if __name__ == "__main__":
    unittest.main()
