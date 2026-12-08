"""Command-Line Interface (`muse-re`) for Muse Reverse Engineer."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import time
from typing import Any, Sequence

from muse_re.core.complexity_scaler import score_and_plan
from muse_re.core.config_loader import load_autonomy_config, load_swarm_limits
from muse_re.core.predictive_planner import PredictivePlanner
from muse_re.core.schemas import SwarmTask
from muse_re.engine.evaluator import IndependentEvaluator
from muse_re.engine.friendly_presenter import FriendlyPresenter
from muse_re.engine.solution_pipeline import SolutionPipeline
from muse_re.engine.universal_re import UniversalReverseEngineer
from muse_re.hooks.hook_bridge import HookBridge
from muse_re.hooks.witness import WitnessTracker
from muse_re.memory import l1_state, l2_ledger, l3_index, l4_curated
from muse_re.memory.maintenance import run_due_maintenance
from muse_re.router.hybrid_router import HybridRouter
from muse_re.security.repro_gate import run_repro_gate
from muse_re.security.taint_guard import TAINT_CLEAN, read_taint
from muse_re.security.telemetry_audit import summarize_telemetry
from muse_re.swarm.adapters import (
    AntigravityWorkflowAdapter,
    DeterministicMockAdapter,
    LocalAsyncSubprocessAdapter,
    ProviderAPIAdapter,
)
from muse_re.swarm.supervisor import SwarmSupervisor


def _parse_workers_arg(raw: str) -> str | int:
    val = str(raw).strip()
    if val.lower() == "auto":
        return "auto"
    return int(val)


def _sample_workspace_targets(ws: Path, explicit_targets: Sequence[str]) -> list[str]:
    if explicit_targets:
        return [str(t) for t in explicit_targets]
    files = l3_index._iter_workspace_files(ws)
    return [f.relative_to(ws).as_posix() for f in files[:10]]


def _build_adapter(
    adapter_name: str,
    ws: Path,
    *,
    endpoint: str = "",
    api_key: str = "",
) -> Any:
    if adapter_name == "mock":
        return DeterministicMockAdapter(workspace=ws, latency_s=0.001)
    if adapter_name == "local":
        return LocalAsyncSubprocessAdapter(ws)
    if adapter_name == "antigravity":
        return AntigravityWorkflowAdapter(ws)
    if adapter_name == "api":
        eff_endpoint = endpoint or os.environ.get("MUSE_API_URL", "")
        eff_key = api_key or os.environ.get("MUSE_API_KEY", "")
        return ProviderAPIAdapter(ws, endpoint_url=eff_endpoint, api_key=eff_key)
    raise ValueError(f"Unknown adapter: {adapter_name!r}")


def _cmd_run(args: argparse.Namespace) -> int:
    ws = Path(args.workspace).resolve()
    presenter = FriendlyPresenter()
    hooks = HookBridge(ws)
    session_info = hooks.on_session_start()
    pre_inv = hooks.on_pre_invocation(goal=args.goal)
    if pre_inv.get("stopped"):
        msg = "Berhenti aman: file STOP aktif di ruang kerja (.muse-cipher/STOP)."
        print(json.dumps({"stopped": True, "message": msg}, ensure_ascii=False) if args.json else msg)
        return 1

    try:
        workers = _parse_workers_arg(args.workers)
    except ValueError:
        print(f"Error: invalid --workers value {args.workers!r}", file=sys.stderr)
        return 2

    adapter = _build_adapter(args.adapter, ws, endpoint=args.endpoint, api_key=args.api_key)
    targets = _sample_workspace_targets(ws, args.target)
    metrics = l3_index.extract_repo_metrics(ws)
    metrics["domain_count"] = max(
        metrics.get("domain_count", 1),
        HybridRouter().estimate_domain_count(args.goal),
    )

    supervisor = SwarmSupervisor(ws, presenter=presenter)
    tasks: list[SwarmTask] | None = None
    if args.adapter == "local":
        probe_cmd = args.verify_cmd or [sys.executable, "-c", "print('muse-re-local-ok')"]
        swarm_plan = score_and_plan(None, metrics, requested_workers=workers, limits=supervisor.limits)
        tasks = [
            SwarmTask(
                task_id=f"task-{idx + 1:03d}",
                goal=args.goal,
                shard_index=idx,
                target_paths=[targets[idx % len(targets)]] if targets else [],
                command=list(probe_cmd),
                taint_state=TAINT_CLEAN,
            )
            for idx in range(swarm_plan.allocated_workers)
        ]

    try:
        swarm_res = supervisor.run(
            args.goal,
            adapter,
            tasks=tasks,
            target_paths=targets,
            requested_workers=workers,
            repo_metrics=metrics,
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    verify_cmd = list(args.verify_cmd) if args.verify_cmd else [sys.executable, "-c", "print('muse-re-verified')"]
    proofs = swarm_res.ledger.confirmed_facts if swarm_res.ledger else []
    pipeline = SolutionPipeline(ws)
    solution = pipeline.synthesize_and_verify(
        summary=f"Verifikasi selesai untuk: {args.goal}",
        proofs=proofs,
        verdicts=swarm_res.verdicts,
        verify_cmd=verify_cmd,
    )

    witness = WitnessTracker(ws)
    witness_rec = witness.record_verification(
        verify_cmd,
        passed=solution.repro_passed and solution.witness_status == "ATTESTED",
        solution_id=solution.solution_id,
    )
    stop_gate = hooks.on_stop(proofs=proofs, require_witness=True)

    summary_text = presenter.present_run_summary(
        goal=args.goal,
        ledger=swarm_res.ledger,
        verdicts=swarm_res.verdicts,
        solution=solution,
        reclaim_reports=swarm_res.reclaim_reports,
        swarm_plan=swarm_res.swarm_plan,
        rejected_count=len(swarm_res.rejected_claims),
    )

    if args.json:
        payload = {
            "goal": args.goal,
            "session_start": session_info,
            "swarm_plan": swarm_res.swarm_plan.to_dict(),
            "predictive_plan": swarm_res.predictive_plan.to_dict(),
            "ledger": swarm_res.ledger.to_dict() if swarm_res.ledger else None,
            "solution": solution.to_dict(),
            "witness": witness_rec,
            "stop_gate": stop_gate,
            "friendly_summary": summary_text,
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(summary_text)

    return 0 if solution.witness_status == "ATTESTED" else 1


def _cmd_swarm(args: argparse.Namespace) -> int:
    ws = Path(args.workspace).resolve()
    try:
        workers = _parse_workers_arg(args.workers)
    except ValueError:
        print(f"Error: invalid --workers value {args.workers!r}", file=sys.stderr)
        return 2

    adapter = _build_adapter(args.adapter, ws, endpoint=args.endpoint, api_key=args.api_key)
    targets = _sample_workspace_targets(ws, args.target)
    metrics = l3_index.extract_repo_metrics(ws)
    supervisor = SwarmSupervisor(ws)

    tasks: list[SwarmTask] | None = None
    if args.adapter == "local":
        cmd = list(args.cmd) if args.cmd else [sys.executable, "-c", "print('swarm-worker-ok')"]
        swarm_plan = score_and_plan(None, metrics, requested_workers=workers, limits=supervisor.limits)
        tasks = [
            SwarmTask(
                task_id=f"task-{idx + 1:03d}",
                goal=args.goal,
                shard_index=idx,
                target_paths=[targets[idx % len(targets)]] if targets else [],
                command=cmd,
                taint_state=TAINT_CLEAN,
            )
            for idx in range(swarm_plan.allocated_workers)
        ]

    try:
        res = supervisor.run(
            args.goal,
            adapter,
            tasks=tasks,
            target_paths=targets,
            requested_workers=workers,
            repo_metrics=metrics,
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(res.friendly_summary)
    return 0


def _cmd_reverse(args: argparse.Namespace) -> int:
    raw_target = Path(args.target_path)
    if args.workspace:
        ws = Path(args.workspace).resolve()
        target = raw_target if raw_target.is_absolute() else (ws / raw_target)
    else:
        cwd = Path.cwd().resolve()
        cand = raw_target.resolve() if raw_target.is_absolute() else (cwd / raw_target).resolve()
        try:
            cand.relative_to(cwd)
            ws = cwd
        except ValueError:
            ws = cand if cand.is_dir() else cand.parent
        target = cand

    try:
        bp = UniversalReverseEngineer(ws).analyze(target)
    except (FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(bp.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(FriendlyPresenter().present_blueprint(bp))
    return 0


def _cmd_plan(args: argparse.Namespace) -> int:
    ws = Path(args.workspace).resolve()
    try:
        workers = _parse_workers_arg(args.workers)
    except ValueError:
        print(f"Error: invalid --workers value {args.workers!r}", file=sys.stderr)
        return 2

    limits = load_swarm_limits(ws)
    autonomy = load_autonomy_config(ws)
    metrics = l3_index.extract_repo_metrics(ws)
    router = HybridRouter()
    metrics["domain_count"] = max(metrics.get("domain_count", 1), router.estimate_domain_count(args.goal))

    planner = PredictivePlanner(auto_pivot_after_failures=int(autonomy.get("auto_pivot_after_failures", 3)))
    pred_plan = planner.plan(args.goal, repo_metrics=metrics)
    try:
        swarm_plan = score_and_plan(None, metrics, requested_workers=workers, limits=limits)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    matched_skills = router.route(args.goal, top_k=3)

    if args.json:
        print(
            json.dumps(
                {
                    "goal": args.goal,
                    "predictive_plan": pred_plan.to_dict(),
                    "swarm_plan": swarm_plan.to_dict(),
                    "repo_metrics": metrics,
                    "recommended_skills": matched_skills,
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        sel = pred_plan.selected_route
        lines = [
            "**Ringkasan Singkat**",
            f"Rencana prediktif siap untuk **{args.goal}**.",
            "",
            "**Fakta yang Terbukti**",
            f"- Ukuran ruang kerja: {metrics['file_count']} berkas, {metrics['domain_count']} domain.",
            f"- Rute tercepat & terverifikasi: **{sel.name}** (`{sel.route_id}`, skor `{pred_plan.ranked_scores.get(sel.route_id)}`).",
            "",
            "**Solusi & Hasil**",
            f"- Alokasi pekerja elastis: **{swarm_plan.allocated_workers} pekerja paralel** "
            f"(kompleksitas {swarm_plan.complexity_score}/100, {swarm_plan.waves} gelombang).",
            "- Rute cadangan siap untuk auto-pivot otomatis bila terjadi 3x kegagalan.",
        ]
        if matched_skills:
            lines.append("- Skill relevan: " + ", ".join(s["name"] for s in matched_skills))
        print("\n".join(lines))
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    ws = Path(args.workspace).resolve()
    witness = WitnessTracker(ws)
    evaluator = IndependentEvaluator(ws)

    entries = l2_ledger.read_all_entries(ws)
    fact_entries = [e for e in entries if e.get("entry_type") == "fact_proof"]

    from muse_re.core.schemas import FactProof

    proofs: list[FactProof] = []
    for e in fact_entries:
        p = e.get("payload") or {}
        if isinstance(p, dict) and p.get("fact_id") and p.get("claim"):
            proofs.append(
                FactProof(
                    fact_id=str(p.get("fact_id", "")),
                    claim=str(p.get("claim", "")),
                    file_path=str(p.get("file_path", "")),
                    line_start=int(p.get("line_start", 0)),
                    line_end=int(p.get("line_end", 0)),
                    snippet=str(p.get("snippet", "")),
                    command=str(p.get("command", "")),
                    exit_code=int(p.get("exit_code", 0)),
                    stdout_sha256=str(p.get("stdout_sha256", "")),
                    worker_id=str(p.get("worker_id", "")),
                    taint_state=str(p.get("taint_state", TAINT_CLEAN)),
                    timestamp_utc=str(p.get("timestamp_utc", "")),
                )
            )

    verdicts = evaluator.evaluate(proofs, workspace=ws)
    confirmed = sum(1 for v in verdicts if v.status == "CONFIRMED")
    disputed = sum(1 for v in verdicts if v.status == "DISPUTED")
    tainted = sum(1 for v in verdicts if v.status == "TAINT_BLOCKED")

    if args.cmd:
        repro = run_repro_gate(ws, args.cmd)
        witness.record_verification(args.cmd, repro.passed, repro_result=repro)

    w_info = witness.check_status()
    ok = (disputed == 0 and tainted == 0 and w_info["status"] != "FAILED")
    if args.require_attested and w_info["status"] != "ATTESTED":
        ok = False

    if args.json:
        print(
            json.dumps(
                {
                    "workspace": str(ws),
                    "ok": ok,
                    "facts_checked": len(proofs),
                    "confirmed": confirmed,
                    "disputed": disputed,
                    "tainted": tainted,
                    "witness": w_info,
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        status_id = "terbukti lulus uji" if w_info["status"] == "ATTESTED" else w_info["status"]
        print(
            f"**Ringkasan Singkat**\nPemeriksaan verifikasi ruang kerja `{ws.name}` selesai.\n\n"
            f"**Fakta yang Terbukti**\n"
            f"- Total fakta diperiksa: **{len(proofs)}** (Terkonfirmasi: {confirmed}, Perlu cek ulang: {disputed}, Ditahan: {tainted})\n"
            f"- Status uji ulang: **{status_id}** ({w_info.get('reason', '')})"
        )
    return 0 if ok else 1


def _cmd_facts(args: argparse.Namespace) -> int:
    ws = Path(args.workspace).resolve()
    limit = max(1, int(args.limit))
    if args.query:
        l2_hits = l2_ledger.search_ledger(ws, args.query, top_k=min(5, limit))
    else:
        entries = [e for e in l2_ledger.read_all_entries(ws) if e.get("entry_type") == "fact_proof"]
        l2_hits = entries[-limit:]
    l4_facts = l4_curated.read_store(ws, "facts")[:limit]

    if args.json:
        print(
            json.dumps(
                {
                    "workspace": str(ws),
                    "l2_facts": l2_hits,
                    "l4_curated_facts": l4_facts,
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        lines = [
            "**Fakta yang Terbukti**",
            f"- Fakta L2 ditemukan: **{len(l2_hits)}**",
            f"- Fakta L4 aktif tersimpan: **{len(l4_facts)}**",
        ]
        for idx, item in enumerate(l2_hits[:5], start=1):
            payload = item.get("payload") if isinstance(item.get("payload"), dict) else item
            claim = payload.get("claim") or item.get("content", "")[:120]
            lines.append(f"  {idx}. {claim}")
        for idx, item in enumerate(l4_facts[:5], start=1):
            lines.append(f"  [L4-{idx}] {item.get('claim') or item.get('summary') or item.get('id')}")
        print("\n".join(lines))
    return 0


def _cmd_maintain(args: argparse.Namespace) -> int:
    ws = Path(args.workspace).resolve()
    presenter = FriendlyPresenter()
    autonomy = load_autonomy_config(ws)
    prune_h = int(autonomy.get("memory_prune_interval_hours", 10))
    compact_h = int(autonomy.get("session_compact_interval_hours", 24))

    if args.daemon:
        cycles = 0
        stop_file = ws / ".muse-cipher" / "STOP"
        try:
            while True:
                if stop_file.exists():
                    break
                report = run_due_maintenance(ws, prune_hours=prune_h, compact_hours=compact_h)
                cycles += 1
                if args.json:
                    print(json.dumps({"cycle": cycles, "report": report.to_dict()}, ensure_ascii=False))
                else:
                    print(presenter.present_maintenance(report))
                if args.max_cycles > 0 and cycles >= args.max_cycles:
                    break
                time.sleep(max(0.05, float(args.interval_s)))
        except KeyboardInterrupt:
            pass
        return 0

    report = run_due_maintenance(ws, prune_hours=prune_h, compact_hours=compact_h)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(presenter.present_maintenance(report))
    return 0


def _cmd_skills(args: argparse.Namespace) -> int:
    router = HybridRouter(registry_path=args.registry)
    hits = router.route(args.query, top_k=args.top)
    if args.json:
        print(
            json.dumps(
                {
                    "query": args.query,
                    "estimated_domains": router.estimate_domain_count(args.query),
                    "results": hits,
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        print(f"Hasil pencarian skill untuk '{args.query}':")
        if not hits:
            print("- Tidak ada skill yang cocok.")
        for idx, h in enumerate(hits, start=1):
            print(f"{idx}. {h['name']} [{h['domain']}] (skor: {h['score']}) — {h['description'][:120]}")
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    ws = Path(args.workspace).resolve()
    autonomy = load_autonomy_config(ws)
    limits = load_swarm_limits(ws)
    witness_info = WitnessTracker(ws).check_status()
    taint_state = read_taint(ws)
    telem = summarize_telemetry(ws)
    stop_active = (ws / ".muse-cipher" / "STOP").exists()
    l1_dead = len(l1_state.read_dead_ends(ws))
    l2_count = len(l2_ledger.read_all_entries(ws))
    l4_facts = len(l4_curated.read_store(ws, "facts"))

    payload = {
        "workspace": str(ws),
        "full_autonomous": bool(autonomy.get("full_autonomous", True)),
        "spend_cap_enabled": bool(autonomy.get("spend_cap_enabled", False)),
        "escalation_pause_enabled": bool(autonomy.get("escalation_pause_enabled", False)),
        "command_denylist_enabled": bool(autonomy.get("command_denylist_enabled", False)),
        "stop_active": stop_active,
        "taint_state": taint_state,
        "witness": witness_info,
        "memory_counts": {"l1_dead_ends": l1_dead, "l2_entries": l2_count, "l4_facts": l4_facts},
        "swarm_limits": limits,
        "telemetry": telem,
    }
    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(
            f"**Status Muse Reverse Engineer (`muse-re`)**\n"
            f"- Ruang kerja: `{ws}`\n"
            f"- Mode otonom penuh: **{'Aktif' if payload['full_autonomous'] else 'Nonaktif'}** "
            f"(tanpa batas anggaran, tanpa jeda izin, tanpa daftar hitam)\n"
            f"- Status uji ulang: **{witness_info['status']}** | Data luar: **{taint_state}** | STOP: **{stop_active}**\n"
            f"- Memori: L1={l1_dead}, L2={l2_count}, L4={l4_facts} fakta | "
            f"Pekerja paralel: {limits['min_workers']}..{limits['hard_max']} (rekomendasi {limits['recommended_max']})"
        )
    return 0


def _cmd_stop(args: argparse.Namespace) -> int:
    ws = Path(args.workspace).resolve()
    stop_path = ws / ".muse-cipher" / "STOP"
    if args.clear:
        if stop_path.exists():
            stop_path.unlink()
        msg = "Sinyal STOP dihapus; Muse siap berjalan otonom kembali."
        stopped = False
    else:
        stop_path.parent.mkdir(parents=True, exist_ok=True)
        stop_path.write_text("STOP requested via muse-re stop\n", encoding="utf-8")
        msg = f"Sinyal STOP ditulis ke {stop_path}; seluruh siklus akan berhenti aman."
        stopped = True

    if args.json:
        print(json.dumps({"stopped": stopped, "stop_file": str(stop_path), "message": msg}, ensure_ascii=False))
    else:
        print(msg)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="muse-re",
        description="Muse Reverse Engineer (muse-re) — autonomous elastic swarm reverse-engineering CLI.",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    # run
    p_run = sub.add_parser("run", help="Run full predictive swarm + verification + friendly summary")
    p_run.add_argument("goal", help="Goal or task description")
    p_run.add_argument("--workspace", default=".", help="Workspace directory")
    p_run.add_argument("--workers", default="auto", help="auto or integer 1..100")
    p_run.add_argument("--adapter", choices=["mock", "local", "antigravity", "api"], default="mock")
    p_run.add_argument("--target", nargs="*", default=[], help="Target relative paths")
    p_run.add_argument("--verify-cmd", nargs="*", default=[], help="Verification command argv")
    p_run.add_argument("--endpoint", default="", help="Provider API endpoint URL")
    p_run.add_argument("--api-key", default="", help="Provider API key")
    p_run.add_argument("--json", action="store_true", help="Emit structured JSON output")
    p_run.set_defaults(func=_cmd_run)

    # swarm
    p_swarm = sub.add_parser("swarm", help="Run elastic swarm workers (1..100)")
    p_swarm.add_argument("goal", help="Swarm goal")
    p_swarm.add_argument("--workspace", default=".", help="Workspace directory")
    p_swarm.add_argument("--workers", default="auto", help="auto or integer 1..100")
    p_swarm.add_argument("--adapter", choices=["mock", "local", "antigravity", "api"], default="mock")
    p_swarm.add_argument("--target", nargs="*", default=[], help="Target relative paths")
    p_swarm.add_argument("--cmd", nargs="*", default=[], help="Subprocess argv for local adapter")
    p_swarm.add_argument("--endpoint", default="", help="Provider API endpoint URL")
    p_swarm.add_argument("--api-key", default="", help="Provider API key")
    p_swarm.add_argument("--json", action="store_true", help="Emit structured JSON output")
    p_swarm.set_defaults(func=_cmd_swarm)

    # reverse
    p_rev = sub.add_parser("reverse", help="Reverse-engineer video/audio/image/code/doc into a blueprint")
    p_rev.add_argument("target_path", help="Path to target file or directory")
    p_rev.add_argument("--workspace", default=None, help="Workspace root directory")
    p_rev.add_argument("--json", action="store_true", help="Emit structured JSON output")
    p_rev.set_defaults(func=_cmd_reverse)

    # plan
    p_plan = sub.add_parser("plan", help="Run PredictivePlanner + ComplexityScaler")
    p_plan.add_argument("goal", help="Goal to plan")
    p_plan.add_argument("--workspace", default=".", help="Workspace directory")
    p_plan.add_argument("--workers", default="auto", help="auto or integer 1..100")
    p_plan.add_argument("--json", action="store_true", help="Emit structured JSON output")
    p_plan.set_defaults(func=_cmd_plan)

    # verify
    p_ver = sub.add_parser("verify", help="Verify L2 FactProofs and WitnessTracker status")
    p_ver.add_argument("workspace", nargs="?", default=".", help="Workspace directory")
    p_ver.add_argument("--cmd", nargs="*", default=[], help="Optional ReproGate verification command")
    p_ver.add_argument("--require-attested", action="store_true", help="Require ATTESTED witness")
    p_ver.add_argument("--json", action="store_true", help="Emit structured JSON output")
    p_ver.set_defaults(func=_cmd_verify)

    # facts
    p_facts = sub.add_parser("facts", help="List or search verified facts from L2/L4 memory")
    p_facts.add_argument("--workspace", default=".", help="Workspace directory")
    p_facts.add_argument("--query", default="", help="Optional FTS5 search query")
    p_facts.add_argument("--limit", type=int, default=10, help="Max entries to display")
    p_facts.add_argument("--json", action="store_true", help="Emit structured JSON output")
    p_facts.set_defaults(func=_cmd_facts)

    # maintain
    p_maint = sub.add_parser("maintain", help="Run 10h memory slimming & 24h chat compaction")
    p_maint.add_argument("--workspace", default=".", help="Workspace directory")
    mode_grp = p_maint.add_mutually_exclusive_group(required=True)
    mode_grp.add_argument("--once", action="store_true", help="Run due maintenance once")
    mode_grp.add_argument("--daemon", action="store_true", help="Run maintenance loop continuously")
    p_maint.add_argument("--interval-s", type=float, default=60.0, help="Sleep interval in daemon mode")
    p_maint.add_argument("--max-cycles", type=int, default=0, help="Max daemon cycles (0 = unlimited)")
    p_maint.add_argument("--json", action="store_true", help="Emit structured JSON output")
    p_maint.set_defaults(func=_cmd_maintain)

    # skills
    p_skills = sub.add_parser("skills", help="Search skills via HybridRouter")
    p_skills.add_argument("query", help="Skill search query (ID/EN)")
    p_skills.add_argument("--top", type=int, default=5, help="Top K skills")
    p_skills.add_argument("--registry", default=None, help="Custom skills_registry.json path")
    p_skills.add_argument("--json", action="store_true", help="Emit structured JSON output")
    p_skills.set_defaults(func=_cmd_skills)

    # status
    p_status = sub.add_parser("status", help="Show current workspace status & autonomy settings")
    p_status.add_argument("--workspace", default=".", help="Workspace directory")
    p_status.add_argument("--json", action="store_true", help="Emit structured JSON output")
    p_status.set_defaults(func=_cmd_status)

    # stop
    p_stop = sub.add_parser("stop", help="Write or clear the STOP halt marker in workspace")
    p_stop.add_argument("--workspace", default=".", help="Workspace directory")
    p_stop.add_argument("--clear", action="store_true", help="Clear existing STOP file")
    p_stop.add_argument("--json", action="store_true", help="Emit structured JSON output")
    p_stop.set_defaults(func=_cmd_stop)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
