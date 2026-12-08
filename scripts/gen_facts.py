#!/usr/bin/env python3
"""Truth Layer generator (`facts.json`) and `--check` validator for `muse-re`."""

from __future__ import annotations

import argparse
import datetime
import json
from pathlib import Path
import re
import sys
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from muse_re.cli import build_parser  # noqa: E402
from muse_re.core.config_loader import (  # noqa: E402
    load_autonomy_config,
    load_swarm_limits,
)
from muse_re.router.autonomy_sanitizer import (  # noqa: E402
    audit_object_for_blockers,
    audit_text_for_blockers,
)


def _utc_now_iso() -> str:
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def _read_version(repo: Path) -> str:
    pyproj = repo / "pyproject.toml"
    if pyproj.is_file():
        txt = pyproj.read_text(encoding="utf-8", errors="replace")
        m = re.search(r'^version\s*=\s*"([^"]+)"', txt, re.M)
        if m:
            return m.group(1)
    return "0.1.0"


def compute_facts(repo: Path) -> dict[str, Any]:
    """Compute machine-verified repository metrics directly from files and modules."""
    reg_path = repo / "config" / "skills_registry.json"
    if not reg_path.is_file():
        raise FileNotFoundError(
            f"Missing {reg_path}; run `python3 scripts/migrate_skills.py` first"
        )
    registry = json.loads(reg_path.read_text(encoding="utf-8"))
    skills_list = registry.get("skills", [])
    by_type: dict[str, int] = {}
    for item in skills_list:
        t = str(item.get("type") or "other")
        by_type[t] = by_type.get(t, 0) + 1

    local_skill_mds = sorted((repo / "skills").glob("*/SKILL.md"))
    blocker_findings: list[str] = []
    for md in sorted((repo / "skills").rglob("*.md")):
        blocker_findings.extend(
            audit_text_for_blockers(md.read_text(encoding="utf-8", errors="replace"))
        )
    blocker_findings.extend(audit_object_for_blockers(registry))

    autonomy = load_autonomy_config(repo / "config")
    limits = load_swarm_limits(repo / "config")

    # Inspect CLI subcommands directly from argparse parser.
    parser = build_parser()
    subcommands: list[str] = []
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            subcommands = sorted(action.choices.keys())
            break

    test_files = sorted((repo / "tests").glob("test_*.py")) if (repo / "tests").is_dir() else []

    return {
        "generated_at": _utc_now_iso(),
        "project": "muse-reverse-engineer",
        "version": _read_version(repo),
        "skills_local_count": len(local_skill_mds),
        "skills_registry_total": len(skills_list),
        "skills_original_count": by_type.get("original", 0),
        "skills_listed_count": by_type.get("listed", 0),
        "skills_lumitome_count": by_type.get("lumitome-reference", 0),
        "autonomy_blockers_count": len(blocker_findings),
        "full_autonomous": bool(autonomy.get("full_autonomous", True)),
        "spend_cap_enabled": bool(autonomy.get("spend_cap_enabled", False)),
        "escalation_pause_enabled": bool(autonomy.get("escalation_pause_enabled", False)),
        "command_denylist_enabled": bool(autonomy.get("command_denylist_enabled", False)),
        "auto_pivot_after_failures": int(autonomy.get("auto_pivot_after_failures", 3)),
        "memory_prune_interval_hours": int(autonomy.get("memory_prune_interval_hours", 10)),
        "session_compact_interval_hours": int(autonomy.get("session_compact_interval_hours", 24)),
        "swarm_min_workers": int(limits.get("min_workers", 1)),
        "swarm_recommended_max": int(limits.get("recommended_max", 60)),
        "swarm_hard_max": int(limits.get("hard_max", 100)),
        "swarm_wave_size": int(limits.get("wave_size", 25)),
        "swarm_max_concurrent_procs": int(limits.get("max_concurrent_procs", 24)),
        "max_digest_bytes": int(limits.get("max_digest_bytes", 8192)),
        "cli_subcommands": subcommands,
        "test_files_count": len(test_files),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Generate or verify muse-re Truth Layer facts.json")
    ap.add_argument("--repo", default=str(PROJECT_ROOT), help="Repository root")
    ap.add_argument("--out", default=None, help="Output facts.json path")
    ap.add_argument("--check", action="store_true", help="Compare stored facts.json with fresh computation")
    args = ap.parse_args(argv)

    repo = Path(args.repo).resolve()
    out_path = Path(args.out).resolve() if args.out else (repo / "facts.json")
    fresh = compute_facts(repo)

    if args.check:
        if not out_path.is_file():
            print(f"MISSING: {out_path} does not exist; run gen_facts.py first", file=sys.stderr)
            return 2
        stored = json.loads(out_path.read_text(encoding="utf-8"))
        stored_cmp = dict(stored)
        stored_cmp.pop("generated_at", None)
        fresh_cmp = dict(fresh)
        fresh_cmp.pop("generated_at", None)

        mismatches = []
        for k in sorted(set(stored_cmp) | set(fresh_cmp)):
            if stored_cmp.get(k) != fresh_cmp.get(k):
                mismatches.append(f"{k}: stored={stored_cmp.get(k)!r} != fresh={fresh_cmp.get(k)!r}")
        if mismatches:
            print("FACTS MISMATCH:")
            for m in mismatches:
                print(f"  - {m}")
            return 1
        print(
            f"FACTS OK: {out_path.name} matches repo "
            f"(registry={fresh['skills_registry_total']}, local_skills={fresh['skills_local_count']}, "
            f"blockers={fresh['autonomy_blockers_count']}, tests={fresh['test_files_count']})"
        )
        return 0

    out_path.write_text(json.dumps(fresh, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(
        f"Wrote {out_path}: registry={fresh['skills_registry_total']}, "
        f"local_skills={fresh['skills_local_count']}, blockers={fresh['autonomy_blockers_count']}, "
        f"tests={fresh['test_files_count']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
