#!/usr/bin/env python3
"""Anti-drift check across `facts.json`, `config/*.yaml`, `skills_registry.json`, `README.md`, and `docs/TECHNICAL.md`."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from muse_re.core.config_loader import (  # noqa: E402
    load_autonomy_config,
    load_swarm_limits,
)
from muse_re.router.autonomy_sanitizer import (  # noqa: E402
    audit_object_for_blockers,
    audit_text_for_blockers,
)


def check_drift(repo: Path, facts_path: Path | None = None) -> list[str]:
    """Return list of drift mismatch descriptions (`[]` means zero drift)."""
    fpath = facts_path or (repo / "facts.json")
    if not fpath.is_file():
        return [f"missing facts file: {fpath}"]

    facts: dict[str, Any] = json.loads(fpath.read_text(encoding="utf-8"))
    problems: list[str] = []

    # 1. Cross-check config/autonomy.yaml
    autonomy = load_autonomy_config(repo / "config")
    for key in (
        "full_autonomous",
        "spend_cap_enabled",
        "escalation_pause_enabled",
        "command_denylist_enabled",
        "auto_pivot_after_failures",
        "memory_prune_interval_hours",
        "session_compact_interval_hours",
    ):
        if facts.get(key) != autonomy.get(key):
            problems.append(
                f"autonomy.yaml drift on {key}: facts={facts.get(key)!r} != yaml={autonomy.get(key)!r}"
            )

    # 2. Cross-check config/swarm_limits.yaml
    limits = load_swarm_limits(repo / "config")
    limit_map = {
        "swarm_min_workers": "min_workers",
        "swarm_recommended_max": "recommended_max",
        "swarm_hard_max": "hard_max",
        "swarm_wave_size": "wave_size",
        "swarm_max_concurrent_procs": "max_concurrent_procs",
        "max_digest_bytes": "max_digest_bytes",
    }
    for fact_key, yaml_key in limit_map.items():
        if facts.get(fact_key) != limits.get(yaml_key):
            problems.append(
                f"swarm_limits.yaml drift on {yaml_key}: facts={facts.get(fact_key)!r} != yaml={limits.get(yaml_key)!r}"
            )

    # 3. Cross-check config/skills_registry.json & 0 autonomy blockers
    reg_path = repo / "config" / "skills_registry.json"
    if not reg_path.is_file():
        problems.append(f"missing registry file: {reg_path}")
    else:
        reg = json.loads(reg_path.read_text(encoding="utf-8"))
        actual_total = len(reg.get("skills", []))
        if facts.get("skills_registry_total") != actual_total:
            problems.append(
                f"skills_registry.json total drift: facts={facts.get('skills_registry_total')} != actual={actual_total}"
            )
        reg_blockers = audit_object_for_blockers(reg)
        if reg_blockers:
            problems.append(f"autonomy blockers in skills_registry.json: {reg_blockers[:3]}")

    if facts.get("autonomy_blockers_count") != 0:
        problems.append(f"facts.json reports autonomy_blockers_count={facts.get('autonomy_blockers_count')} != 0")

    # 4. Cross-check README.md presence & Truth Layer figures across README.md + docs/TECHNICAL.md
    readme_path = repo / "README.md"
    tech_path = repo / "docs" / "TECHNICAL.md"
    if not readme_path.is_file():
        problems.append("missing README.md")
    else:
        doc_texts = [readme_path.read_text(encoding="utf-8", errors="replace")]
        if tech_path.is_file():
            doc_texts.append(tech_path.read_text(encoding="utf-8", errors="replace"))
        combined_doc_text = "\n".join(doc_texts)

        required_tokens = [
            str(facts.get("skills_registry_total")),
            str(facts.get("skills_local_count")),
            str(facts.get("swarm_recommended_max")),
            str(facts.get("swarm_hard_max")),
            str(facts.get("memory_prune_interval_hours")),
            str(facts.get("session_compact_interval_hours")),
        ]
        for tok in required_tokens:
            if tok not in combined_doc_text:
                problems.append(f"README.md / docs/TECHNICAL.md missing Truth Layer figure {tok!r}")

        # Check all CLI subcommands are documented across README.md + docs/TECHNICAL.md
        for cmd in facts.get("cli_subcommands", []):
            if f"`{cmd}`" not in combined_doc_text and f"muse-re {cmd}" not in combined_doc_text:
                problems.append(
                    f"README.md / docs/TECHNICAL.md missing CLI subcommand documentation for {cmd!r}"
                )

    # 5. Audit all skills/*.md for blockers
    skills_dir = repo / "skills"
    if skills_dir.is_dir():
        for md in sorted(skills_dir.rglob("*.md")):
            found = audit_text_for_blockers(md.read_text(encoding="utf-8", errors="replace"))
            if found:
                problems.append(f"autonomy blocker in {md.relative_to(repo)}: {found[:2]}")

    return problems


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Check anti-drift across facts.json, config/*.yaml, and README.md")
    ap.add_argument("--repo", default=str(PROJECT_ROOT), help="Repository root")
    ap.add_argument("--facts", default=None, help="Path to facts.json")
    args = ap.parse_args(argv)

    repo = Path(args.repo).resolve()
    facts_path = Path(args.facts).resolve() if args.facts else (repo / "facts.json")
    problems = check_drift(repo, facts_path)
    if problems:
        print(f"DRIFT FOUND ({len(problems)} issue(s)):")
        for p in problems:
            print(f"  - {p}")
        return 1

    facts = json.loads(facts_path.read_text(encoding="utf-8"))
    print(
        f"DRIFT OK: 0 mismatches (registry={facts['skills_registry_total']}, "
        f"local_skills={facts['skills_local_count']}, workers={facts['swarm_recommended_max']}/{facts['swarm_hard_max']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
