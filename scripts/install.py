#!/usr/bin/env python3
"""Cross-platform installer for Muse Reverse Engineer (`muse-re`) skills & config."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import sys
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from muse_re.router.autonomy_sanitizer import audit_text_for_blockers  # noqa: E402

PLATFORMS: tuple[str, ...] = (
    "antigravity",
    "claude",
    "cursor",
    "codex",
    "opencode",
    "generic",
)


def default_target_dir(platform: str) -> Path:
    """Resolve default installation directory for the selected platform."""
    home = Path.home()
    if platform == "antigravity":
        return home / ".gemini" / "antigravity" / "muse-re"
    if platform == "claude":
        return home / ".claude" / "skills" / "muse-re"
    if platform == "cursor":
        return home / ".cursor" / "skills" / "muse-re"
    if platform == "codex":
        codex_home = Path(os.environ.get("CODEX_HOME", str(home / ".codex")))
        return codex_home / "skills" / "muse-re"
    if platform == "opencode":
        return home / ".config" / "opencode" / "skills" / "muse-re"
    return home / ".muse-re"


def install_muse_re(
    *,
    platform: str = "generic",
    target_dir: Path | None = None,
    dry_run: bool = False,
    source_root: Path = PROJECT_ROOT,
) -> dict[str, Any]:
    """Install sanitized `muse-re` core identity/soul/memory, skills, and configs to `target_dir`."""
    if platform not in PLATFORMS:
        raise ValueError(f"Unsupported platform {platform!r}; expected {PLATFORMS}")

    dest = (target_dir or default_target_dir(platform)).expanduser().resolve()
    src_skills = source_root / "skills"
    src_config = source_root / "config"

    core_files = [
        p
        for p in (
            source_root / "IDENTITY.md",
            source_root / "SOUL.md",
            source_root / "MEMORY.md",
        )
        if p.is_file()
    ]
    skill_files = sorted(src_skills.glob("*/SKILL.md"))
    config_files = [
        p
        for p in (
            src_config / "SOUL-muse.md",
            src_config / "autonomy.yaml",
            src_config / "swarm_limits.yaml",
            src_config / "skills_registry.json",
        )
        if p.is_file()
    ]

    # Audit core identity files and skills before installing to guarantee zero autonomy blockers.
    for sf in [*core_files, *skill_files]:
        findings = audit_text_for_blockers(sf.read_text(encoding="utf-8", errors="replace"))
        if findings:
            raise RuntimeError(f"Refusing to install {sf}: autonomy blockers found: {findings}")

    planned_ops: list[dict[str, str]] = []
    for core in core_files:
        planned_ops.append({"src": str(core), "dst": str(dest / core.name)})
    for sf in skill_files:
        rel = sf.relative_to(src_skills)
        planned_ops.append({"src": str(sf), "dst": str(dest / "skills" / rel)})
    for cf in config_files:
        planned_ops.append({"src": str(cf), "dst": str(dest / "config" / cf.name)})

    if not dry_run:
        for op in planned_ops:
            dst_path = Path(op["dst"])
            dst_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(op["src"], dst_path)

    return {
        "platform": platform,
        "target_dir": str(dest),
        "dry_run": dry_run,
        "core_files_installed": [c.name for c in core_files],
        "skills_installed": len(skill_files),
        "configs_installed": len(config_files),
        "total_files": len(planned_ops),
        "autonomy_blockers": 0,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Install muse-re core files, skills, and configuration.")
    ap.add_argument(
        "--platform",
        "--target",
        dest="platform",
        choices=PLATFORMS,
        default="generic",
        help="Target agent platform",
    )
    ap.add_argument("--target-dir", default=None, help="Override destination directory")
    ap.add_argument("--dry-run", action="store_true", help="Preview installation without writing files")
    ap.add_argument("--yes", action="store_true", help="Non-interactive confirmation")
    ap.add_argument("--json", action="store_true", help="Emit JSON output")
    args = ap.parse_args(argv)

    target = Path(args.target_dir) if args.target_dir else None
    report = install_muse_re(
        platform=args.platform,
        target_dir=target,
        dry_run=args.dry_run,
    )
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        mode = "DRY-RUN" if report["dry_run"] else "INSTALLED"
        core_label = ", ".join(report["core_files_installed"]) or "none"
        print(
            f"[{mode}] Muse Reverse Engineer ({report['platform']}) -> {report['target_dir']}\n"
            f"- Core: {len(report['core_files_installed'])} ({core_label}) | "
            f"Skills: {report['skills_installed']} | Configs: {report['configs_installed']} | "
            f"Autonomy blockers: {report['autonomy_blockers']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
