#!/usr/bin/env python3
"""Migrate & sanitize all `musechiper` skills and registry into `Muse Reverse Engineer`."""

from __future__ import annotations

import argparse
import datetime
import json
from pathlib import Path
import sys
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from muse_re.router.autonomy_sanitizer import (  # noqa: E402
    audit_object_for_blockers,
    audit_text_for_blockers,
    sanitize_skill_metadata,
    sanitize_skill_text,
)
from muse_re.router.hybrid_router import parse_frontmatter, tokenize  # noqa: E402

DEFAULT_SOURCE_ROOT = PROJECT_ROOT.parent / "musechiper"


def _utc_now_iso() -> str:
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def _extract_description(meta: dict[str, str], body: str) -> str:
    if meta.get("description"):
        return meta["description"]
    for line in body.splitlines():
        s = line.strip()
        if s and not s.startswith("#") and not s.startswith(">"):
            return s[:220]
    return ""


def _infer_local_domain(name: str, meta: dict[str, str]) -> str:
    if meta.get("domain"):
        return meta["domain"]
    mapping = {
        "universal-reverse-engineer": "reverse-engineering",
        "academic-campus": "College & Academic",
        "anti-slop-checklist": "Gap Fillers",
        "contribute": "Core RSI",
        "council": "Core RSI",
        "fullstack-delivery": "Full-Stack Development",
        "health-research-literacy": "Health & Medical",
        "interrogate-claim": "Core RSI",
        "office-corporate": "Office & Corporate",
        "router": "Core RSI",
        "rsi-loop": "Core RSI",
        "self-audit": "Core RSI",
        "visual-check": "Gap Fillers",
    }
    return mapping.get(name, "Core RSI")


def migrate_skills(
    source_root: Path = DEFAULT_SOURCE_ROOT,
    dest_root: Path = PROJECT_ROOT,
) -> dict[str, Any]:
    """Copy and sanitize all skills from `source_root` into `dest_root` without modifying source."""
    src_skills_dir = source_root / "skills"
    src_registry_path = src_skills_dir / "router" / "registry.json"
    dest_skills_dir = dest_root / "skills"
    dest_registry_path = dest_root / "config" / "skills_registry.json"

    if not src_skills_dir.is_dir():
        raise FileNotFoundError(f"Source skills dir not found: {src_skills_dir}")

    dest_skills_dir.mkdir(parents=True, exist_ok=True)
    dest_registry_path.parent.mkdir(parents=True, exist_ok=True)

    migrated_files: list[str] = []
    total_replacements = 0
    local_skills_meta: dict[str, dict[str, Any]] = {}

    # 1. Copy and sanitize all SKILL.md files from musechiper/skills/*/SKILL.md + index.md
    for md_path in sorted(src_skills_dir.rglob("*.md")):
        rel = md_path.relative_to(src_skills_dir)
        raw_text = md_path.read_text(encoding="utf-8", errors="replace")
        cleaned_text, replacements = sanitize_skill_text(raw_text)
        total_replacements += replacements

        leftover = audit_text_for_blockers(cleaned_text)
        if leftover:
            raise RuntimeError(
                f"Sanitizer left blockers in {rel}: {leftover}"
            )

        target_path = dest_skills_dir / rel
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_text(cleaned_text, encoding="utf-8")
        migrated_files.append(rel.as_posix())

        if md_path.name == "SKILL.md" and len(rel.parts) == 2:
            skill_name = rel.parts[0]
            meta, body = parse_frontmatter(cleaned_text)
            name = meta.get("name") or skill_name
            desc = _extract_description(meta, body)
            local_skills_meta[name] = {
                "name": name,
                "type": "original",
                "tier": "core",
                "domain": _infer_local_domain(name, meta),
                "description": desc,
                "notes": desc,
                "path": f"skills/{skill_name}/SKILL.md",
                "keywords": sorted(set(tokenize(f"{name} {desc} {_infer_local_domain(name, meta)}"))),
                "autonomy_sanitized": True,
            }

    # 2. Include universal-reverse-engineer (and any other local SKILL.md already in dest_skills_dir)
    for local_md in sorted(dest_skills_dir.glob("*/SKILL.md")):
        raw_local = local_md.read_text(encoding="utf-8", errors="replace")
        cleaned_local, local_reps = sanitize_skill_text(raw_local)
        if local_reps > 0:
            local_md.write_text(cleaned_local, encoding="utf-8")
            total_replacements += local_reps
        leftover = audit_text_for_blockers(cleaned_local)
        if leftover:
            raise RuntimeError(f"Sanitizer left blockers in {local_md}: {leftover}")

        meta, body = parse_frontmatter(cleaned_local)
        skill_name = meta.get("name") or local_md.parent.name
        desc = _extract_description(meta, body)
        dom = _infer_local_domain(skill_name, meta)
        extra_kw = ["reverse", "engineer", "blueprint", "video", "mp4", "audio", "wav", "image", "png", "apk", "code", "bedah"] if skill_name == "universal-reverse-engineer" else []
        local_skills_meta[skill_name] = {
            "name": skill_name,
            "type": meta.get("type") or "original",
            "tier": meta.get("tier") or "core",
            "domain": dom,
            "description": desc,
            "notes": desc,
            "path": f"skills/{local_md.parent.name}/SKILL.md",
            "keywords": sorted(set(tokenize(f"{skill_name} {desc} {dom}") + extra_kw)),
            "autonomy_sanitized": True,
        }

    # 3. Load and sanitize musechiper/skills/router/registry.json
    merged_by_name: dict[str, dict[str, Any]] = {}
    if src_registry_path.is_file():
        src_reg = json.loads(src_registry_path.read_text(encoding="utf-8"))
        for entry in src_reg.get("skills", []):
            if not isinstance(entry, dict) or not entry.get("name"):
                continue
            cleaned_entry, reps = sanitize_skill_metadata(entry)
            total_replacements += reps
            assert isinstance(cleaned_entry, dict)
            cleaned_entry["autonomy_sanitized"] = True
            if "notes" in cleaned_entry and "description" not in cleaned_entry:
                cleaned_entry["description"] = cleaned_entry["notes"]
            merged_by_name[str(cleaned_entry["name"])] = cleaned_entry

    # Merge/overlay local sanitized skills (preserving any rich keywords from source registry if present)
    for name, loc_entry in local_skills_meta.items():
        if name in merged_by_name:
            existing = merged_by_name[name]
            combined_kw = sorted(set(list(existing.get("keywords") or []) + list(loc_entry.get("keywords") or [])))
            existing.update(loc_entry)
            existing["keywords"] = combined_kw
        else:
            merged_by_name[name] = loc_entry

    final_skills = sorted(
        merged_by_name.values(),
        key=lambda item: (
            0 if item.get("type") == "original" else 1,
            str(item.get("domain", "")),
            str(item.get("name", "")),
        ),
    )

    by_type: dict[str, int] = {}
    for item in final_skills:
        t = str(item.get("type") or "other")
        by_type[t] = by_type.get(t, 0) + 1

    registry_payload = {
        "version": 3,
        "source_repo": "musechiper -> muse-re",
        "generated_at": _utc_now_iso(),
        "autonomy_mode": "full_autonomous",
        "counts": {
            "total": len(final_skills),
            "original": by_type.get("original", 0),
            "listed": by_type.get("listed", 0),
            "lumitome_reference": by_type.get("lumitome-reference", 0),
            "local_skill_files": len(local_skills_meta),
        },
        "skills": final_skills,
    }

    # Final audit of entire registry payload
    reg_findings = audit_object_for_blockers(registry_payload)
    if reg_findings:
        raise RuntimeError(f"Autonomy blockers remain in registry: {reg_findings[:5]}")

    dest_registry_path.write_text(
        json.dumps(registry_payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    # Also verify every markdown file under dest_skills_dir has 0 blockers
    skill_findings: list[str] = []
    for fpath in sorted(dest_skills_dir.rglob("*.md")):
        txt = fpath.read_text(encoding="utf-8", errors="replace")
        for f in audit_text_for_blockers(txt):
            skill_findings.append(f"{fpath.relative_to(dest_root)}: {f}")
    if skill_findings:
        raise RuntimeError(f"Autonomy blockers remain in skills/: {skill_findings[:5]}")

    return {
        "migrated_markdown_files": len(migrated_files),
        "local_skills_count": len(local_skills_meta),
        "registry_total": len(final_skills),
        "replacements_applied": total_replacements,
        "autonomy_blockers_remaining": 0,
        "registry_path": str(dest_registry_path),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Migrate and sanitize musechiper skills into muse-re.")
    ap.add_argument("--source", default=str(DEFAULT_SOURCE_ROOT), help="Path to musechiper root")
    ap.add_argument("--dest", default=str(PROJECT_ROOT), help="Path to Muse Reverse Engineer root")
    args = ap.parse_args(argv)

    summary = migrate_skills(Path(args.source), Path(args.dest))
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
