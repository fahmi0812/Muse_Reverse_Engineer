"""L3 Structural Map (<= 120 lines), git/codemem detection, and diff_guard baseline."""

from __future__ import annotations

import ast
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import threading
from typing import Any
import uuid

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".muse-cipher",
        "node_modules",
        ".tmp",
        "dist",
        "build",
        "__pycache__",
        ".venv",
        "venv",
        ".next",
        "target",
        ".cache",
        "coverage",
    }
)


def find_git_root(start_dir: str | Path) -> Path | None:
    """Walk upward from `start_dir` to locate `.git`; returns None outside git repos."""
    cur = Path(os.path.realpath(str(start_dir)))
    while True:
        if (cur / ".git").exists():
            return cur
        if cur.parent == cur:
            return None
        cur = cur.parent


def is_git_repo(workspace: str | Path) -> bool:
    """Return True if `workspace` lies inside a git repository."""
    return find_git_root(workspace) is not None


def codemem_available(workspace: str | Path) -> dict[str, Any]:
    """Detect git repo eligibility for AST/codemem tooling + stdlib AST fallback."""
    git_root = find_git_root(workspace)
    mcp_bin = shutil.which("codebase-memory-mcp")
    return {
        "in_git_repo": git_root is not None,
        "git_root": str(git_root) if git_root else None,
        "codemem_binary": mcp_bin,
        "ast_fallback_ready": True,
    }


def _extract_commands(ws: Path) -> list[str]:
    cmds: list[str] = []
    pkg = ws / "package.json"
    if pkg.is_file():
        try:
            data = json.loads(pkg.read_text(encoding="utf-8", errors="replace"))
            scripts = data.get("scripts")
            if isinstance(scripts, dict):
                for k, v in list(scripts.items())[:10]:
                    cmds.append(f"- `npm run {k}`: `{str(v).strip()[:75]}`")
        except (OSError, json.JSONDecodeError):
            pass

    pyproj = ws / "pyproject.toml"
    if pyproj.is_file() and len(cmds) < 16:
        try:
            txt = pyproj.read_text(encoding="utf-8", errors="replace")
            if "muse-re" in txt:
                cmds.append("- `muse-re` (CLI entrypoint in pyproject.toml)")
            if "pytest" in txt:
                cmds.append("- `pytest` (detected in pyproject.toml)")
        except OSError:
            pass

    makefile = ws / "Makefile"
    if makefile.is_file() and len(cmds) < 16:
        try:
            for line in makefile.read_text(encoding="utf-8", errors="replace").splitlines():
                m = re.match(r"^([a-zA-Z0-9_.-]+)\s*:", line)
                if m and not m.group(1).startswith("."):
                    cmds.append(f"- `make {m.group(1)}`")
                    if len(cmds) >= 16:
                        break
        except OSError:
            pass

    if (ws / "Cargo.toml").is_file() and len(cmds) < 16:
        cmds.append("- `cargo test` / `cargo check`")
    if (ws / "go.mod").is_file() and len(cmds) < 16:
        cmds.append("- `go test ./...`")
    return cmds[:16]


def generate_structural_map(
    workspace: str | Path,
    *,
    max_lines: int = 120,
    persist: bool = True,
) -> str:
    """Generate a compact <= 120-line L3 Structural Map without LLM narrative."""
    ws = Path(os.path.realpath(str(workspace)))
    cap = max(20, min(120, int(max_lines)))
    lines: list[str] = [f"# L3 Structural Map: `{ws.name}`", f"Root: `{ws}`", ""]

    cmds = _extract_commands(ws)
    if cmds:
        lines.append("## Commands")
        lines.extend(cmds)
        lines.append("")

    lines.append("## Layout (depth <= 2)")
    if ws.is_dir():
        entries = sorted(
            [e for e in ws.iterdir() if e.name not in SKIP_DIRS],
            key=lambda p: (not p.is_dir(), p.name.lower()),
        )
        for entry in entries[:28]:
            if entry.is_dir():
                sub_names: list[str] = []
                try:
                    subs = sorted(
                        [s for s in entry.iterdir() if s.name not in SKIP_DIRS],
                        key=lambda p: (not p.is_dir(), p.name.lower()),
                    )
                    for s in subs[:10]:
                        sub_names.append(f"{s.name}/" if s.is_dir() else s.name)
                    if len(subs) > 10:
                        sub_names.append(f"...(+{len(subs) - 10})")
                except OSError:
                    pass
                suffix = f" ({', '.join(sub_names)})" if sub_names else ""
                lines.append(f"- `{entry.name}/`{suffix}")
            else:
                lines.append(f"- `{entry.name}`")
        if len(entries) > 28:
            lines.append(f"- ...(+{len(entries) - 28} more entries)")

    cm = codemem_available(ws)
    lines.extend(
        [
            "",
            "## CodeMem & Boundaries",
            f"- Git repo detected: `{cm['in_git_repo']}`",
            "- Secrets (`.env*`, private keys, credentials) disaring otomatis sebelum tulis ke memori.",
        ]
    )

    content = "\n".join(lines[:cap]) + "\n"
    if persist and ws.is_dir():
        out_path = ws / ".muse-cipher" / "state" / "l3_map.md"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(content, encoding="utf-8")
    return content


def _iter_workspace_files(ws: Path) -> list[Path]:
    files: list[Path] = []
    if not ws.is_dir():
        return files
    for root, dirs, filenames in os.walk(ws):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for fname in sorted(filenames):
            files.append(Path(root) / fname)
    return files


def compute_diff_baseline(workspace: str | Path) -> dict[str, str]:
    """Compute SHA-256 baseline mapping relative file paths to hex digests."""
    ws = Path(os.path.realpath(str(workspace)))
    baseline: dict[str, str] = {}
    for fpath in _iter_workspace_files(ws):
        rel = fpath.relative_to(ws).as_posix()
        try:
            data = fpath.read_bytes()
        except OSError:
            continue
        baseline[rel] = hashlib.sha256(data).hexdigest()
    return baseline


def save_diff_baseline(workspace: str | Path) -> Path:
    """Persist SHA-256 diff baseline to `<workspace>/.muse-cipher/state/diff_baseline.json`."""
    ws = Path(os.path.realpath(str(workspace)))
    baseline = compute_diff_baseline(ws)
    target = ws / ".muse-cipher" / "state" / "diff_baseline.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.with_name(
        f".{target.name}.{os.getpid()}.{threading.get_ident()}.{uuid.uuid4().hex[:8]}.tmp"
    )
    tmp_path.write_text(json.dumps(baseline, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, target)
    return target


def detect_changed_files(workspace: str | Path) -> dict[str, list[str]]:
    """Compare current workspace files against saved diff_baseline.json."""
    ws = Path(os.path.realpath(str(workspace)))
    bpath = ws / ".muse-cipher" / "state" / "diff_baseline.json"
    if not bpath.is_file():
        return {"added": [], "modified": [], "deleted": []}
    previous = json.loads(bpath.read_text(encoding="utf-8"))
    current = compute_diff_baseline(ws)

    added = sorted(k for k in current if k not in previous)
    deleted = sorted(k for k in previous if k not in current)
    modified = sorted(k for k in current if k in previous and current[k] != previous[k])
    return {"added": added, "modified": modified, "deleted": deleted}


def extract_repo_metrics(workspace: str | Path) -> dict[str, int]:
    """Compute `file_count`, `dep_depth`, `domain_count`, and `risk_weight` for scaling."""
    ws = Path(os.path.realpath(str(workspace)))
    files = _iter_workspace_files(ws)
    file_count = len(files)
    top_domains: set[str] = set()
    max_import_fanout = 0

    for fpath in files:
        rel = fpath.relative_to(ws)
        if len(rel.parts) > 1:
            top_domains.add(rel.parts[0])
        else:
            top_domains.add(fpath.suffix or "root")

        if fpath.suffix == ".py":
            try:
                tree = ast.parse(fpath.read_text(encoding="utf-8", errors="replace"))
                imports = sum(
                    1 for node in ast.walk(tree) if isinstance(node, (ast.Import, ast.ImportFrom))
                )
                max_import_fanout = max(max_import_fanout, min(5, max(1, imports // 3)))
            except SyntaxError:
                pass

    dep_depth = max(1 if file_count else 0, max_import_fanout)
    domain_count = max(1 if file_count else 0, len(top_domains))
    risk_weight = 10 if is_git_repo(ws) else 5
    return {
        "file_count": file_count,
        "dep_depth": dep_depth,
        "domain_count": domain_count,
        "risk_weight": risk_weight,
    }
