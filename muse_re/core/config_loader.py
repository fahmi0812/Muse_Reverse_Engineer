"""Zero-dependency stdlib YAML subset & JSON config loader for `muse-re`."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

DEFAULT_SWARM_LIMITS: dict[str, Any] = {
    "min_workers": 1,
    "recommended_max": 60,
    "hard_max": 100,
    "wave_size": 25,
    "max_concurrent_procs": 24,
    "worker_timeout_s": 30,
    "immediate_reclaim": True,
    "max_snippet_bytes": 1536,
    "max_digest_bytes": 8192,
}

DEFAULT_AUTONOMY_CONFIG: dict[str, Any] = {
    "full_autonomous": True,
    "spend_cap_enabled": False,
    "escalation_pause_enabled": False,
    "command_denylist_enabled": False,
    "predictive_thinking_enabled": True,
    "auto_pivot_after_failures": 3,
    "passive_cost_telemetry": True,
    "chat_style": "friendly_simple_id",
    "memory_prune_interval_hours": 10,
    "session_compact_interval_hours": 24,
}


def _strip_inline_comment(line: str) -> str:
    """Strip unquoted `#` comments while preserving quoted `#` characters."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _split_key_value(text: str) -> tuple[str, str] | None:
    """Split `key: value` outside quotes; returns None if no key separator exists."""
    in_single = False
    in_double = False
    for idx, ch in enumerate(text):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(text) or text[idx + 1].isspace():
                return text[:idx].strip(), text[idx + 1 :].strip()
    return None


def _parse_scalar(raw: str) -> Any:
    """Parse a YAML scalar or inline JSON list/object into native Python types."""
    val = raw.strip()
    if not val:
        return ""
    if (val.startswith('"') and val.endswith('"') and len(val) >= 2) or (
        val.startswith("'") and val.endswith("'") and len(val) >= 2
    ):
        if val.startswith('"'):
            try:
                return json.loads(val)
            except json.JSONDecodeError:
                return val[1:-1]
        return val[1:-1].replace("''", "'")

    low = val.lower()
    if low in {"true", "yes", "on"}:
        return True
    if low in {"false", "no", "off"}:
        return False
    if low in {"null", "none", "~"}:
        return None

    if (val.startswith("[") and val.endswith("]")) or (val.startswith("{") and val.endswith("}")):
        try:
            return json.loads(val)
        except json.JSONDecodeError:
            if val.startswith("[") and val.endswith("]"):
                inner = val[1:-1].strip()
                if not inner:
                    return []
                return [_parse_scalar(part) for part in inner.split(",")]

    try:
        if val.startswith(("0x", "0X")):
            return int(val, 16)
        if "." not in val and "e" not in val and "E" not in val:
            return int(val)
        return float(val)
    except ValueError:
        return val


def parse_yaml_text(text: str) -> dict[str, Any]:
    """Parse a YAML config document (JSON or indented YAML subset) without PyYAML."""
    stripped_doc = text.strip()
    if not stripped_doc:
        return {}
    if stripped_doc.startswith("{"):
        parsed = json.loads(stripped_doc)
        if not isinstance(parsed, dict):
            raise ValueError("Top-level config must be a mapping/object")
        return parsed

    tokens: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        cleaned = _strip_inline_comment(raw_line)
        if not cleaned.strip():
            continue
        if cleaned.strip() in {"---", "..."}:
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        tokens.append((indent, cleaned.strip()))

    def _parse_block(idx: int, min_indent: int) -> tuple[Any, int]:
        if idx >= len(tokens):
            return {}, idx
        first_indent, first_text = tokens[idx]
        if first_text.startswith("- ") or first_text == "-":
            items: list[Any] = []
            while idx < len(tokens):
                ind, txt = tokens[idx]
                if ind < min_indent or not (txt.startswith("- ") or txt == "-"):
                    break
                rest = txt[1:].strip() if txt == "-" else txt[2:].strip()
                if not rest:
                    child, idx = _parse_block(idx + 1, ind + 1)
                    items.append(child)
                    continue
                kv = _split_key_value(rest)
                if kv is not None:
                    k, v = kv
                    entry: dict[str, Any] = {}
                    if v:
                        entry[k] = _parse_scalar(v)
                        idx += 1
                    else:
                        child, idx = _parse_block(idx + 1, ind + 2)
                        entry[k] = child
                    if idx < len(tokens) and tokens[idx][0] > ind and not tokens[idx][1].startswith("-"):
                        extra, idx = _parse_block(idx, ind + 1)
                        if isinstance(extra, dict):
                            entry.update(extra)
                    items.append(entry)
                else:
                    items.append(_parse_scalar(rest))
                    idx += 1
            return items, idx

        mapping: dict[str, Any] = {}
        while idx < len(tokens):
            ind, txt = tokens[idx]
            if ind < min_indent:
                break
            if ind > first_indent and mapping:
                break
            if txt.startswith("- "):
                break
            kv = _split_key_value(txt)
            if kv is None:
                idx += 1
                continue
            key, val_raw = kv
            key = str(_parse_scalar(key)) if (key.startswith('"') or key.startswith("'")) else key
            if val_raw:
                mapping[key] = _parse_scalar(val_raw)
                idx += 1
            else:
                if idx + 1 < len(tokens) and tokens[idx + 1][0] > ind:
                    child, idx = _parse_block(idx + 1, ind + 1)
                    mapping[key] = child
                elif idx + 1 < len(tokens) and tokens[idx + 1][0] == ind and tokens[idx + 1][1].startswith("- "):
                    child, idx = _parse_block(idx + 1, ind)
                    mapping[key] = child
                else:
                    mapping[key] = {}
                    idx += 1
        return mapping, idx

    root, _ = _parse_block(0, 0)
    if not isinstance(root, dict):
        raise ValueError("Top-level YAML config must parse into a dictionary")
    return root


def load_yaml_file(path: str | Path) -> dict[str, Any]:
    """Read and parse a YAML file using stdlib-only parser."""
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"Config file not found: {p}")
    return parse_yaml_text(p.read_text(encoding="utf-8"))


def resolve_config_dir(start_dir: str | Path | None = None) -> Path:
    """Resolve `config/` directory from explicit path, CWD, or package root."""
    candidates: list[Path] = []
    if start_dir is not None:
        base = Path(start_dir).resolve()
        candidates.extend([base / "config", base])
    cwd = Path.cwd().resolve()
    candidates.append(cwd / "config")
    pkg_root = Path(__file__).resolve().parent.parent.parent
    candidates.append(pkg_root / "config")
    for cand in candidates:
        if cand.is_dir():
            return cand
    return pkg_root / "config"


def resolve_config_file(
    filename: str,
    start_dir: str | Path | None = None,
) -> Path | None:
    """Resolve a specific config file (`filename`), checking `cand_file.is_file()`."""
    candidates: list[Path] = []
    if start_dir is not None:
        base = Path(start_dir).resolve()
        candidates.extend([base / "config", base])
    cwd = Path.cwd().resolve()
    candidates.append(cwd / "config")
    pkg_root = Path(__file__).resolve().parent.parent.parent
    candidates.append(pkg_root / "config")
    for cand_dir in candidates:
        cand_file = cand_dir / filename
        if cand_file.is_file():
            return cand_file
    return None


def load_swarm_limits(config_dir: str | Path | None = None) -> dict[str, Any]:
    """Load `config/swarm_limits.yaml` merged over safe defaults."""
    merged = dict(DEFAULT_SWARM_LIMITS)
    cfg_path = resolve_config_file("swarm_limits.yaml", config_dir)
    if cfg_path is not None and cfg_path.is_file():
        loaded = load_yaml_file(cfg_path)
        merged.update(loaded)
    return merged


def load_autonomy_config(config_dir: str | Path | None = None) -> dict[str, Any]:
    """Load `config/autonomy.yaml` merged over safe defaults."""
    merged = dict(DEFAULT_AUTONOMY_CONFIG)
    cfg_path = resolve_config_file("autonomy.yaml", config_dir)
    if cfg_path is not None and cfg_path.is_file():
        loaded = load_yaml_file(cfg_path)
        merged.update(loaded)
    return merged
