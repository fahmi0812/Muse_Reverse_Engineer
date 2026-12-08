"""Universal Reverse Engineer Engine for `muse-re` (video, audio, image, code, docs).

Every extracted component and template is strictly backed by `FactGate`-validated
`FactProof` evidence inside the workspace (zero speculation).
"""

from __future__ import annotations

import ast
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
from typing import Any
import wave
import xml.etree.ElementTree as ET
import zipfile

from muse_re.core.config_loader import parse_yaml_text
from muse_re.core.schemas import FactProof, ReusableBlueprint, utc_now_iso
from muse_re.engine.fact_gate import validate_claim

VIDEO_EXTS: frozenset[str] = frozenset({".mp4", ".mkv", ".mov", ".webm", ".avi"})
AUDIO_EXTS: frozenset[str] = frozenset({".mp3", ".wav", ".flac", ".ogg", ".m4a"})
IMAGE_EXTS: frozenset[str] = frozenset({".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg"})
CODE_EXTS: frozenset[str] = frozenset(
    {".py", ".js", ".ts", ".tsx", ".jsx", ".html", ".css", ".json", ".apk", ".rs", ".go", ".java"}
)
DOC_EXTS: frozenset[str] = frozenset({".md", ".txt", ".csv", ".yaml", ".yml"})

_SKIP_DIRS: frozenset[str] = frozenset(
    {".git", ".muse-cipher", "__pycache__", "node_modules", ".venv", "venv", ".tmp"}
)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _resolve_target(target_path: str | Path, workspace: str | Path) -> tuple[Path, Path, str]:
    ws_root = Path(workspace).resolve()
    raw = Path(target_path)
    target = raw.resolve() if raw.is_absolute() else (ws_root / raw).resolve()
    try:
        rel = target.relative_to(ws_root).as_posix()
    except ValueError as exc:
        raise ValueError(
            f"target_path {target_path!r} must be inside workspace {ws_root}"
        ) from exc
    if not target.exists():
        raise FileNotFoundError(f"Target artifact not found: {target}")
    return ws_root, target, rel


def _probe_ffprobe(target: Path) -> dict[str, Any] | None:
    ffprobe_bin = shutil.which("ffprobe")
    if not ffprobe_bin:
        return None
    try:
        proc = subprocess.run(
            [
                ffprobe_bin,
                "-v",
                "quiet",
                "-print_format",
                "json",
                "-show_format",
                "-show_streams",
                str(target),
            ],
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return None
        data = json.loads(proc.stdout)
        return data if isinstance(data, dict) else None
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
        return None


def _make_proof(
    *,
    claim: str,
    kind: str,
    rel_path: str,
    line_start: int,
    line_end: int,
    snippet: str,
    workspace: Path,
    stdout_sha256: str = "",
    command: str = "",
    worker_id: str = "universal-re",
) -> FactProof:
    digest = hashlib.sha256(
        f"{rel_path}:{line_start}-{line_end}|{claim}|{stdout_sha256}".encode("utf-8")
    ).hexdigest()[:12]
    res = validate_claim(
        {
            "claim": claim,
            "kind": kind,
            "worker_id": worker_id,
            "proof_id": f"re-{digest}",
            "timestamp_utc": utc_now_iso(),
            "file_path": rel_path,
            "line_start": line_start,
            "line_end": line_end,
            "snippet": snippet,
            "stdout_sha256": stdout_sha256,
            "command": command,
        },
        workspace,
    )
    if isinstance(res, FactProof):
        return res
    raise ValueError(f"FactGate rejected UniversalRE proof ({res.reason}): {claim}")


def _parse_image_metadata(path: Path) -> dict[str, Any]:
    ext = path.suffix.lower()
    data = path.read_bytes()
    meta: dict[str, Any] = {
        "format": ext.lstrip(".").upper(),
        "size_bytes": len(data),
        "width": None,
        "height": None,
    }

    if ext == ".png" and len(data) >= 26 and data[:8] == b"\x89PNG\r\n\x1a\n" and data[12:16] == b"IHDR":
        width, height, bit_depth, color_type = struct.unpack(">IIBB", data[16:26])
        meta.update(
            {
                "format": "PNG",
                "width": width,
                "height": height,
                "bit_depth": bit_depth,
                "color_type": color_type,
            }
        )
    elif ext == ".gif" and len(data) >= 10 and data[:6] in (b"GIF87a", b"GIF89a"):
        width, height = struct.unpack("<HH", data[6:10])
        meta.update({"format": data[:6].decode("ascii"), "width": width, "height": height})
    elif ext in {".jpg", ".jpeg"} and len(data) >= 4 and data[:2] == b"\xff\xd8":
        meta["format"] = "JPEG"
        pos = 2
        sof_markers = {
            0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
            0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF,
        }
        while pos + 4 < len(data):
            if data[pos] != 0xFF:
                pos += 1
                continue
            marker = data[pos + 1]
            if marker == 0xD9 or marker == 0xDA:
                break
            if marker == 0x00 or (0xD0 <= marker <= 0xD8):
                pos += 2
                continue
            if pos + 4 > len(data):
                break
            seg_len = struct.unpack(">H", data[pos + 2 : pos + 4])[0]
            if marker in sof_markers and pos + 10 <= len(data):
                precision, height, width, comps = struct.unpack(">BHHB", data[pos + 4 : pos + 10])
                meta.update(
                    {
                        "width": width,
                        "height": height,
                        "precision": precision,
                        "components": comps,
                    }
                )
                break
            pos += 2 + max(2, seg_len)
    elif ext == ".webp" and len(data) >= 30 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        meta["format"] = "WEBP"
        chunk_id = data[12:16]
        if chunk_id == b"VP8X" and len(data) >= 30:
            w = int.from_bytes(data[24:27], "little") + 1
            h = int.from_bytes(data[27:30], "little") + 1
            meta.update({"width": w, "height": h, "codec": "VP8X"})
        elif chunk_id == b"VP8 " and len(data) >= 30:
            w, h = struct.unpack("<HH", data[26:30])
            meta.update({"width": w & 0x3FFF, "height": h & 0x3FFF, "codec": "VP8"})
        elif chunk_id == b"VP8L" and len(data) >= 25:
            bits = int.from_bytes(data[21:25], "little")
            meta.update(
                {
                    "width": (bits & 0x3FFF) + 1,
                    "height": ((bits >> 14) & 0x3FFF) + 1,
                    "codec": "VP8L",
                }
            )
    elif ext == ".svg":
        meta["format"] = "SVG"
        try:
            root = ET.fromstring(data.decode("utf-8", errors="replace"))
            meta["width"] = root.attrib.get("width")
            meta["height"] = root.attrib.get("height")
            meta["viewBox"] = root.attrib.get("viewBox")
            meta["element_count"] = len(list(root.iter()))
        except ET.ParseError:
            pass
    return meta


def _parse_audio_metadata(path: Path) -> dict[str, Any]:
    ext = path.suffix.lower()
    data = path.read_bytes()
    meta: dict[str, Any] = {
        "format": ext.lstrip(".").upper(),
        "size_bytes": len(data),
    }
    if ext == ".wav" and len(data) >= 44 and data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        try:
            with wave.open(io.BytesIO(data), "rb") as wf:
                channels = wf.getnchannels()
                sampwidth = wf.getsampwidth()
                rate = wf.getframerate()
                frames = wf.getnframes()
                duration = round(frames / rate, 4) if rate > 0 else 0.0
                meta.update(
                    {
                        "format": "WAV",
                        "channels": channels,
                        "sample_width_bytes": sampwidth,
                        "sample_rate_hz": rate,
                        "frames": frames,
                        "duration_s": duration,
                    }
                )
        except wave.Error:
            pass
    elif ext == ".flac" and len(data) >= 42 and data[:4] == b"fLaC":
        block_type = data[4] & 0x7F
        if block_type == 0:
            packed = int.from_bytes(data[18:26], "big")
            sample_rate = (packed >> 44) & 0xFFFFF
            channels = ((packed >> 41) & 0x7) + 1
            bps = ((packed >> 36) & 0x1F) + 1
            total_samples = packed & 0xFFFFFFFFF
            meta.update(
                {
                    "format": "FLAC",
                    "sample_rate_hz": sample_rate,
                    "channels": channels,
                    "bits_per_sample": bps,
                    "duration_s": round(total_samples / sample_rate, 4) if sample_rate else 0.0,
                }
            )
    elif ext == ".ogg" and data[:4] == b"OggS":
        meta["format"] = "OGG"
        meta["container"] = "OggS"
    elif ext == ".mp3":
        meta["format"] = "MP3"
        meta["has_id3v2"] = data[:3] == b"ID3"

    ff_data = _probe_ffprobe(path)
    if ff_data:
        meta["ffprobe"] = {
            "format_name": (ff_data.get("format") or {}).get("format_name"),
            "duration": (ff_data.get("format") or {}).get("duration"),
            "streams": len(ff_data.get("streams") or []),
        }
    return meta


def _parse_video_metadata(path: Path) -> dict[str, Any]:
    ext = path.suffix.lower()
    data = path.read_bytes()
    meta: dict[str, Any] = {
        "format": ext.lstrip(".").upper(),
        "size_bytes": len(data),
    }
    if len(data) >= 12 and data[4:8] == b"ftyp":
        meta["container_brand"] = data[8:12].decode("ascii", errors="replace")
    elif data[:4] == b"\x1a\x45\xdf\xa3":
        meta["container_brand"] = "EBML"
    elif len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"AVI ":
        meta["container_brand"] = "AVI"

    ff_data = _probe_ffprobe(path)
    if ff_data:
        fmt = ff_data.get("format") or {}
        streams = ff_data.get("streams") or []
        meta["ffprobe"] = {
            "format_name": fmt.get("format_name"),
            "duration": fmt.get("duration"),
            "bit_rate": fmt.get("bit_rate"),
            "stream_count": len(streams),
            "codecs": [s.get("codec_name") for s in streams if isinstance(s, dict)],
        }
    return meta


def _analyze_python_file(
    target: Path,
    rel_path: str,
    workspace: Path,
) -> tuple[dict[str, Any], list[dict[str, Any]], list[FactProof]]:
    source = target.read_text(encoding="utf-8", errors="replace")
    if target.stat().st_size == 0:
        file_sha = _sha256_file(target)
        proof = _make_proof(
            claim=f"Berkas Python `{rel_path}` kosong (0 byte)",
            kind="media_metadata",
            rel_path=rel_path,
            line_start=0,
            line_end=0,
            snippet=f"file={rel_path} size=0 sha256={file_sha}",
            stdout_sha256=file_sha,
            workspace=workspace,
        )
        return (
            {
                "language": "python",
                "total_lines": 0,
                "imports": [],
                "classes": [],
                "functions": [],
            },
            [
                {
                    "name": target.name,
                    "type": "python_module",
                    "role": "modul skrip Python (0 byte)",
                    "source_span": f"{rel_path}:0-0",
                    "fact_id": proof.fact_id,
                }
            ],
            [proof],
        )
    lines = source.splitlines()
    total_lines = max(1, len(lines))
    tree = ast.parse(source, filename=rel_path)

    imports: list[str] = []
    classes: list[dict[str, Any]] = []
    functions: list[dict[str, Any]] = []
    proofs: list[FactProof] = []
    components: list[dict[str, Any]] = []

    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.append(alias.name)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            imports.append(mod)
        elif isinstance(node, ast.ClassDef):
            ls = int(node.lineno)
            le = int(getattr(node, "end_lineno", ls) or ls)
            le = max(ls, min(le, total_lines))
            span_txt = "\n".join(lines[ls - 1 : min(le, ls + 5)])
            proof = _make_proof(
                claim=f"Kelas Python `{node.name}` terdefinisi pada baris {ls}-{le}",
                kind="code_span",
                rel_path=rel_path,
                line_start=ls,
                line_end=le,
                snippet=span_txt,
                workspace=workspace,
            )
            proofs.append(proof)
            methods = [
                n.name for n in node.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
            ]
            classes.append({"name": node.name, "lines": [ls, le], "methods": methods})
            components.append(
                {
                    "name": node.name,
                    "type": "python_class",
                    "role": f"kelas dengan {len(methods)} metode",
                    "source_span": f"{rel_path}:{ls}-{le}",
                    "fact_id": proof.fact_id,
                }
            )
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            ls = int(node.lineno)
            le = int(getattr(node, "end_lineno", ls) or ls)
            le = max(ls, min(le, total_lines))
            span_txt = "\n".join(lines[ls - 1 : min(le, ls + 5)])
            args = [a.arg for a in node.args.args]
            proof = _make_proof(
                claim=f"Fungsi Python `{node.name}({', '.join(args)})` terdefinisi pada baris {ls}-{le}",
                kind="code_span",
                rel_path=rel_path,
                line_start=ls,
                line_end=le,
                snippet=span_txt,
                workspace=workspace,
            )
            proofs.append(proof)
            functions.append({"name": node.name, "args": args, "lines": [ls, le]})
            components.append(
                {
                    "name": node.name,
                    "type": "python_function",
                    "role": f"fungsi ({len(args)} parameter)",
                    "source_span": f"{rel_path}:{ls}-{le}",
                    "fact_id": proof.fact_id,
                }
            )

    if not proofs:
        span_txt = "\n".join(lines[: min(10, total_lines)])
        proof = _make_proof(
            claim=f"Modul Python `{rel_path}` memiliki {total_lines} baris kode",
            kind="code_span",
            rel_path=rel_path,
            line_start=1,
            line_end=min(total_lines, 10),
            snippet=span_txt,
            workspace=workspace,
        )
        proofs.append(proof)
        components.append(
            {
                "name": target.name,
                "type": "python_module",
                "role": "modul skrip Python",
                "source_span": f"{rel_path}:1-{min(total_lines, 10)}",
                "fact_id": proof.fact_id,
            }
        )

    structure = {
        "language": "python",
        "total_lines": total_lines,
        "imports": sorted(set(x for x in imports if x)),
        "classes": classes,
        "functions": functions,
    }
    return structure, components, proofs


def _analyze_code_generic(
    target: Path,
    rel_path: str,
    workspace: Path,
) -> tuple[dict[str, Any], list[dict[str, Any]], list[FactProof]]:
    ext = target.suffix.lower()
    if ext == ".apk":
        file_sha = _sha256_file(target)
        entries: list[str] = []
        if zipfile.is_zipfile(target):
            with zipfile.ZipFile(target, "r") as zf:
                entries = zf.namelist()[:50]
        proof = _make_proof(
            claim=f"Paket APK `{target.name}` berisi {len(entries)} entri terindeks",
            kind="media_metadata",
            rel_path=rel_path,
            line_start=1,
            line_end=1,
            snippet=f"apk entries={entries[:10]} sha256={file_sha}",
            stdout_sha256=file_sha,
            workspace=workspace,
        )
        return (
            {"format": "APK", "size_bytes": target.stat().st_size, "entries_sample": entries},
            [
                {
                    "name": target.name,
                    "type": "android_apk",
                    "role": "arsip paket aplikasi Android",
                    "source_span": f"{rel_path}:1-1",
                    "fact_id": proof.fact_id,
                }
            ],
            [proof],
        )

    text = target.read_text(encoding="utf-8", errors="replace")
    if target.stat().st_size == 0:
        file_sha = _sha256_file(target)
        proof = _make_proof(
            claim=f"Berkas kode `{rel_path}` kosong (0 byte)",
            kind="media_metadata",
            rel_path=rel_path,
            line_start=0,
            line_end=0,
            snippet=f"file={rel_path} size=0 sha256={file_sha}",
            stdout_sha256=file_sha,
            workspace=workspace,
        )
        return (
            {"language": ext.lstrip("."), "total_lines": 0},
            [
                {
                    "name": target.name,
                    "type": f"{ext.lstrip('.')}_file",
                    "role": "berkas sumber/konfigurasi (0 byte)",
                    "source_span": f"{rel_path}:0-0",
                    "fact_id": proof.fact_id,
                }
            ],
            [proof],
        )
    lines = text.splitlines()
    total_lines = max(1, len(lines))
    proofs: list[FactProof] = []
    components: list[dict[str, Any]] = []
    structure: dict[str, Any] = {"language": ext.lstrip("."), "total_lines": total_lines}

    if ext == ".json":
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                structure["top_level_keys"] = list(parsed.keys())[:30]
        except json.JSONDecodeError:
            pass
    elif ext == ".html":
        titles = re.findall(r"<title>(.*?)</title>", text, re.IGNORECASE | re.DOTALL)
        ids = re.findall(r'id=["\']([^"\']+)["\']', text)
        structure["titles"] = [t.strip() for t in titles[:3]]
        structure["element_ids"] = ids[:20]
    else:
        decls: list[str] = []
        decl_re = re.compile(r"^\s*(?:export\s+)?(?:async\s+)?(?:function|class|const|def|fn|func)\s+([A-Za-z0-9_]+)")
        for idx, line in enumerate(lines, start=1):
            m = decl_re.match(line)
            if m:
                sym = m.group(1)
                decls.append(sym)
                if len(proofs) < 10:
                    p = _make_proof(
                        claim=f"Simbol `{sym}` ditemukan pada `{rel_path}` baris {idx}",
                        kind="code_span",
                        rel_path=rel_path,
                        line_start=idx,
                        line_end=idx,
                        snippet=line,
                        workspace=workspace,
                    )
                    proofs.append(p)
                    components.append(
                        {
                            "name": sym,
                            "type": "code_symbol",
                            "role": "deklarasi simbol",
                            "source_span": f"{rel_path}:{idx}-{idx}",
                            "fact_id": p.fact_id,
                        }
                    )
        structure["symbols"] = decls[:30]

    if not proofs:
        end_l = min(total_lines, 15)
        p = _make_proof(
            claim=f"Berkas kode `{rel_path}` terbaca ({total_lines} baris)",
            kind="code_span",
            rel_path=rel_path,
            line_start=1,
            line_end=end_l,
            snippet="\n".join(lines[:end_l]),
            workspace=workspace,
        )
        proofs.append(p)
        components.append(
            {
                "name": target.name,
                "type": f"{ext.lstrip('.')}_file",
                "role": "berkas sumber/konfigurasi",
                "source_span": f"{rel_path}:1-{end_l}",
                "fact_id": p.fact_id,
            }
        )

    return structure, components, proofs


def _analyze_document(
    target: Path,
    rel_path: str,
    workspace: Path,
) -> tuple[dict[str, Any], list[dict[str, Any]], list[FactProof]]:
    text = target.read_text(encoding="utf-8", errors="replace")
    ext = target.suffix.lower()
    if target.stat().st_size == 0:
        file_sha = _sha256_file(target)
        proof = _make_proof(
            claim=f"Dokumen `{rel_path}` kosong (0 byte)",
            kind="media_metadata",
            rel_path=rel_path,
            line_start=0,
            line_end=0,
            snippet=f"file={rel_path} size=0 sha256={file_sha}",
            stdout_sha256=file_sha,
            workspace=workspace,
        )
        return (
            {
                "format": ext.lstrip(".") or "text",
                "total_lines": 0,
                "word_count": 0,
            },
            [
                {
                    "name": target.name,
                    "type": "document",
                    "role": "dokumen sumber (0 byte)",
                    "source_span": f"{rel_path}:0-0",
                    "fact_id": proof.fact_id,
                }
            ],
            [proof],
        )
    lines = text.splitlines()
    total_lines = max(1, len(lines))
    proofs: list[FactProof] = []
    components: list[dict[str, Any]] = []
    structure: dict[str, Any] = {
        "format": ext.lstrip(".") or "text",
        "total_lines": total_lines,
        "word_count": len(text.split()),
    }

    if ext == ".md":
        headings: list[str] = []
        for idx, line in enumerate(lines, start=1):
            if line.lstrip().startswith("#"):
                heading = line.strip()
                headings.append(heading)
                if len(proofs) < 10:
                    p = _make_proof(
                        claim=f"Bagian dokumen `{heading}` pada baris {idx}",
                        kind="code_span",
                        rel_path=rel_path,
                        line_start=idx,
                        line_end=idx,
                        snippet=line,
                        workspace=workspace,
                    )
                    proofs.append(p)
                    components.append(
                        {
                            "name": heading.lstrip("# ").strip() or f"Bagian {idx}",
                            "type": "markdown_section",
                            "role": "bagian dokumen terstruktur",
                            "source_span": f"{rel_path}:{idx}-{idx}",
                            "fact_id": p.fact_id,
                        }
                    )
        structure["headings"] = headings[:30]
    elif ext == ".csv":
        rows = list(csv.reader(io.StringIO(text)))
        headers = rows[0] if rows else []
        structure["columns"] = headers
        structure["row_count"] = max(0, len(rows) - 1)
    elif ext in {".yaml", ".yml"}:
        try:
            parsed = parse_yaml_text(text)
            structure["top_level_keys"] = list(parsed.keys())
        except ValueError:
            pass

    if not proofs:
        end_l = min(total_lines, 10)
        p = _make_proof(
            claim=f"Dokumen `{rel_path}` memuat {total_lines} baris dan {structure['word_count']} kata",
            kind="code_span",
            rel_path=rel_path,
            line_start=1,
            line_end=end_l,
            snippet="\n".join(lines[:end_l]),
            workspace=workspace,
        )
        proofs.append(p)
        components.append(
            {
                "name": target.name,
                "type": "document",
                "role": "dokumen sumber",
                "source_span": f"{rel_path}:1-{end_l}",
                "fact_id": p.fact_id,
            }
        )

    return structure, components, proofs


def _analyze_directory(
    target: Path,
    rel_dir: str,
    workspace: Path,
) -> tuple[dict[str, Any], list[dict[str, Any]], list[FactProof]]:
    files: list[Path] = []
    for root, dirnames, filenames in os.walk(target):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for fn in sorted(filenames):
            files.append(Path(root) / fn)
            if len(files) >= 60:
                break
        if len(files) >= 60:
            break

    entrypoints = [
        f.relative_to(workspace).as_posix()
        for f in files
        if f.name in {"main.py", "app.py", "cli.py", "index.js", "index.ts", "pyproject.toml", "package.json"}
    ]
    all_proofs: list[FactProof] = []
    all_components: list[dict[str, Any]] = []

    for fpath in files:
        if fpath.suffix.lower() == ".py" and len(all_proofs) < 12:
            rel_f = fpath.relative_to(workspace).as_posix()
            try:
                _, comps, proofs = _analyze_python_file(fpath, rel_f, workspace)
                all_components.extend(comps[:4])
                all_proofs.extend(proofs[:4])
            except (OSError, SyntaxError, ValueError):
                continue

    if not all_proofs and files:
        first = files[0]
        rel_f = first.relative_to(workspace).as_posix()
        raw = first.read_bytes()
        sha = hashlib.sha256(raw).hexdigest()
        p = _make_proof(
            claim=f"Direktori `{rel_dir}` memuat berkas `{rel_f}` ({len(raw)} byte)",
            kind="media_metadata",
            rel_path=rel_f,
            line_start=1,
            line_end=1,
            snippet=f"file={rel_f} size={len(raw)} sha256={sha}",
            stdout_sha256=sha,
            workspace=workspace,
        )
        all_proofs.append(p)
        all_components.append(
            {
                "name": first.name,
                "type": "directory_entry",
                "role": "berkas utama direktori",
                "source_span": f"{rel_f}:1-1",
                "fact_id": p.fact_id,
            }
        )

    structure = {
        "kind": "directory",
        "file_count_sampled": len(files),
        "entrypoints": entrypoints,
        "sample_files": [f.relative_to(workspace).as_posix() for f in files[:20]],
    }
    return structure, all_components, all_proofs


def reverse_engineer_artifact(
    target_path: str | Path,
    workspace: str | Path,
) -> ReusableBlueprint:
    """Reverse-engineer any file or folder into a fact-backed `ReusableBlueprint`."""
    ws_root, target, rel_path = _resolve_target(target_path, workspace)
    bp_id = "bp-" + hashlib.sha256(f"{rel_path}|{target.stat().st_mtime_ns}".encode("utf-8")).hexdigest()[:12]

    if target.is_dir():
        structure, components, proofs = _analyze_directory(target, rel_path, ws_root)
        templates = [
            {
                "name": f"Kerangka Aplikasi {target.name}",
                "description": "Struktur folder & titik masuk siap didaur ulang menjadi proyek baru.",
                "entrypoints": structure.get("entrypoints", []),
                "fact_ids": [p.fact_id for p in proofs],
            }
        ]
        return ReusableBlueprint(
            blueprint_id=bp_id,
            artifact_type="application",
            source_path=rel_path,
            title=f"Cetak Biru Aplikasi: {target.name}",
            structure=structure,
            reusable_components=components,
            recyclable_templates=templates,
            fact_proofs=proofs,
        )

    ext = target.suffix.lower()

    if ext in IMAGE_EXTS:
        file_sha = _sha256_file(target)
        meta = _parse_image_metadata(target)
        dims = (
            f"{meta.get('width')}x{meta.get('height')}"
            if meta.get("width") and meta.get("height")
            else "dimensi tidak terbaca"
        )
        proof = _make_proof(
            claim=f"Gambar `{target.name}` berformat {meta['format']} ({dims}, {meta['size_bytes']} byte)",
            kind="media_metadata",
            rel_path=rel_path,
            line_start=1,
            line_end=1,
            snippet=f"format={meta['format']} dims={dims} size={meta['size_bytes']} sha256={file_sha}",
            stdout_sha256=file_sha,
            workspace=ws_root,
        )
        components = [
            {
                "name": f"Aset Visual {target.name}",
                "type": "visual_asset",
                "role": f"gambar {meta['format']} ({dims})",
                "source_span": f"{rel_path}:1-1",
                "fact_id": proof.fact_id,
                "metadata": meta,
            }
        ]
        templates = [
            {
                "name": f"Template Desain Visual ({meta['format']})",
                "description": f"Gunakan kanvas {dims} berformat {meta['format']} untuk aset seragam.",
                "dimensions": dims,
                "fact_ids": [proof.fact_id],
            }
        ]
        return ReusableBlueprint(
            blueprint_id=bp_id,
            artifact_type="image",
            source_path=rel_path,
            title=f"Cetak Biru Gambar: {target.name}",
            structure=meta,
            reusable_components=components,
            recyclable_templates=templates,
            fact_proofs=[proof],
        )

    if ext in AUDIO_EXTS:
        file_sha = _sha256_file(target)
        meta = _parse_audio_metadata(target)
        dur = meta.get("duration_s", "tidak diketahui")
        rate = meta.get("sample_rate_hz", "tidak diketahui")
        proof = _make_proof(
            claim=(
                f"Audio `{target.name}` berformat {meta['format']} "
                f"(sample_rate={rate}, durasi={dur}s, {meta['size_bytes']} byte)"
            ),
            kind="media_metadata",
            rel_path=rel_path,
            line_start=1,
            line_end=1,
            snippet=f"format={meta['format']} sample_rate={rate} duration_s={dur} sha256={file_sha}",
            stdout_sha256=file_sha,
            workspace=ws_root,
        )
        components = [
            {
                "name": f"Trek Audio {target.name}",
                "type": "audio_asset",
                "role": f"audio {meta['format']} ({rate} Hz, {dur}s)",
                "source_span": f"{rel_path}:1-1",
                "fact_id": proof.fact_id,
                "metadata": meta,
            }
        ]
        templates = [
            {
                "name": f"Template Audio ({meta['format']})",
                "description": f"Standar rekaman/ekspor {meta['format']} pada {rate} Hz.",
                "fact_ids": [proof.fact_id],
            }
        ]
        return ReusableBlueprint(
            blueprint_id=bp_id,
            artifact_type="audio",
            source_path=rel_path,
            title=f"Cetak Biru Audio: {target.name}",
            structure=meta,
            reusable_components=components,
            recyclable_templates=templates,
            fact_proofs=[proof],
        )

    if ext in VIDEO_EXTS:
        file_sha = _sha256_file(target)
        meta = _parse_video_metadata(target)
        proof = _make_proof(
            claim=f"Video `{target.name}` berformat {meta['format']} ({meta['size_bytes']} byte)",
            kind="media_metadata",
            rel_path=rel_path,
            line_start=1,
            line_end=1,
            snippet=f"format={meta['format']} size={meta['size_bytes']} sha256={file_sha}",
            stdout_sha256=file_sha,
            workspace=ws_root,
        )
        components = [
            {
                "name": f"Klip Video {target.name}",
                "type": "video_asset",
                "role": f"video {meta['format']}",
                "source_span": f"{rel_path}:1-1",
                "fact_id": proof.fact_id,
                "metadata": meta,
            }
        ]
        templates = [
            {
                "name": f"Template Produksi Video ({meta['format']})",
                "description": f"Kerangka daur ulang video berformat {meta['format']}.",
                "fact_ids": [proof.fact_id],
            }
        ]
        return ReusableBlueprint(
            blueprint_id=bp_id,
            artifact_type="video",
            source_path=rel_path,
            title=f"Cetak Biru Video: {target.name}",
            structure=meta,
            reusable_components=components,
            recyclable_templates=templates,
            fact_proofs=[proof],
        )

    if ext == ".py":
        structure, components, proofs = _analyze_python_file(target, rel_path, ws_root)
        templates = [
            {
                "name": f"Modul Siap Pakai `{target.stem}`",
                "description": (
                    f"Ekstrak {len(structure['classes'])} kelas & "
                    f"{len(structure['functions'])} fungsi terverifikasi ke modul baru."
                ),
                "imports": structure.get("imports", []),
                "fact_ids": [p.fact_id for p in proofs],
            }
        ]
        return ReusableBlueprint(
            blueprint_id=bp_id,
            artifact_type="code",
            source_path=rel_path,
            title=f"Cetak Biru Kode: {target.name}",
            structure=structure,
            reusable_components=components,
            recyclable_templates=templates,
            fact_proofs=proofs,
        )

    if ext in CODE_EXTS:
        structure, components, proofs = _analyze_code_generic(target, rel_path, ws_root)
        templates = [
            {
                "name": f"Template Komponen `{target.name}`",
                "description": f"Pola komponen {ext.lstrip('.')} siap didaur ulang.",
                "fact_ids": [p.fact_id for p in proofs],
            }
        ]
        return ReusableBlueprint(
            blueprint_id=bp_id,
            artifact_type="code",
            source_path=rel_path,
            title=f"Cetak Biru Kode: {target.name}",
            structure=structure,
            reusable_components=components,
            recyclable_templates=templates,
            fact_proofs=proofs,
        )

    if ext in DOC_EXTS:
        structure, components, proofs = _analyze_document(target, rel_path, ws_root)
        templates = [
            {
                "name": f"Template Dokumen `{target.name}`",
                "description": "Struktur bagian/kolom dokumen siap dipakai ulang.",
                "fact_ids": [p.fact_id for p in proofs],
            }
        ]
        return ReusableBlueprint(
            blueprint_id=bp_id,
            artifact_type="document",
            source_path=rel_path,
            title=f"Cetak Biru Dokumen: {target.name}",
            structure=structure,
            reusable_components=components,
            recyclable_templates=templates,
            fact_proofs=proofs,
        )

    # Generic fallback (non-empty binary or unknown text extension).
    file_sha = _sha256_file(target)
    size_bytes = target.stat().st_size
    proof = _make_proof(
        claim=f"Artefak `{target.name}` berukuran {size_bytes} byte terverifikasi",
        kind="media_metadata",
        rel_path=rel_path,
        line_start=1,
        line_end=1,
        snippet=f"file={rel_path} size={size_bytes} sha256={file_sha}",
        stdout_sha256=file_sha,
        workspace=ws_root,
    )
    return ReusableBlueprint(
        blueprint_id=bp_id,
        artifact_type="generic",
        source_path=rel_path,
        title=f"Cetak Biru Artefak: {target.name}",
        structure={"size_bytes": size_bytes, "sha256": file_sha},
        reusable_components=[
            {
                "name": target.name,
                "type": "generic_artifact",
                "role": "berkas umum terverifikasi",
                "source_span": f"{rel_path}:1-1",
                "fact_id": proof.fact_id,
            }
        ],
        recyclable_templates=[
            {
                "name": f"Template Artefak {target.name}",
                "description": "Artefak dengan sidik jari bukti terverifikasi.",
                "fact_ids": [proof.fact_id],
            }
        ],
        fact_proofs=[proof],
    )


class UniversalReverseEngineer:
    """Object-oriented facade around `reverse_engineer_artifact`."""

    def __init__(self, workspace: str | Path) -> None:
        self.workspace = Path(workspace).resolve()

    def analyze(self, target_path: str | Path) -> ReusableBlueprint:
        return reverse_engineer_artifact(target_path, self.workspace)

    reverse_engineer = analyze
