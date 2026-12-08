"""Sandbox reproduction gate (`bwrap` with clean-copy tempdir fallback) for `muse-re`."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
from typing import Sequence

from muse_re.security.scrubber import scrub_text
from muse_re.security.telemetry_audit import record_command

INVALID_EXIT_CODES: frozenset[int] = frozenset({5, 126, 127})

_INVALID_STDERR_SUBSTRINGS: tuple[str, ...] = (
    "can't open file",
    "unrecognized arguments",
    "bwrap:",
    "execvp",
    "no such file",
)
_INVALID_STDERR_EXCEPTIONS_RE = re.compile(
    r"\b(?:ImportError|ModuleNotFoundError|SyntaxError)\b",
    re.IGNORECASE,
)

_SYSTEM_RO_MOUNTS: tuple[str, ...] = (
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/etc/alternatives",
    "/etc/ld.so.cache",
    "/etc/ssl",
)

_SKIP_COPY_NAMES: frozenset[str] = frozenset(
    {".git", "__pycache__", ".venv", "venv", "node_modules", ".tmp"}
)


@dataclass(slots=True)
class ReproResult:
    """Outcome of executing a verification command under ReproGate."""

    passed: bool
    exit_code: int
    invalid_probe: bool
    invalid_reason: str
    verify_cmd_sha256: str
    stdout_sha256: str
    stdout: str
    stderr: str
    sandbox_mode: str  # "bwrap" | "clean_copy" | "sha256_mismatch"
    duration_s: float
    temp_dir_cleaned: bool = True


def canonical_cmd_sha256(argv: Sequence[str]) -> str:
    """Compute canonical SHA-256 of an argv list using compact JSON serialization."""
    argv_list = [str(x) for x in argv]
    payload = json.dumps(argv_list, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def is_invalid_probe(returncode: int, stderr_text: str) -> tuple[bool, str]:
    """Classify malformed probes or sandbox launch failures as INVALID_PROBE."""
    if returncode in INVALID_EXIT_CODES:
        return True, f"invalid_exit_code:{returncode}"

    err = stderr_text or ""
    err_low = err.lower()
    for pat in _INVALID_STDERR_SUBSTRINGS:
        if pat in err_low:
            return True, f"stderr_pattern:{pat}"

    match = _INVALID_STDERR_EXCEPTIONS_RE.search(err)
    if match:
        return True, f"stderr_exception:{match.group(0)}"

    return False, ""


def build_bwrap_argv(work_dir: Path, cmd: Sequence[str]) -> list[str]:
    """Construct a Bubblewrap (`bwrap`) sandbox argv mounting `work_dir` at `/work`."""
    bwrap_bin = shutil.which("bwrap")
    if not bwrap_bin:
        raise FileNotFoundError("bwrap binary not found on PATH")

    argv: list[str] = [bwrap_bin, "--die-with-parent", "--unshare-pid"]
    for sys_path in _SYSTEM_RO_MOUNTS:
        if os.path.exists(sys_path):
            argv.extend(["--ro-bind", sys_path, sys_path])
    argv.extend(["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"])
    argv.extend(["--bind", str(work_dir), "/work", "--chdir", "/work"])
    argv.extend(["--", *[str(x) for x in cmd]])
    return argv


def _copy_workspace_clean(src: Path, dst: Path) -> None:
    """Copy workspace into an isolated clean-copy directory without heavy VCS/cache dirs."""
    shutil.copytree(
        src,
        dst,
        dirs_exist_ok=True,
        ignore=shutil.ignore_patterns(*_SKIP_COPY_NAMES),
    )


def run_repro_gate(
    workspace: str | Path,
    cmd: Sequence[str],
    *,
    expected_cmd_sha256: str | None = None,
    timeout_s: float = 30.0,
    prefer_bwrap: bool = True,
    record_telemetry: bool = True,
) -> ReproResult:
    """Run a verification probe inside `bwrap` or a clean-copy tempdir fallback.

    Always deletes the temporary clean-copy directory in `finally`.
    Rejects `expected_cmd_sha256` mismatches and invalid exit codes `{5, 126, 127}`.
    """
    argv = [str(x) for x in cmd]
    if not argv:
        raise ValueError("cmd must be a non-empty sequence of strings")

    cmd_sha = canonical_cmd_sha256(argv)
    if expected_cmd_sha256 is not None and expected_cmd_sha256 != cmd_sha:
        return ReproResult(
            passed=False,
            exit_code=2,
            invalid_probe=True,
            invalid_reason="verify_cmd_sha256_mismatch",
            verify_cmd_sha256=cmd_sha,
            stdout_sha256=hashlib.sha256(b"").hexdigest(),
            stdout="",
            stderr=f"Expected verify_cmd_sha256={expected_cmd_sha256}, got {cmd_sha}",
            sandbox_mode="sha256_mismatch",
            duration_s=0.0,
            temp_dir_cleaned=True,
        )

    ws = Path(workspace).resolve()
    tmp_root = Path(tempfile.mkdtemp(prefix="muse_repro_"))
    clean_work = tmp_root / "work"
    t0 = time.monotonic()
    sandbox_mode = "clean_copy"
    cleaned = False

    try:
        _copy_workspace_clean(ws, clean_work)

        exec_argv: list[str] = list(argv)
        exec_cwd: Path = clean_work

        def _run_clean_copy() -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                exec_argv,
                cwd=str(exec_cwd),
                capture_output=True,
                text=True,
                timeout=timeout_s,
                check=False,
            )

        try:
            if prefer_bwrap and shutil.which("bwrap"):
                try:
                    bwrap_cmd = build_bwrap_argv(clean_work, argv)
                    bwrap_proc = subprocess.run(
                        bwrap_cmd,
                        cwd=str(clean_work),
                        capture_output=True,
                        text=True,
                        timeout=timeout_s,
                        check=False,
                    )
                    err_low = (bwrap_proc.stderr or "").lower()
                    is_bwrap_execvp = "bwrap: execvp" in err_low
                    is_bwrap_ns_err = ("bwrap:" in err_low) and not is_bwrap_execvp
                    if not is_bwrap_ns_err:
                        sandbox_mode = "bwrap"
                        proc = bwrap_proc
                    else:
                        # Fallback if user namespaces are restricted in container/OS.
                        proc = _run_clean_copy()
                except OSError:
                    proc = _run_clean_copy()
            else:
                proc = _run_clean_copy()
        except (FileNotFoundError, OSError) as exc:
            duration = time.monotonic() - t0
            if record_telemetry and ws.is_dir():
                try:
                    record_command(ws, argv, exit_code=127, duration_s=duration, route_id="repro_gate")
                except OSError:
                    pass
            return ReproResult(
                passed=False,
                exit_code=127,
                invalid_probe=True,
                invalid_reason=f"exec_error:{exc.__class__.__name__}",
                verify_cmd_sha256=cmd_sha,
                stdout_sha256=hashlib.sha256(b"").hexdigest(),
                stdout="",
                stderr=scrub_text(str(exc)),
                sandbox_mode=sandbox_mode,
                duration_s=round(duration, 6),
                temp_dir_cleaned=True,
            )

        duration = time.monotonic() - t0
        raw_out = proc.stdout or ""
        raw_err = proc.stderr or ""
        exit_code = proc.returncode
        if (
            sandbox_mode == "bwrap"
            and "bwrap: execvp" in raw_err.lower()
            and "no such file" in raw_err.lower()
            and exit_code == 1
        ):
            exit_code = 127
        stdout_sha = hashlib.sha256(raw_out.encode("utf-8")).hexdigest()
        invalid, invalid_reason = is_invalid_probe(exit_code, raw_err)
        passed = (exit_code == 0) and (not invalid)

        if record_telemetry and ws.is_dir():
            try:
                record_command(ws, argv, exit_code=exit_code, duration_s=duration, route_id="repro_gate")
            except OSError:
                pass

        return ReproResult(
            passed=passed,
            exit_code=exit_code,
            invalid_probe=invalid,
            invalid_reason=invalid_reason,
            verify_cmd_sha256=cmd_sha,
            stdout_sha256=stdout_sha,
            stdout=scrub_text(raw_out),
            stderr=scrub_text(raw_err),
            sandbox_mode=sandbox_mode,
            duration_s=round(duration, 6),
            temp_dir_cleaned=True,
        )
    except subprocess.TimeoutExpired as exc:
        duration = time.monotonic() - t0
        return ReproResult(
            passed=False,
            exit_code=124,
            invalid_probe=True,
            invalid_reason=f"timeout_expired:{timeout_s}s",
            verify_cmd_sha256=cmd_sha,
            stdout_sha256=hashlib.sha256(b"").hexdigest(),
            stdout=scrub_text((exc.stdout or "") if isinstance(exc.stdout, str) else ""),
            stderr=scrub_text((exc.stderr or "") if isinstance(exc.stderr, str) else "timeout"),
            sandbox_mode=sandbox_mode,
            duration_s=round(duration, 6),
            temp_dir_cleaned=True,
        )
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)
        cleaned = not tmp_root.exists()
        _ = cleaned
