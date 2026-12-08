"""Security, taint propagation, secret/CoT scrubbing, passive telemetry, and repro gate."""

from __future__ import annotations

from muse_re.security.repro_gate import (
    INVALID_EXIT_CODES,
    ReproResult,
    build_bwrap_argv,
    canonical_cmd_sha256,
    is_invalid_probe,
    run_repro_gate,
)
from muse_re.security.scrubber import (
    REDACTED_LOCATION,
    REDACTED_PEOPLE,
    REDACTED_SECRET,
    REDACTED_VAULT,
    RAW_COT_KEYS,
    _strip_raw_cot_keys,
    scrub_obj,
    scrub_text,
    strip_raw_cot_keys,
)
from muse_re.security.taint_guard import (
    TAINT_CLEAN,
    TAINT_EXIT_CODE,
    TAINT_EXTERNAL,
    TaintViolationError,
    assert_clean_for_l4,
    compute_authoritative_taint,
    normalize_taint_state,
    propagate_ledger_taint,
    propagate_worker_taint,
    read_taint,
    write_taint,
)
from muse_re.security.telemetry_audit import (
    TelemetryAuditLogger,
    record_api_usage,
    record_command,
    summarize_telemetry,
)

__all__ = [
    "INVALID_EXIT_CODES",
    "RAW_COT_KEYS",
    "REDACTED_LOCATION",
    "REDACTED_PEOPLE",
    "REDACTED_SECRET",
    "REDACTED_VAULT",
    "ReproResult",
    "TAINT_CLEAN",
    "TAINT_EXIT_CODE",
    "TAINT_EXTERNAL",
    "TaintViolationError",
    "TelemetryAuditLogger",
    "_strip_raw_cot_keys",
    "assert_clean_for_l4",
    "build_bwrap_argv",
    "canonical_cmd_sha256",
    "compute_authoritative_taint",
    "is_invalid_probe",
    "normalize_taint_state",
    "propagate_ledger_taint",
    "propagate_worker_taint",
    "read_taint",
    "record_api_usage",
    "record_command",
    "run_repro_gate",
    "scrub_obj",
    "scrub_text",
    "strip_raw_cot_keys",
    "summarize_telemetry",
    "write_taint",
]
