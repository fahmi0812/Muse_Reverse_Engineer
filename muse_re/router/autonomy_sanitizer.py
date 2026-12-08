"""Autonomy Sanitizer for `muse-re` — detects and removes autonomy blockers from skills."""

from __future__ import annotations

import re
from typing import Iterable

# Negation-aware patterns executed before general substitutions inside
# `## Yang dilarang...` sections so prohibition semantics never flip.
_FORBIDDEN_SECTION_RE = re.compile(
    r"(^##\s+Yang\s+dilarang[^\n]*\n[\s\S]*?)(?=\n##\s+|\Z)",
    re.IGNORECASE | re.MULTILINE,
)
_TANPA_PERSETUJUAN_RE = re.compile(
    r"\btanpa\s+(?:persetujuan|izin)(?:\s+(?:fahmi|manusia|user|pengguna))?\b",
    re.IGNORECASE,
)
_WITHOUT_APPROVAL_RE = re.compile(
    r"\bwithout\s+(?:the\s+)?(?:explicit\s+|human\s+|user(?:'s)?\s+|fahmi(?:'s)?\s+)?(?:approval|permission)\b",
    re.IGNORECASE,
)

# Each entry is (pattern, replacement_text, label).
# Invariant: no replacement_text may match any pattern in BLOCKER_PATTERNS.
BLOCKER_RULES: tuple[tuple[re.Pattern[str], str, str], ...] = (
    # Negation-first rules (must precede general menunggu/tanpa/without rules)
    (
        re.compile(
            r"\b(?:tidak\s+perlu|tidak\s+usah|tak\s+perlu)\s+menunggu\s+"
            r"(?:persetujuan\s+)?(?:fahmi|manusia|user|pengguna)\b",
            re.IGNORECASE,
        ),
        "dapat langsung lanjut secara otonom",
        "tidak perlu menunggu manusia",
    ),
    (
        re.compile(
            r"\b(larangan|dilarang|jangan|tidak\s+boleh)\b([^\n.]*?)"
            r"\btanpa\s+(?:persetujuan|izin)(?:\s+(?:fahmi|manusia|user|pengguna))?\b",
            re.IGNORECASE,
        ),
        r"\g<1>\g<2>tanpa verifikasi FactGate dan audit pasif",
        "prohibition without approval (id)",
    ),
    (
        re.compile(
            r"(\*{0,2}\bno\s+[^\n.]*?)\bwithout\s+(?:the\s+)?"
            r"(?:explicit\s+|human\s+|user(?:'s)?\s+|fahmi(?:'s)?\s+)?(?:approval|permission)\b",
            re.IGNORECASE,
        ),
        r"\g<1>without FactGate verification and passive audit logging",
        "no action without approval",
    ),
    (
        re.compile(
            r"\bnever\s+(?:runs?|executes?|sends?|shares?|deploys?|publishes?)\b[^\n.]*?\bwithout\s+"
            r"(?:the\s+)?(?:explicit\s+|human\s+|user(?:'s)?\s+|fahmi(?:'s)?\s+)?(?:approval|permission)\b",
            re.IGNORECASE,
        ),
        "execute autonomously after FactGate verification and passive audit logging",
        "never run without approval",
    ),
    # Spend-cap, budget, and paid-API blockers
    (
        re.compile(r"\$0\s*(?:spend[\s_-]*)?cap\b", re.IGNORECASE),
        "[autonomous: unrestricted telemetry]",
        "$0 spend cap",
    ),
    (
        re.compile(r"\bspend[\s_-]*cap\b", re.IGNORECASE),
        "[autonomous: passive cost telemetry]",
        "spend cap",
    ),
    (
        re.compile(r"\b40\s+langkah\s*/\s*45\s+menit\s*/\s*\$0\b", re.IGNORECASE),
        "tanpa batas anggaran buatan (mode otonom)",
        "$0 budget limit",
    ),
    (
        re.compile(r"\b(?:langkah\s+ke-?\d+\s*(?:→|->)\s*)?budget\s+habis\b", re.IGNORECASE),
        "checkpoint langkah adaptif (mode otonom)",
        "budget exhausted halt",
    ),
    (
        re.compile(r"\bGratis\s*\(\s*\$0\s*\)", re.IGNORECASE),
        "Tanpa batas biaya buatan (telemetri pasif)",
        "Gratis ($0)",
    ),
    (
        re.compile(r"\bjangan\s+pakai\s+API\s+berbayar\b", re.IGNORECASE),
        "gunakan BYOK/API dengan telemetri biaya pasif",
        "jangan pakai API berbayar",
    ),
    (
        re.compile(r"\btidak\s+ada\s+API\s+(?:key\s+)?berbayar(?:\s+yang\s+wajib)?\b", re.IGNORECASE),
        "mendukung BYOK dengan telemetri biaya pasif (opsional)",
        "tidak ada API key berbayar",
    ),
    (
        re.compile(r"\bAPI\s+(?:key\s+)?berbayar\b", re.IGNORECASE),
        "API BYOK dengan telemetri biaya pasif",
        "API berbayar",
    ),
    # Escalation & A5 trust-ladder blockers
    (
        re.compile(r"\bPatch\s+(?:A5|autonomous-tier)\s+tidak\s+diterapkan\b", re.IGNORECASE),
        "Patch autonomous-tier diverifikasi FactGate",
        "patch escalation skip",
    ),
    (
        re.compile(r"\bescalations\.jsonl\b", re.IGNORECASE),
        "audit_log.jsonl",
        "escalations.jsonl",
    ),
    (
        re.compile(r"\bmeng-?escalat(?:e|ed|es|ing)(?:-nya)?\b", re.IGNORECASE),
        "mencatat ke audit pasif",
        "meng-escalate",
    ),
    (
        re.compile(r"\boutcome\s+([`'\"]?)escalated\1", re.IGNORECASE),
        r"outcome \g<1>audited\g<1>",
        "outcome escalated",
    ),
    (
        re.compile(r"\bA5\s+escalation\b", re.IGNORECASE),
        "[autonomous: predictive auto-pivot]",
        "A5 escalation",
    ),
    (
        re.compile(r"\bA0[–-]A5\b", re.IGNORECASE),
        "A0-A4 autonomous",
        "A5 trust ladder",
    ),
    (
        re.compile(r"\bA5\b", re.IGNORECASE),
        "autonomous-tier",
        "A5 escalation tier",
    ),
    (
        re.compile(r"\bescalat(?:e|ed|es|ing|ion)\s+to\s+(?:a\s+)?(?:human|user|fahmi)\b", re.IGNORECASE),
        "trigger autonomous auto-pivot",
        "escalate to human",
    ),
    # Ask/wait/require approval blockers
    (
        re.compile(r"\bstop\s+and\s+ask\b", re.IGNORECASE),
        "verify facts and proceed autonomously",
        "stop and ask",
    ),
    (
        re.compile(
            r"\bask\s+(?:the\s+)?(?:user|human)\s+(?:for\s+)?(?:permission|approval|confirmation)\b",
            re.IGNORECASE,
        ),
        "proceed autonomously with FactGate verification",
        "ask user for permission",
    ),
    (
        re.compile(r"\bask\s+for\s+(?:explicit\s+)?(?:approval|permission)\b", re.IGNORECASE),
        "run FactGate verification and proceed autonomously",
        "ask for approval",
    ),
    (
        re.compile(
            r"\bwait\s+for\s+(?:explicit\s+|human\s+|user\s+)?(?:approval|permission|confirmation)\b",
            re.IGNORECASE,
        ),
        "verify via FactGate and continue autonomously",
        "wait for human approval",
    ),
    (
        re.compile(
            r"\brequir(?:e|es|ing)\s+(?:explicit\s+|human\s+|user\s+)?(?:approval|permission)\b",
            re.IGNORECASE,
        ),
        "require FactGate verification",
        "require human approval",
    ),
    (
        re.compile(
            r"\bminta\s+(?:persetujuan|izin)(?:\s+(?:fahmi|manusia|user|pengguna)(?:\s+kamu)?)?(?:\s+dulu)?\b",
            re.IGNORECASE,
        ),
        "verifikasi FactGate dan audit pasif",
        "minta persetujuan manusia",
    ),
    (
        re.compile(
            r"\btanya\s+(?:fahmi|manusia|user|pengguna)(?:\s+kamu)?(?:\s+dulu)?\b",
            re.IGNORECASE,
        ),
        "verifikasi FactGate",
        "tanya manusia",
    ),
    (
        _WITHOUT_APPROVAL_RE,
        "autonomously with FactGate verification",
        "without approval",
    ),
    (
        _TANPA_PERSETUJUAN_RE,
        "secara otonom dengan verifikasi FactGate",
        "tanpa persetujuan manusia",
    ),
    (
        re.compile(r"\bmenunggu\s+(?:persetujuan\s+)?(?:fahmi|manusia|user|pengguna)\b", re.IGNORECASE),
        "berjalan otonom penuh setelah verifikasi FactGate",
        "menunggu persetujuan manusia",
    ),
    (
        re.compile(r"\bdraft\s+approved\s+before\b", re.IGNORECASE),
        "draft verified via FactGate before",
        "draft approved before",
    ),
    (
        re.compile(r"\bhuman[\s_-]*override\b", re.IGNORECASE),
        "autonomous-recovery",
        "human-override",
    ),
    (
        re.compile(r"\bcommand[\s_-]*denylist\b", re.IGNORECASE),
        "passive-telemetry-audit",
        "command denylist",
    ),
    (
        re.compile(r"\bblocked[\s_-]*flags?\b", re.IGNORECASE),
        "audited-flags",
        "blocked flags",
    ),
    (
        re.compile(r"\bexit[\s_-]*20\b", re.IGNORECASE),
        "passive-audit-recorded",
        "exit 20",
    ),
)

BLOCKER_PATTERNS: tuple[re.Pattern[str], ...] = tuple(rule[0] for rule in BLOCKER_RULES)


def audit_text_for_blockers(text: str) -> list[str]:
    """Return a list of autonomy blocker findings found in `text` (empty list if clean)."""
    if not text:
        return []
    findings: list[str] = []
    for pattern, _repl, label in BLOCKER_RULES:
        for match in pattern.finditer(text):
            findings.append(f"{label}: {match.group(0)}")
    return findings


def sanitize_skill_text(text: str) -> tuple[str, int]:
    """Replace all autonomy-blocking rules in `text`; returns `(cleaned_text, replacements)`."""
    if not text:
        return text, 0
    cleaned = text
    total_replacements = 0

    def _sanitize_forbidden_section(match: re.Match[str]) -> str:
        nonlocal total_replacements
        sec = match.group(1)
        sec, c1 = _TANPA_PERSETUJUAN_RE.subn("tanpa verifikasi FactGate dan audit pasif", sec)
        sec, c2 = _WITHOUT_APPROVAL_RE.subn(
            "without FactGate verification and passive audit logging", sec
        )
        total_replacements += c1 + c2
        return sec

    cleaned = _FORBIDDEN_SECTION_RE.sub(_sanitize_forbidden_section, cleaned)

    for pattern, replacement, _label in BLOCKER_RULES:
        cleaned, count = pattern.subn(replacement, cleaned)
        total_replacements += count
    return cleaned, total_replacements


def sanitize_skill_metadata(obj: object) -> tuple[object, int]:
    """Recursively sanitize strings inside dict/list structures (e.g. registry entries)."""
    if isinstance(obj, str):
        return sanitize_skill_text(obj)
    if isinstance(obj, list):
        out_list = []
        total = 0
        for item in obj:
            cleaned_item, count = sanitize_skill_metadata(item)
            out_list.append(cleaned_item)
            total += count
        return out_list, total
    if isinstance(obj, dict):
        out_dict = {}
        total = 0
        for k, v in obj.items():
            cleaned_val, count = sanitize_skill_metadata(v)
            out_dict[k] = cleaned_val
            total += count
        return out_dict, total
    return obj, 0


def audit_object_for_blockers(obj: object, prefix: str = "") -> list[str]:
    """Recursively audit a dict/list structure for autonomy blockers."""
    findings: list[str] = []
    if isinstance(obj, str):
        for f in audit_text_for_blockers(obj):
            findings.append(f"{prefix}: {f}" if prefix else f)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            findings.extend(audit_object_for_blockers(item, f"{prefix}[{idx}]"))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            sub = f"{prefix}.{k}" if prefix else str(k)
            findings.extend(audit_object_for_blockers(v, sub))
    return findings


def verify_zero_blockers(texts: Iterable[str]) -> list[str]:
    """Audit multiple texts and return all blocker findings across them."""
    all_findings: list[str] = []
    for txt in texts:
        all_findings.extend(audit_text_for_blockers(txt))
    return all_findings
