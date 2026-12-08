"""Secret/PII scrubber and Chain-of-Thought (CoT) stripper for `muse-re`."""

from __future__ import annotations

import copy
import math
import re
from typing import Any, Mapping

REDACTED_SECRET = "[REDACTED:secret]"
REDACTED_PEOPLE = "[REDACTED:people]"
REDACTED_VAULT = "[REDACTED:vault]"
REDACTED_LOCATION = "[REDACTED:location]"

SECRET_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "token",
        "secret",
        "api_key",
        "apikey",
        "api-key",
        "access_token",
        "auth_token",
        "refresh_token",
        "session_token",
        "client_secret",
        "private_key",
        "bearer",
        "authorization",
    }
)

RAW_COT_KEYS: frozenset[str] = frozenset(
    {
        "cot",
        "raw_cot",
        "thinking",
        "thinking_trace",
        "reasoning",
        "reasoning_trace",
        "raw_transcript",
        "transcript",
        "messages",
    }
)

_PEM_RAW_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_PEM_ESCAPED_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:\\n|[^\n])*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_PEM_HEADER_FALLBACK_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[^\r\n]*")

SECRET_VALUE_RES: tuple[re.Pattern[str], ...] = (
    _PEM_RAW_RE,
    _PEM_ESCAPED_RE,
    _PEM_HEADER_FALLBACK_RE,
    re.compile(
        r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|session[_-]?token|"
        r"client[_-]?secret|private[_-]?key|password|passwd|secret)\s*[:=]\s*"
        r"(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s,;\]\}]+)"
    ),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9\-_]{10,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
)

PEOPLE_RE = re.compile(r"(?:memory/)?people/[^\s\"'`,;\]]+")
VAULT_RE = re.compile(r"[~.]?/?\.?config/muse/vault[^\s\"'`,;\]]*|vault/[^\s\"'`,;\]]+")
COORD_RE = re.compile(r"(?<![\w.])-?\d{1,3}\.\d{4,}\s*,\s*-?\d{1,3}\.\d{4,}")

_ENTROPY_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/_-]{24,}={0,2}")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_HASH_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
_ULID_RE = re.compile(r"^[0-7][0-9A-HJKMNP-TV-Z]{25}$")


def shannon_entropy(token: str) -> float:
    """Compute Shannon entropy (bits per character) of `token`."""
    if not token:
        return 0.0
    length = len(token)
    counts: dict[str, int] = {}
    for ch in token:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _scrub_high_entropy(text: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        tok = match.group(0)
        if _UUID_RE.match(tok) or _HEX_HASH_RE.match(tok) or _ULID_RE.match(tok):
            return tok
        if "/" in tok or tok.startswith("route-"):
            return tok
        has_upper = any(c.isupper() for c in tok)
        has_lower = any(c.islower() for c in tok)
        has_digit = any(c.isdigit() for c in tok)
        if (has_upper + has_lower + has_digit) >= 3 and shannon_entropy(tok) >= 4.2:
            return REDACTED_SECRET
        return tok

    return _ENTROPY_CANDIDATE_RE.sub(_replace, text)


def scrub_text(text: str) -> str:
    """Redact API keys, credentials, private keys, vault/people paths, and high-entropy secrets."""
    if not isinstance(text, str) or not text:
        return text
    out = text
    for pattern in SECRET_VALUE_RES:
        out = pattern.sub(REDACTED_SECRET, out)
    out = PEOPLE_RE.sub(REDACTED_PEOPLE, out)
    out = VAULT_RE.sub(REDACTED_VAULT, out)
    out = COORD_RE.sub(REDACTED_LOCATION, out)
    out = _scrub_high_entropy(out)
    return out


def scrub_obj(obj: Any) -> Any:
    """Recursively scrub secrets and PII across JSON-serializable structures."""
    if isinstance(obj, str):
        return scrub_text(obj)
    if isinstance(obj, Mapping):
        cleaned: dict[Any, Any] = {}
        for k, v in obj.items():
            key_low = str(k).strip().lower()
            if key_low in SECRET_KEYS:
                cleaned[k] = REDACTED_SECRET
            else:
                cleaned[k] = scrub_obj(v)
        return cleaned
    if isinstance(obj, list):
        return [scrub_obj(item) for item in obj]
    if isinstance(obj, tuple):
        return [scrub_obj(item) for item in obj]
    return obj


def _strip_raw_cot_keys(obj: Any) -> Any:
    """Recursively strip maker Chain-of-Thought/reasoning keys before evaluation."""
    if isinstance(obj, Mapping):
        out: dict[Any, Any] = {}
        for k, v in obj.items():
            if str(k).strip().lower() in RAW_COT_KEYS:
                continue
            out[k] = _strip_raw_cot_keys(v)
        return out
    if isinstance(obj, list):
        return [_strip_raw_cot_keys(item) for item in obj]
    if isinstance(obj, tuple):
        return [_strip_raw_cot_keys(item) for item in obj]
    return copy.deepcopy(obj)


def strip_raw_cot_keys(obj: Any) -> Any:
    """Public alias for `_strip_raw_cot_keys`."""
    return _strip_raw_cot_keys(obj)
