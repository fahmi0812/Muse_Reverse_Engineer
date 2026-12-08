"""Hybrid BM25 + Bilingual Domain-Alias Skill Router for `muse-re`."""

from __future__ import annotations

from collections import Counter, defaultdict
import json
import math
from pathlib import Path
import re
from typing import Any

from muse_re.core.config_loader import resolve_config_file

DOMAIN_ALIASES: dict[str, list[str]] = {
    "reverse-engineering": [
        "reverse",
        "engineer",
        "reverse-engineer",
        "reverse-engineering",
        "bedah",
        "bongkar",
        "decompile",
        "blueprint",
        "cetak",
        "biru",
        "daur",
        "ulang",
        "recycle",
        "reusable",
        "apk",
        "factproof",
        "artefak",
        "artifact",
    ],
    "core-rsi": [
        "rsi",
        "self-audit",
        "audit",
        "interrogate",
        "council",
        "contribute",
        "swarm",
        "otonom",
        "autonomous",
        "loop",
        "evaluasi",
        "verifikasi",
        "verify",
        "router",
    ],
    "fullstack-delivery": [
        "fullstack",
        "full-stack",
        "backend",
        "frontend",
        "api",
        "rest",
        "fastapi",
        "react",
        "nextjs",
        "next.js",
        "typescript",
        "python",
        "rust",
        "database",
        "sql",
        "tdd",
        "testing",
        "test",
        "deploy",
        "ci",
        "cd",
        "web",
        "kode",
        "code",
    ],
    "devops-infra": [
        "devops",
        "infra",
        "infrastructure",
        "docker",
        "kubernetes",
        "k8s",
        "terraform",
        "aws",
        "cloud",
        "sre",
        "observability",
        "opentelemetry",
        "helm",
        "server",
        "container",
    ],
    "design-media": [
        "design",
        "desain",
        "ui",
        "ux",
        "css",
        "tailwind",
        "anti-slop",
        "antislop",
        "visual",
        "screenshot",
        "layout",
        "blender",
        "3d",
        "animation",
        "animasi",
        "video",
        "remotion",
        "gsap",
        "tampilan",
        "halaman",
        "landing",
    ],
    "academic-campus": [
        "academic",
        "akademik",
        "kampus",
        "kuliah",
        "skripsi",
        "tesis",
        "thesis",
        "disertasi",
        "paper",
        "jurnal",
        "journal",
        "riset",
        "research",
        "prisma",
        "zotero",
        "sitasi",
        "citation",
        "abstrak",
        "makalah",
        "systematic",
    ],
    "office-corporate": [
        "office",
        "kantor",
        "corporate",
        "email",
        "meeting",
        "rapat",
        "spreadsheet",
        "excel",
        "deck",
        "slide",
        "pptx",
        "docx",
        "laporan",
        "presentasi",
        "memo",
    ],
    "health-medical": [
        "health",
        "kesehatan",
        "medical",
        "medis",
        "biomedical",
        "pubmed",
        "clinical",
        "fhir",
        "genomics",
        "literacy",
    ],
    "security-defensive": [
        "security",
        "keamanan",
        "owasp",
        "secret",
        "scan",
        "taint",
        "sandbox",
        "defensive",
        "privacy",
    ],
    "writing-language": [
        "writing",
        "menulis",
        "naskah",
        "bahasa",
        "indonesia",
        "prose",
        "artikel",
        "humanizer",
        "editorial",
    ],
}

# Maps raw registry `domain` labels into canonical DOMAIN_ALIASES keys.
_DOMAIN_NORMALIZATION: dict[str, str] = {
    "reverse-engineering": "reverse-engineering",
    "universal-reverse-engineer": "reverse-engineering",
    "core rsi": "core-rsi",
    "agent & orchestration": "core-rsi",
    "full-stack development": "fullstack-delivery",
    "fullstack-delivery": "fullstack-delivery",
    "devops & infra": "devops-infra",
    "design & media": "design-media",
    "video": "design-media",
    "gap fillers": "design-media",
    "college & academic": "academic-campus",
    "research": "academic-campus",
    "office & corporate": "office-corporate",
    "health & medical": "health-medical",
    "security (defensive)": "security-defensive",
    "writing & language (id)": "writing-language",
}

STOPWORDS: frozenset[str] = frozenset(
    {
        "a",
        "an",
        "the",
        "and",
        "or",
        "of",
        "to",
        "in",
        "on",
        "for",
        "with",
        "is",
        "are",
        "be",
        "do",
        "can",
        "how",
        "what",
        "why",
        "when",
        "where",
        "which",
        "who",
        "this",
        "that",
        "from",
        "by",
        "at",
        "as",
        "dan",
        "yang",
        "untuk",
        "di",
        "ke",
        "dari",
        "dengan",
        "buat",
        "bikin",
        "adalah",
        "ini",
        "itu",
        "pada",
        "oleh",
        "dalam",
        "atau",
        "juga",
        "bisa",
        "akan",
        "cara",
        "tolong",
        "menjadi",
        "sebuah",
        "semua",
        "tentang",
    }
)

_TOKEN_RE = re.compile(r"[a-z0-9]+(?:[.\-_][a-z0-9]+)*")


def parse_frontmatter(content: str) -> tuple[dict[str, str], str]:
    """Parse YAML-style frontmatter from a SKILL.md string."""
    if not content.startswith("---"):
        return {}, content
    parts = content.split("---", 2)
    if len(parts) < 3:
        return {}, content
    fm_raw, body = parts[1], parts[2]
    meta: dict[str, str] = {}
    for line in fm_raw.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            meta[k.strip().lower()] = v.strip().strip("\"'")
    return meta, body


def tokenize(text: str) -> list[str]:
    """Tokenize text into normalized search tokens (preserving hyphen/dot parts)."""
    if not text:
        return []
    raw_tokens = _TOKEN_RE.findall(text.lower())
    out: list[str] = []
    for tok in raw_tokens:
        if len(tok) < 2 or tok in STOPWORDS:
            continue
        out.append(tok)
        if "-" in tok or "." in tok or "_" in tok:
            for part in re.split(r"[-._]", tok):
                if len(part) >= 2 and part not in STOPWORDS and part != tok:
                    out.append(part)
    return out


def _canonical_domain(raw_domain: str, name: str = "", desc: str = "") -> str:
    low = (raw_domain or "").strip().lower()
    if low in _DOMAIN_NORMALIZATION:
        return _DOMAIN_NORMALIZATION[low]
    if low in DOMAIN_ALIASES:
        return low
    combined = set(tokenize(f"{raw_domain} {name} {desc}"))
    for dom, aliases in DOMAIN_ALIASES.items():
        if any(a in combined for a in aliases):
            return dom
    return low or "general"


class HybridRouter:
    """BM25 + Bilingual Domain-Alias skill router backed by `config/skills_registry.json`."""

    def __init__(
        self,
        registry_path: str | Path | None = None,
        skills_dir: str | Path | None = None,
    ) -> None:
        self.registry_path = self._resolve_registry_path(registry_path)
        self.skills_dir = self._resolve_skills_dir(skills_dir)
        self.skills: list[dict[str, Any]] = []
        self.df: Counter[str] = Counter()
        self.doc_count: int = 0
        self.avg_dl: float = 1.0
        self._load()

    def _resolve_registry_path(self, registry_path: str | Path | None) -> Path:
        if registry_path is not None:
            return Path(registry_path).resolve()
        resolved = resolve_config_file("skills_registry.json")
        if resolved is not None:
            return resolved.resolve()
        return (
            Path(__file__).resolve().parent.parent.parent
            / "config"
            / "skills_registry.json"
        ).resolve()

    def _resolve_skills_dir(self, skills_dir: str | Path | None) -> Path:
        if skills_dir is not None:
            return Path(skills_dir).resolve()
        return (Path(__file__).resolve().parent.parent.parent / "skills").resolve()

    def _index_entry(self, entry: dict[str, Any]) -> dict[str, Any]:
        name = str(entry.get("name") or "")
        domain = str(entry.get("domain") or "general")
        description = str(entry.get("description") or entry.get("notes") or "")
        keywords_raw = entry.get("keywords") or []
        keywords_list = [str(k) for k in keywords_raw] if isinstance(keywords_raw, list) else []
        canon_domain = _canonical_domain(domain, name, description)

        name_tokens = tokenize(name)
        domain_tokens = tokenize(f"{domain} {canon_domain}")
        keyword_tokens = tokenize(" ".join(keywords_list))
        desc_tokens = tokenize(description)
        all_tokens = name_tokens + domain_tokens + keyword_tokens + desc_tokens

        return {
            "name": name,
            "domain": domain,
            "canonical_domain": canon_domain,
            "description": description,
            "type": str(entry.get("type") or "original"),
            "tier": str(entry.get("tier") or "core"),
            "path": str(entry.get("path") or entry.get("url") or ""),
            "keywords": keywords_list,
            "_name_tokens": name_tokens,
            "_domain_tokens": domain_tokens,
            "_keyword_tokens": keyword_tokens,
            "_desc_tokens": desc_tokens,
            "_all_tokens": all_tokens,
        }

    def _load(self) -> None:
        entries_by_name: dict[str, dict[str, Any]] = {}

        if self.registry_path.is_file():
            try:
                data = json.loads(self.registry_path.read_text(encoding="utf-8"))
                raw_list = data.get("skills", []) if isinstance(data, dict) else []
                for item in raw_list:
                    if isinstance(item, dict) and item.get("name"):
                        indexed = self._index_entry(item)
                        entries_by_name[indexed["name"]] = indexed
            except (OSError, json.JSONDecodeError):
                pass

        # Ensure any local skills/<name>/SKILL.md not yet in registry are also discoverable.
        if self.skills_dir.is_dir():
            for skill_md in sorted(self.skills_dir.glob("*/SKILL.md")):
                try:
                    content = skill_md.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                meta, body = parse_frontmatter(content)
                name = meta.get("name") or skill_md.parent.name
                desc = meta.get("description") or ""
                if not desc:
                    for line in body.splitlines():
                        s = line.strip()
                        if s and not s.startswith("#"):
                            desc = s[:220]
                            break
                if name not in entries_by_name:
                    entries_by_name[name] = self._index_entry(
                        {
                            "name": name,
                            "domain": meta.get("domain") or "general",
                            "description": desc,
                            "type": meta.get("type") or "original",
                            "tier": meta.get("tier") or "core",
                            "path": str(skill_md),
                            "keywords": tokenize(f"{name} {desc}"),
                        }
                    )

        self.skills = list(entries_by_name.values())
        self.doc_count = len(self.skills)
        if self.doc_count > 0:
            self.avg_dl = sum(max(1, len(s["_all_tokens"])) for s in self.skills) / self.doc_count
        else:
            self.avg_dl = 1.0

        self.df = Counter()
        for s in self.skills:
            for term in set(s["_all_tokens"]):
                self.df[term] += 1

    def _matched_alias_domains(self, query: str) -> set[str]:
        q_tokens = set(tokenize(query))
        q_low = (query or "").lower()
        matched: set[str] = set()
        for dom, aliases in DOMAIN_ALIASES.items():
            if dom in q_tokens or dom in q_low:
                matched.add(dom)
                continue
            for alias in aliases:
                if alias in q_tokens or ("-" in alias and alias in q_low):
                    matched.add(dom)
                    break
        return matched

    def estimate_domain_count(self, query: str) -> int:
        """Estimate the number of distinct knowledge domains spanned by `query`."""
        if not query or not query.strip():
            return 0
        matched_aliases = self._matched_alias_domains(query)
        if matched_aliases:
            return len(matched_aliases)
        top_hits = self.route(query, top_k=3)
        if not top_hits:
            return 1
        domains = {h.get("canonical_domain") or h.get("domain") or "general" for h in top_hits}
        return max(1, len(domains))

    @staticmethod
    def _tier_rank(skill: dict[str, Any]) -> int:
        stype = skill.get("type", "")
        if stype == "original":
            return 0
        if stype == "lumitome-reference":
            return 3
        return 1 if skill.get("tier") == "core" else 2

    def route(self, query: str, top_k: int = 5) -> list[dict[str, Any]]:
        """Rank and return top-k matching skills for a bilingual ID/EN query."""
        limit = max(1, int(top_k))
        if not self.skills:
            return []

        q_tokens = tokenize(query)
        if not q_tokens:
            return [
                {
                    "name": s["name"],
                    "domain": s["domain"],
                    "canonical_domain": s["canonical_domain"],
                    "description": s["description"],
                    "type": s["type"],
                    "tier": s["tier"],
                    "path": s["path"],
                    "score": 0.0,
                }
                for s in self.skills[:limit]
            ]

        boosted_domains = self._matched_alias_domains(query)
        q_low = query.lower()
        k1 = 1.2
        b = 0.75
        scores: dict[int, float] = defaultdict(float)

        for idx, s in enumerate(self.skills):
            score = 0.0
            dl = max(1, len(s["_all_tokens"]))
            s_name_low = s["name"].lower()
            s_name_parts = set(re.split(r"[-._/]", s_name_low))

            # Exact or partial skill-name match boost.
            if s_name_low in q_low:
                score += 20.0
            else:
                name_part_hits = sum(1 for qt in set(q_tokens) if qt in s_name_parts)
                if name_part_hits:
                    score += 8.0 * name_part_hits

            # Bilingual domain-alias match boost.
            if s["canonical_domain"] in boosted_domains:
                score += 10.0

            # BM25 weighted field matching.
            name_toks = s["_name_tokens"]
            kw_toks = s["_keyword_tokens"]
            dom_toks = s["_domain_tokens"]
            desc_toks = s["_desc_tokens"]

            bm25_sum = 0.0
            for qt in q_tokens:
                df_val = self.df.get(qt, 0)
                if df_val == 0:
                    continue
                idf = math.log((self.doc_count - df_val + 0.5) / (df_val + 0.5) + 1.0)
                tf = (
                    name_toks.count(qt) * 6.0
                    + kw_toks.count(qt) * 3.5
                    + dom_toks.count(qt) * 2.5
                    + desc_toks.count(qt) * 1.5
                )
                if tf > 0:
                    num = tf * (k1 + 1.0)
                    den = tf + k1 * (1.0 - b + b * (dl / self.avg_dl))
                    bm25_sum += idf * (num / den)

            total = score + bm25_sum
            if total > 0.0:
                if s["type"] == "original":
                    total += 8.0
                elif s["tier"] == "core" and s["type"] != "lumitome-reference":
                    total += 2.0
                scores[idx] = total

        ranked = sorted(
            scores.items(),
            key=lambda item: (
                -round(item[1], 4),
                self._tier_rank(self.skills[item[0]]),
                self.skills[item[0]]["name"],
            ),
        )

        results: list[dict[str, Any]] = []
        for idx, sc in ranked[:limit]:
            orig = self.skills[idx]
            results.append(
                {
                    "name": orig["name"],
                    "domain": orig["domain"],
                    "canonical_domain": orig["canonical_domain"],
                    "description": orig["description"],
                    "type": orig["type"],
                    "tier": orig["tier"],
                    "path": orig["path"],
                    "score": round(sc, 4),
                }
            )
        return results
