"""Infer a domain's email naming convention from addresses seen in public sources (no mail is ever sent or probed)."""

from __future__ import annotations

import re
from collections import Counter

ROLE_LOCALS = {
    "admin", "administrator", "info", "contact", "support", "sales", "hello", "help", "billing", "abuse", "postmaster", "noreply", "no-reply",
    "webmaster", "security", "hr", "jobs", "careers", "marketing", "office", "team", "press", "media", "privacy", "legal", "dmarc", "hostmaster",
    "dns", "root", "mail", "service", "enquiries", "inquiries", "newsletter", "feedback", "reports", "pgp", "noc",
}  # fmt: skip

PATTERNS = [
    ("first.last", re.compile(r"^[a-z]{2,}\.[a-z]{2,}$")),
    ("first_last", re.compile(r"^[a-z]{2,}_[a-z]{2,}$")),
    ("first-last", re.compile(r"^[a-z]{2,}-[a-z]{2,}$")),
    ("f.last", re.compile(r"^[a-z]\.[a-z]{2,}$")),
    ("first.l", re.compile(r"^[a-z]{2,}\.[a-z]$")),
    ("firstlast / flast / first", re.compile(r"^[a-z]{3,20}$")),
]


def classify(local: str) -> str | None:
    local = local.lower().split("+")[0]
    if local in ROLE_LOCALS:
        return None
    for name, rx in PATTERNS:
        if rx.match(local):
            return name
    return None


def infer_format(emails: list[str]) -> dict[str, object]:
    """Dominant naming pattern among personal-looking addresses."""
    counts: Counter[str] = Counter()
    for e in emails:
        p = classify(e.split("@", 1)[0])
        if p:
            counts[p] += 1
    if not counts:
        return {"pattern": None, "confidence": 0.0, "samples": 0}
    pattern, n = counts.most_common(1)[0]
    total = sum(counts.values())
    return {"pattern": pattern, "confidence": round(n / total, 2), "samples": total, "counts": dict(counts)}


def candidates(full_name: str, domain: str, pattern: str | None = None) -> list[str]:
    """Candidate addresses for a person. With a known pattern only that shape is returned, otherwise the common ones."""
    parts = [re.sub(r"[^a-z]", "", p.lower()) for p in full_name.split() if p.strip()]
    parts = [p for p in parts if p]
    if len(parts) < 2:
        return [f"{parts[0]}@{domain}"] if parts else []
    first, last = parts[0], parts[-1]
    forms = {
        "first.last": f"{first}.{last}",
        "first_last": f"{first}_{last}",
        "first-last": f"{first}-{last}",
        "f.last": f"{first[0]}.{last}",
        "first.l": f"{first}.{last[0]}",
        "firstlast / flast / first": None,
    }
    if pattern and pattern in forms:
        locals_ = [forms[pattern]] if forms[pattern] else [f"{first}{last}", f"{first[0]}{last}", first]
    else:
        locals_ = [f"{first}.{last}", f"{first}{last}", f"{first[0]}{last}", first, f"{first}_{last}", f"{first[0]}.{last}", f"{last}", f"{first}{last[0]}"]
    return [f"{x}@{domain}" for x in dict.fromkeys(locals_)]
