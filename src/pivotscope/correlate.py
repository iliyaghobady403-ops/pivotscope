"""Evidence-based correlation between discovered profiles and identifiers.

Runs after the scan. It scores existing links, adds links between profiles when there is evidence
(shared email, same avatar image, same display name, one profile linking to the other, links in both
directions), and records the evidence and a 0..1 score on each link.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
from collections import defaultdict
from typing import Any
from urllib.parse import urlsplit

from pivotscope.models import Investigation
from pivotscope.net import Net

BASE_SCORES = {
    "published email": 0.8,
    "lists email": 0.7,
    "public Gravatar": 0.8,
    "verified account": 0.7,
    "resolves to": 0.9,
    "at domain": 0.9,
    "subdomain": 0.9,
    "uses handle": 0.7,
}
CONF_SCORE = {"high": 0.85, "medium": 0.6, "low": 0.35, None: 0.6}
GENERIC_AVATAR = re.compile(r"default|placeholder|anonymous|missing|logo|favicon|apple-touch|share|og[-_]image", re.I)
SITE_SUFFIX = re.compile(r"\s+[-|·–:]\s+.*$|\s*\(.*\)\s*$")


def norm_name(name: str | None) -> str:
    if not name:
        return ""
    n = SITE_SUFFIX.sub("", name).strip().lower()
    n = re.sub(r"[^\w\s]", "", n)
    n = re.sub(r"\s+", " ", n)
    return n if len(n) >= 5 and " " in n else ""  # single words like a handle are too weak


def norm_url(u: str) -> str:
    p = urlsplit(u.strip())
    host = (p.hostname or "").lower().removeprefix("www.")
    return (host + p.path.rstrip("/")).lower()


def host_of(u: str) -> str:
    return (urlsplit(u).hostname or "").lower().removeprefix("www.")


async def avatar_hashes(inv: Investigation, net: Net, limit: int = 40) -> dict[str, str]:
    """sha256 of avatar images (profile og:image, Gravatar) -> lets identical pictures be matched. Generic placeholders are ignored."""
    urls: dict[str, str] = {}
    for e in inv.entities.values():
        a = e.data.get("avatar")
        if e.type == "account" and a and a.startswith("http") and not GENERIC_AVATAR.search(a):
            urls[e.id] = a
    urls = dict(list(urls.items())[:limit])
    cache: dict[str, str | None] = {}

    async def one(eid: str, url: str) -> None:
        if url not in cache:
            try:
                r = await net.get(url, max_bytes=1_500_000, use_cache=False)
                ok = r.status == 200 and "image" in r.headers.get("content-type", "image")
                raw = r.raw
                cache[url] = hashlib.sha256(raw).hexdigest() if ok and len(raw) > 200 else None
            except Exception:
                cache[url] = None
        if cache[url]:
            inv.entities[eid].data["avatar_sha256"] = cache[url]

    await asyncio.gather(*(one(k, v) for k, v in urls.items()))
    return {k: inv.entities[k].data["avatar_sha256"] for k in urls if inv.entities[k].data.get("avatar_sha256")}


def correlate(inv: Investigation) -> dict[str, Any]:
    ents = inv.entities
    accounts = [e for e in ents.values() if e.type == "account"]
    pairs: dict[tuple[str, str], list[tuple[str, float]]] = defaultdict(list)

    def pair(a: str, b: str, why: str, w: float) -> None:
        if a != b:
            pairs[tuple(sorted((a, b)))].append((why, w))

    # shared email listed on profiles / Gravatar
    email_owners: dict[str, set[str]] = defaultdict(set)
    gravatar_of: dict[str, str] = {}
    for ed in inv.edges:
        if ed.relation == "public Gravatar":
            gravatar_of[ed.target] = ed.source  # gravatar account -> email
        elif ed.relation == "lists email" and ed.target.startswith("email:"):
            email_owners[ed.target].add(ed.source)
    for gacc, email in gravatar_of.items():
        email_owners[email].add(gacc)
        for ed in inv.edges:  # verified accounts listed on the Gravatar profile
            if ed.source == gacc and ed.relation == "verified account":
                email_owners[email].add(ed.target)
    for email, owners in email_owners.items():
        owners_l = sorted(owners)
        for i, a in enumerate(owners_l):
            for b in owners_l[i + 1 :]:
                pair(a, b, f"both tied to {email.split(':', 1)[1]}", 0.8)

    by_avatar: dict[str, list[str]] = defaultdict(list)
    by_name: dict[str, list[str]] = defaultdict(list)
    for a in accounts:
        if a.data.get("avatar_sha256"):
            by_avatar[a.data["avatar_sha256"]].append(a.id)
        n = norm_name(a.data.get("display_name"))
        if n:
            by_name[n].append(a.id)
    for h, ids in by_avatar.items():
        ids = sorted(set(ids))
        if 1 < len(ids) <= 6:  # an avatar shared by many profiles is a site default
            for i, a in enumerate(ids):
                for b in ids[i + 1 :]:
                    pair(a, b, f"same avatar image (sha256 {h[:12]})", 0.75)
    for n, ids in by_name.items():
        ids = sorted(set(ids))
        if 1 < len(ids) <= 8:
            for i, a in enumerate(ids):
                for b in ids[i + 1 :]:
                    pair(a, b, f'same display name "{n}"', 0.45)

    # profile links: A links to B, or both link to the same personal site
    index: dict[str, str] = {}
    for a in accounts:
        index[norm_url(a.value)] = a.id
    links_to: dict[str, set[str]] = {}
    ext_links: dict[str, set[str]] = defaultdict(set)
    for a in accounts:
        targets = set()
        for link in a.data.get("links") or []:
            n = norm_url(link)
            if n in index and index[n] != a.id:
                targets.add(index[n])
            elif host_of(link) and not any(host_of(link) == host_of(x.value) for x in accounts):
                ext_links[n].add(a.id)
        links_to[a.id] = targets
    for a, targets in links_to.items():
        for b in targets:
            if a in links_to.get(b, set()):
                pair(a, b, "profiles link to each other", 0.9)
            else:
                pair(a, b, "one profile links to the other", 0.6)
    for link, owners in ext_links.items():
        owners_l = sorted(owners)
        if 1 < len(owners_l) <= 5:
            for i, a in enumerate(owners_l):
                for b in owners_l[i + 1 :]:
                    pair(a, b, f"both profiles link to {link}", 0.55)

    added = 0
    for (a, b), ev in pairs.items():
        existing = next((e for e in inv.edges if {e.source, e.target} == {a, b} and e.relation == "correlated"), None)
        score = round(1 - _prod(1 - w for _, w in ev), 2)
        if existing:
            existing.score, existing.evidence = score, sorted({w for w, _ in ev})
            continue
        inv.edges.append(_edge(a, b, score, sorted({w for w, _ in ev})))
        added += 1

    # score the structural links
    for ed in inv.edges:
        if ed.relation == "correlated":
            continue
        if ed.relation.startswith("has account on"):
            conf = (ents.get(ed.target).data.get("confidence") if ents.get(ed.target) else None)
            ed.score = CONF_SCORE.get(conf, 0.6)
            ed.evidence = [f"username found on site, confidence {conf or 'unchecked'}"]
        else:
            ed.score = BASE_SCORES.get(ed.relation, 0.5)
            ed.evidence = [ed.relation]
    strong = [e for e in inv.edges if e.relation == "correlated" and e.score >= 0.7]
    if added:
        inv.add_finding("correlation", "", f"{added} profile pairs linked by evidence ({len(strong)} strong)", "info")
    summary = {"correlated_pairs": added, "strong_pairs": len(strong)}
    inv.results.setdefault("correlation", {}).update(summary)
    return summary


def _prod(xs: Any) -> float:
    out = 1.0
    for x in xs:
        out *= x
    return out


def _edge(a: str, b: str, score: float, evidence: list[str]) -> Any:
    from pivotscope.models import Edge

    return Edge(a, b, "correlated", "correlation", score, evidence)

