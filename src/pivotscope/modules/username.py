"""Username presence across 100+ sites with self-calibrating false-positive detection.

For every site we also probe a random, almost-certainly-unregistered username. If the site
"finds" that one too, its detection rule is unreliable right now (soft-404s, WAF pages, A/B
tests...) and the hit is downgraded to `unreliable` instead of being reported as a match.
"""

from __future__ import annotations

import asyncio
import json
import re
import secrets
import string
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import quote

from pivotscope.config import Settings
from pivotscope.models import Investigation, entity_id
from pivotscope.net import Net, Response

MODULE = "username"

WAF_MARKERS = (
    "Just a moment...",
    "Attention Required! | Cloudflare",
    "cf-browser-verification",
    "cf_chl_opt",
    "px-captcha",
    "_Incapsula_Resource",
    "DDoS protection by",
    "captcha-delivery.com",
    "Please verify you are a human",
    "<title>Client Challenge</title>",
)

FOUND, NOT_FOUND, UNRELIABLE, BLOCKED, INVALID, ERROR = "found", "not_found", "unreliable", "blocked", "invalid", "error"


@dataclass
class Site:
    name: str
    url: str
    main: str
    check: str  # status | message | redirect
    category: str = "other"
    absent: list[str] = field(default_factory=list)
    present: list[str] = field(default_factory=list)
    found_code: int | None = None
    reliability: str = "verified"  # verified | limited (often blocked / geo-restricted for automated checks)
    note: str | None = None
    probe: str | None = None
    regex: str | None = None
    claimed: str | None = None
    nsfw: bool = False
    headers: dict[str, str] = field(default_factory=dict)

    def profile_url(self, user: str) -> str:
        return self.url.replace("{}", quote(user, safe="@._-"))

    def probe_url(self, user: str) -> str:
        return (self.probe or self.url).replace("{}", quote(user, safe="@._-"))

    def valid(self, user: str) -> bool:
        return not self.regex or re.search(self.regex, user) is not None


def load_sites(extra: str | Path | None = None, include_nsfw: bool = False) -> list[Site]:
    raw = json.loads(resources.files("pivotscope.data").joinpath("sites.json").read_text("utf-8"))
    if extra:
        raw.update(json.loads(Path(extra).read_text("utf-8")))
    sites = []
    for name, d in raw.items():
        if name.startswith("$"):
            continue
        s = Site(
            name=name,
            url=d["url"],
            main=d.get("main", d["url"]),
            check=d["check"],
            category=d.get("category", "other"),
            absent=d.get("absent", []),
            present=d.get("present", []),
            found_code=d.get("found_code"),
            reliability=d.get("reliability", "verified"),
            note=d.get("note"),
            probe=d.get("probe"),
            regex=d.get("regex"),
            claimed=d.get("claimed"),
            nsfw=d.get("nsfw", False),
            headers=d.get("headers", {}),
        )
        if s.nsfw and not include_nsfw:
            continue
        sites.append(s)
    return sorted(sites, key=lambda s: s.name.lower())


def classify(site: Site, resp: Response, user: str) -> str:
    """Pure detection logic — unit tested."""
    body = resp.text or ""
    if resp.status in (403, 429, 503) or any(m in body for m in WAF_MARKERS):
        return BLOCKED  # a protection page: we never try to bypass it, we just say so
    if site.check == "status":
        if 200 <= resp.status < 300:
            return FOUND
        if resp.status in (400, 404, 410) or 300 <= resp.status < 400:
            return NOT_FOUND
        return ERROR
    if site.check == "message":
        if resp.status >= 500:
            return ERROR
        hay = body + "\n" + (resp.url or "")
        if any(a and a in hay for a in site.absent):
            return NOT_FOUND
        if site.present and not any(p and p in body for p in site.present):
            return NOT_FOUND
        if site.found_code is not None:
            return FOUND if resp.status == site.found_code else NOT_FOUND
        return FOUND if resp.status < 400 else NOT_FOUND
    if site.check == "redirect":
        # redirects are not followed for these sites: a 2xx means the profile exists
        return FOUND if 200 <= resp.status < 300 and not resp.history else NOT_FOUND
    return ERROR


def random_username(n: int = 14) -> str:
    alphabet = string.ascii_lowercase + string.digits
    return "zq" + "".join(secrets.choice(alphabet) for _ in range(n - 2))


def random_controls(user: str = "") -> list[str]:
    """Three random, almost-certainly-unregistered usernames of different shapes (length and charset)."""
    letters = string.ascii_lowercase
    short = "" .join(secrets.choice(letters) for _ in range(5)) + str(secrets.randbelow(90) + 10)  # short, letters + digits
    dotted = "".join(secrets.choice(letters) for _ in range(6)) + "." + "".join(secrets.choice(letters) for _ in range(7))  # medium, with a dot
    long_ = "zq" + "".join(secrets.choice(letters + string.digits + "_") for _ in range(15))  # long, mixed
    out = []
    for c in (short, dotted, long_):
        if c.lower() != user.lower() and c not in out:
            out.append(c)
    return out


_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_OG_TITLE = re.compile(r"<meta[^>]+property=[\"']og:title[\"'][^>]+content=[\"']([^\"']+)", re.I)
_OG_IMAGE = re.compile(r"<meta[^>]+property=[\"']og:image[\"'][^>]+content=[\"']([^\"']+)", re.I)
_HREF = re.compile(r"href=[\"'](https?://[^\"'#]+)", re.I)
_BIO_SKIP = ("cdn", "static", "assets", "fonts.", "schema.org", "w3.org", "gstatic", "googleapis", "cloudflare")


def profile_signals(body: str, profile_url: str) -> dict[str, Any]:
    # Public signals on a profile page used later for correlation: name, avatar URL, linked sites, emails.
    from urllib.parse import urlsplit

    body = body[:400_000]
    title = _OG_TITLE.search(body) or _TITLE.search(body)
    img = _OG_IMAGE.search(body)
    own = (urlsplit(profile_url).hostname or "").lower().removeprefix("www.")
    links: list[str] = []
    for h in _HREF.findall(body):
        host = (urlsplit(h).hostname or "").lower().removeprefix("www.")
        if host and host != own and not host.endswith("." + own) and not any(x in host for x in _BIO_SKIP) and h not in links:
            links.append(h)
    emails = sorted({m.lower() for m in re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", body) if not m.lower().endswith((".png", ".jpg", ".svg"))})
    return {
        "display_name": re.sub(r"\s+", " ", title.group(1)).strip()[:120] if title else None,
        "avatar": img.group(1)[:500] if img else None,
        "links": links[:25],
        "emails": emails[:10],
    }


async def check_site(net: Net, site: Site, user: str, calibrate: bool = True, control: str | list[str] | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"site": site.name, "category": site.category, "url": site.profile_url(user)}
    if site.reliability != "verified":
        out["reliability"] = site.reliability
    if not site.valid(user):
        return {**out, "status": INVALID, "reason": "username format not allowed on this site"}
    try:
        follow = site.check != "redirect"
        resp = await net.get(site.probe_url(user), headers=site.headers, browser=True, follow_redirects=follow)
        status = classify(site, resp, user)
        out.update(http=resp.status, ms=int(resp.elapsed * 1000))
        page_body = resp.text or ""
        if status == FOUND and calibrate:
            controls = [control] if isinstance(control, str) else (control or random_controls(user))
            controls = [c for c in controls if site.valid(c)] or [random_username()]

            async def probe(c: str) -> str:
                try:
                    return classify(site, await net.get(site.probe_url(c), headers=site.headers, browser=True, follow_redirects=follow), c)
                except Exception:
                    return ERROR

            outcomes = list(await asyncio.gather(*(probe(c) for c in controls)))
            out["controls"] = dict(zip(controls, outcomes, strict=True))
            hits = outcomes.count(FOUND)
            unclear = sum(1 for o in outcomes if o in (BLOCKED, ERROR))
            if hits:
                status = UNRELIABLE
                out["reason"] = f"site also 'found' {hits} of {len(outcomes)} random control usernames, so detection is unreliable right now"
            elif unclear == 0:
                out["confidence"] = "high" if site.reliability == "verified" else "medium"
            elif unclear < len(outcomes):
                out["confidence"] = "medium"
                out["reason"] = f"{unclear} of {len(outcomes)} control checks were blocked or failed"
            else:
                out["confidence"] = "low"
                out["reason"] = "control checks were blocked or failed, so the hit could not be calibrated"
        elif status == FOUND:
            out["confidence"] = "low"
            out["reason"] = "calibration disabled: hit not checked against random controls"
        if status == FOUND and site.reliability != "verified" and out.get("confidence") != "low":
            out["confidence"] = "medium"
            out["reason"] = site.note or "site often limits automated checks; confirm manually"
        if status == BLOCKED and site.note:
            out["reason"] = site.note
        out["status"] = status
        if status == FOUND:
            out["signals"] = profile_signals(page_body, out["url"])
    except Exception as e:  # network errors are data, not crashes
        out.update(status=ERROR, reason=str(e)[:200])
    return out


async def run(
    target: str,
    inv: Investigation,
    net: Net,
    settings: Settings,
    depth: int = 0,
    sites: list[Site] | None = None,
    only: list[str] | None = None,
    progress: Any = None,
    **_: Any,
) -> dict[str, Any]:
    user = target.strip().lstrip("@")
    sites = sites or load_sites(settings.sites_file, settings.include_nsfw)
    if only:
        wanted = {o.lower() for o in only}
        sites = [s for s in sites if s.name.lower() in wanted or s.category.lower() in wanted]
    uid = inv.add_entity("username", user, source=MODULE, depth=depth)
    controls = random_controls(user)

    async def one(s: Site) -> dict[str, Any]:
        r = await check_site(net, s, user, settings.calibrate, controls)
        if progress:
            progress(r)
        return r

    results = await asyncio.gather(*(one(s) for s in sites))
    found = [r for r in results if r["status"] == FOUND]
    for r in found:
        aid = inv.add_entity("account", r["url"], source=MODULE, depth=depth, site=r["site"], category=r["category"], confidence=r.get("confidence"), **(r.get("signals") or {}))
        inv.link(uid, aid, f"has account on {r['site']}", MODULE)
        for e in (r.get("signals") or {}).get("emails", []):
            inv.link(aid, inv.add_entity("email", e, source="profile", depth=depth + 1), "lists email", MODULE)
    summary = {s: sum(1 for r in results if r["status"] == s) for s in (FOUND, NOT_FOUND, UNRELIABLE, BLOCKED, INVALID, ERROR)}
    summary["checked"] = len(results)
    summary["confidence"] = {c: sum(1 for r in found if r.get("confidence") == c) for c in ("high", "medium", "low")}
    if found:
        inv.add_finding(
            MODULE, uid, f"{len(found)} public profiles found for '{user}'", "low" if len(found) < 10 else "medium", ", ".join(r["site"] for r in found[:25])
        )
    payload = {"username": user, "summary": summary, "results": sorted(results, key=lambda r: (r["status"] != FOUND, r["site"].lower()))}
    inv.add_result(MODULE, user, payload)
    return payload


def account_entity(url: str) -> str:
    return entity_id("account", url)
