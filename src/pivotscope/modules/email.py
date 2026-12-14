"""Email recon: syntax, deliverability (MX), disposable/role detection, Gravatar public profile."""

from __future__ import annotations

import hashlib
import json
import re
from importlib import resources
from typing import Any

from pivotscope.config import Settings
from pivotscope.models import Investigation
from pivotscope.net import Net

MODULE = "email"
EMAIL_RE = re.compile(r"^(?P<local>[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64})@(?P<domain>(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63})$")
ROLE = {
    "admin",
    "administrator",
    "info",
    "contact",
    "support",
    "sales",
    "hello",
    "help",
    "billing",
    "abuse",
    "postmaster",
    "noreply",
    "no-reply",
    "webmaster",
    "security",
    "hr",
    "jobs",
    "careers",
    "marketing",
    "office",
    "team",
    "press",
    "media",
}
FREE = {
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "yahoo.com",
    "icloud.com",
    "me.com",
    "proton.me",
    "protonmail.com",
    "aol.com",
    "gmx.com",
    "gmx.de",
    "mail.ru",
    "yandex.ru",
    "yandex.com",
    "zoho.com",
    "tutanota.com",
}
_DISPOSABLE: set[str] | None = None


def disposable_domains() -> set[str]:
    global _DISPOSABLE
    if _DISPOSABLE is None:
        _DISPOSABLE = set(json.loads(resources.files("pivotscope.data").joinpath("disposable.json").read_text("utf-8")))
    return _DISPOSABLE


def analyze(address: str) -> dict[str, Any]:
    a = address.strip()
    m = EMAIL_RE.match(a)
    if not m or ".." in a:
        return {"address": a, "valid_syntax": False}
    local, domain = m.group("local"), m.group("domain").lower()
    base = local.split("+", 1)[0]
    canonical = f"{base.replace('.', '') if domain in ('gmail.com', 'googlemail.com') else base}@{domain}".lower()
    return {
        "address": a,
        "valid_syntax": True,
        "local": local,
        "domain": domain,
        "canonical": canonical,
        "plus_tag": local.split("+", 1)[1] if "+" in local else None,
        "role_account": base.lower() in ROLE,
        "free_provider": domain in FREE,
        "disposable": domain in disposable_domains(),
        "username_candidate": re.sub(r"[^a-z0-9_.-]", "", base.lower()) or None,
    }


def gravatar_hashes(address: str) -> tuple[str, str]:
    e = address.strip().lower().encode()
    return hashlib.md5(e).hexdigest(), hashlib.sha256(e).hexdigest()  # noqa: S324 - Gravatar's public scheme


async def gravatar(address: str, net: Net) -> dict[str, Any]:
    md5, sha = gravatar_hashes(address)
    out: dict[str, Any] = {"hash": sha, "exists": False}
    try:
        r = await net.get(f"https://gravatar.com/{sha}.json", headers={"Accept": "application/json"})
        if r.status == 200:
            entry = (r.json().get("entry") or [{}])[0]
            out.update(
                exists=True,
                profile=entry.get("profileUrl"),
                display_name=entry.get("displayName"),
                username=entry.get("preferredUsername"),
                location=entry.get("currentLocation"),
                avatar=entry.get("thumbnailUrl"),
                accounts=[{"service": x.get("shortname") or x.get("domain"), "url": x.get("url")} for x in entry.get("accounts", [])],
                urls=[u.get("value") for u in entry.get("urls", []) if u.get("value")],
            )
            return out
        r = await net.get(f"https://www.gravatar.com/avatar/{md5}?d=404&s=80")
        if r.status == 200:
            out.update(exists=True, avatar=f"https://www.gravatar.com/avatar/{md5}", profile=None)
    except Exception as e:
        out["error"] = str(e)[:200]
    return out


async def run(target: str, inv: Investigation, net: Net, settings: Settings, depth: int = 0, **_: Any) -> dict[str, Any]:
    info = analyze(target)
    eid = inv.add_entity("email", target.strip().lower(), source=MODULE, depth=depth)
    if not info["valid_syntax"]:
        inv.add_finding(MODULE, eid, "Invalid email syntax", "low")
        inv.add_result(MODULE, target, info)
        return info
    domain = info["domain"]
    mx = await net.dns(domain, "MX")
    info["mx"] = sorted(mx, key=lambda r: int(r.split()[0]) if r.split()[0].isdigit() else 99)
    info["deliverable_domain"] = bool(mx) or bool(await net.dns(domain, "A"))
    info["gravatar"] = await gravatar(info["address"], net)
    did = inv.add_entity("domain", domain, source=MODULE, depth=depth + 1)
    inv.link(eid, did, "at domain", MODULE)
    for r in info["mx"]:
        inv.link(did, inv.add_entity("mailserver", r.split()[-1].rstrip("."), source=MODULE, depth=depth + 1), "mail handled by", MODULE)
    g = info["gravatar"]
    if g.get("exists"):
        gid = inv.add_entity("account", g.get("profile") or g["avatar"], source=MODULE, depth=depth + 1, site="Gravatar", display_name=g.get("display_name"))
        inv.link(eid, gid, "public Gravatar", MODULE)
        inv.add_finding(MODULE, eid, "Public Gravatar profile linked to this address", "low", g.get("display_name") or "")
        if g.get("username"):
            inv.link(gid, inv.add_entity("username", g["username"], source=MODULE, depth=depth + 1), "uses handle", MODULE)
        for acc in g.get("accounts", []):
            if acc.get("url"):
                inv.link(gid, inv.add_entity("account", acc["url"], source="gravatar", depth=depth + 1, site=acc.get("service")), "verified account", MODULE)
    if info["disposable"]:
        inv.add_finding(MODULE, eid, "Disposable email provider", "medium")
    if not info["deliverable_domain"]:
        inv.add_finding(MODULE, eid, "Domain has no MX/A record — address cannot receive mail", "medium")
    if info["role_account"]:
        inv.add_finding(MODULE, eid, "Role account (shared mailbox)", "info")
    inv.add_result(MODULE, info["address"], info)
    return info
