"""IP intelligence: RDAP ownership, ASN, reverse DNS and coarse geolocation from free keyless sources."""

from __future__ import annotations

import asyncio
import ipaddress
from typing import Any

from pivotscope.config import Settings
from pivotscope.models import Investigation
from pivotscope.net import Net

MODULE = "ip"


def classify(ip: str) -> dict[str, Any]:
    a = ipaddress.ip_address(ip.strip())
    return {
        "version": a.version,
        "global": a.is_global,
        "private": a.is_private,
        "reserved": a.is_reserved,
        "loopback": a.is_loopback,
        "multicast": a.is_multicast,
    }


def reverse_name(ip: str) -> str:
    return ipaddress.ip_address(ip).reverse_pointer


def parse_rdap_ip(d: dict[str, Any]) -> dict[str, Any]:
    org = None
    abuse = None
    for ent in d.get("entities", []):
        name = None
        for item in (ent.get("vcardArray") or [None, []])[1]:
            if item and item[0] == "fn":
                name = item[3]
            if item and item[0] == "email" and "abuse" in ent.get("roles", []):
                abuse = item[3]
        if "registrant" in ent.get("roles", []) and name:
            org = name
        for sub in ent.get("entities", []):
            if "abuse" in sub.get("roles", []):
                for item in (sub.get("vcardArray") or [None, []])[1]:
                    if item and item[0] == "email":
                        abuse = item[3]
    cidr = [f"{c.get('v4prefix') or c.get('v6prefix')}/{c.get('length')}" for c in d.get("cidr0_cidrs", [])]
    return {
        "network": d.get("name"),
        "handle": d.get("handle"),
        "range": f"{d.get('startAddress')} - {d.get('endAddress')}",
        "cidr": cidr,
        "country": d.get("country"),
        "org": org,
        "abuse_contact": abuse,
        "type": d.get("type"),
    }


async def geo(ip: str, net: Net) -> dict[str, Any]:
    try:
        d = await net.get_json(f"https://ipwho.is/{ip}")
        if d.get("success"):
            c = d.get("connection", {})
            return {
                "source": "ipwho.is",
                "country": d.get("country"),
                "country_code": d.get("country_code"),
                "region": d.get("region"),
                "city": d.get("city"),
                "lat": d.get("latitude"),
                "lon": d.get("longitude"),
                "asn": c.get("asn"),
                "as_org": c.get("org"),
                "isp": c.get("isp"),
                "as_domain": c.get("domain"),
            }
    except Exception:
        pass
    try:
        d = await net.get_json(f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,regionName,city,lat,lon,isp,org,as,hosting,proxy")
        if d.get("status") == "success":
            asn = (d.get("as") or "").split(" ")[0].lstrip("AS")
            return {
                "source": "ip-api.com",
                "country": d.get("country"),
                "country_code": d.get("countryCode"),
                "region": d.get("regionName"),
                "city": d.get("city"),
                "lat": d.get("lat"),
                "lon": d.get("lon"),
                "asn": int(asn) if asn.isdigit() else None,
                "as_org": d.get("org") or d.get("as"),
                "isp": d.get("isp"),
                "hosting": d.get("hosting"),
                "proxy": d.get("proxy"),
            }
    except Exception as e:
        return {"source": "unavailable", "error": str(e)[:200]}
    return {"source": "unavailable"}


async def run(target: str, inv: Investigation, net: Net, settings: Settings, depth: int = 0, **_: Any) -> dict[str, Any]:
    ip = str(ipaddress.ip_address(target.strip()))
    info: dict[str, Any] = {"ip": ip, **classify(ip)}
    iid = inv.add_entity("ip", ip, source=MODULE, depth=depth)
    if not info["global"]:
        inv.add_finding(MODULE, iid, "Non-public address (private/reserved) — no internet lookups performed", "info")
        inv.add_result(MODULE, ip, info)
        return info

    async def rdap() -> dict[str, Any]:
        try:
            return parse_rdap_ip(await net.get_json(f"https://rdap.org/ip/{ip}", headers={"Accept": "application/rdap+json"}))
        except Exception as e:
            return {"error": str(e)[:200]}

    info["rdap"], info["geo"], ptr = await asyncio.gather(rdap(), geo(ip, net), net.dns(reverse_name(ip), "PTR"))
    info["ptr"] = ptr
    g = info["geo"]
    if g.get("asn"):
        aid = inv.add_entity("asn", f"AS{g['asn']}", source=MODULE, depth=depth + 1, org=g.get("as_org"))
        inv.link(iid, aid, "announced by", MODULE)
    org = info["rdap"].get("org") or g.get("isp")
    if org:
        inv.link(iid, inv.add_entity("organization", org, source=MODULE, depth=depth + 1, role="network owner"), "owned by", MODULE)
    if g.get("country"):
        inv.link(iid, inv.add_entity("country", g.get("country_code") or g["country"], source=MODULE, depth=depth + 1), "geolocated in", MODULE)
    for p in ptr:
        inv.link(iid, inv.add_entity("hostname", p, source=MODULE, depth=depth + 1), "reverse DNS", MODULE)
    if g.get("hosting") or any(
        k in (str(g.get("isp")) + str(org)).lower()
        for k in ("amazon", "google", "microsoft", "digitalocean", "hetzner", "ovh", "cloudflare", "linode", "akamai", "fastly")
    ):
        inv.add_finding(MODULE, iid, "Hosting / cloud / CDN network", "info", str(org or ""))
    inv.add_result(MODULE, ip, info)
    return info
