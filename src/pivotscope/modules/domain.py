"""Domain recon: DNS, RDAP/WHOIS, certificate-transparency subdomains, HTTP fingerprint, email security."""

from __future__ import annotations

import asyncio
import json
import re
from importlib import resources
from typing import Any

from pivotscope.config import Settings
from pivotscope.models import Investigation
from pivotscope.net import Net

MODULE = "domain"
RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}(?<!-)\.)+[a-z]{2,63}$", re.I)
SECURITY_HEADERS = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "CSP",
    "x-frame-options": "Clickjacking protection",
    "x-content-type-options": "MIME sniffing protection",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
}


def normalize(domain: str) -> str:
    d = domain.strip().lower()
    d = re.sub(r"^[a-z]+://", "", d).split("/")[0].split(":")[0].rstrip(".")
    return d[4:] if d.startswith("www.") and d.count(".") > 1 else d


def is_domain(value: str) -> bool:
    return bool(DOMAIN_RE.match(value))


# ---------------------------------------------------------------- email security
def parse_spf(txts: list[str]) -> dict[str, Any]:
    recs = [t for t in txts if t.lower().startswith("v=spf1")]
    if not recs:
        return {"present": False, "grade": "F", "issues": ["No SPF record — anyone can spoof mail from this domain"]}
    issues = []
    if len(recs) > 1:
        issues.append("Multiple SPF records (RFC 7208 permerror)")
    rec = recs[0]
    terms = rec.split()
    lookups = sum(1 for t in terms if re.match(r"^[+~?-]?(include:|a\b|a:|mx\b|mx:|ptr|exists:|redirect=)", t))
    allq = next((t for t in terms if t.lstrip("+-~?") == "all"), None)
    policy = {"-all": "hardfail", "~all": "softfail", "?all": "neutral", "+all": "pass-all", "all": "pass-all"}.get(allq or "", "none")
    if policy == "pass-all":
        issues.append("'+all' authorises every server on the internet")
    elif policy == "neutral":
        issues.append("'?all' gives no protection")
    elif policy == "none" and "redirect=" not in rec:
        issues.append("No 'all' mechanism")
    if lookups > 10:
        issues.append(f"{lookups} DNS-lookup mechanisms (limit is 10)")
    grade = "A" if policy == "hardfail" and not issues else "B" if policy in ("hardfail", "softfail") and len(issues) <= 1 else "D"
    if policy == "pass-all":
        grade = "F"
    return {"present": True, "record": rec, "policy": policy, "lookups": lookups, "issues": issues, "grade": grade}


def parse_dmarc(txts: list[str]) -> dict[str, Any]:
    recs = [t for t in txts if t.lower().startswith("v=dmarc1")]
    if not recs:
        return {"present": False, "grade": "F", "issues": ["No DMARC record — spoofed mail is not rejected or reported"]}
    tags = dict(kv.strip().split("=", 1) for kv in recs[0].split(";") if "=" in kv)
    tags = {k.strip().lower(): v.strip() for k, v in tags.items()}
    p = tags.get("p", "none").lower()
    pct = int(tags.get("pct", "100") or 100) if tags.get("pct", "100").isdigit() else 100
    issues = []
    if p == "none":
        issues.append("p=none: monitoring only, spoofed mail still delivered")
    if pct < 100:
        issues.append(f"pct={pct}: policy applied to only part of the mail")
    if "rua" not in tags:
        issues.append("No aggregate reporting (rua)")
    grade = {"reject": "A", "quarantine": "B", "none": "D"}.get(p, "D")
    if grade == "A" and pct < 100:
        grade = "B"
    return {
        "present": True,
        "record": recs[0],
        "policy": p,
        "pct": pct,
        "subdomain_policy": tags.get("sp", p),
        "rua": tags.get("rua"),
        "issues": issues,
        "grade": grade,
    }


def overall_grade(spf: dict[str, Any], dmarc: dict[str, Any], dkim: list[str]) -> str:
    score = {"A": 4, "B": 3, "C": 2, "D": 1, "F": 0}
    s = score[spf["grade"]] * 0.35 + score[dmarc["grade"]] * 0.45 + (4 if dkim else 1) * 0.2
    return "A" if s >= 3.6 else "B" if s >= 2.8 else "C" if s >= 2.0 else "D" if s >= 1.2 else "F"


async def email_security(domain: str, net: Net, settings: Settings, txt: list[str] | None = None) -> dict[str, Any]:
    txt = txt if txt is not None else await net.dns(domain, "TXT")
    dmarc_txt, mta_sts, tlsrpt, bimi = await asyncio.gather(
        net.dns(f"_dmarc.{domain}", "TXT"),
        net.dns(f"_mta-sts.{domain}", "TXT"),
        net.dns(f"_smtp._tls.{domain}", "TXT"),
        net.dns(f"default._bimi.{domain}", "TXT"),
    )

    async def sel(s: str) -> str | None:
        recs = await net.dns(f"{s}._domainkey.{domain}", "TXT")
        cn = [] if recs else await net.dns(f"{s}._domainkey.{domain}", "CNAME")
        return s if any("p=" in r or "k=" in r for r in recs) or cn else None

    found = [s for s in await asyncio.gather(*(sel(s) for s in settings.dkim_selectors)) if s]
    from pivotscope.modules.spf import check_dmarc, evaluate_spf, verify_external_rua

    spf = await evaluate_spf(domain, net, txt)
    tree = None
    parts = domain.split(".")
    if not any(t.lower().startswith("v=dmarc1") for t in dmarc_txt) and len(parts) > 2:
        tree = await net.dns("_dmarc." + ".".join(parts[-2:]), "TXT")
    dmarc = check_dmarc(domain, dmarc_txt, tree)
    if dmarc.get("present"):
        await verify_external_rua(domain, dmarc, net)
    return {
        "spf": spf,
        "dmarc": dmarc,
        "dkim_selectors": found,
        "dkim_note": "DKIM selectors cannot be enumerated; only common selectors were probed." if not found else "",
        "mta_sts": any(t.lower().startswith("v=stsv1") for t in mta_sts),
        "tls_rpt": any(t.lower().startswith("v=tlsrptv1") for t in tlsrpt),
        "bimi": any(t.lower().startswith("v=bimi1") for t in bimi),
        "grade": overall_grade(spf, dmarc, found),
    }


# ---------------------------------------------------------------- RDAP / WHOIS
def _vcard_name(entity: dict[str, Any]) -> str | None:
    for item in (entity.get("vcardArray") or [None, []])[1]:
        if item and item[0] in ("fn", "org") and item[3]:
            return str(item[3])
    return None


def parse_rdap_domain(d: dict[str, Any]) -> dict[str, Any]:
    events = {e.get("eventAction"): e.get("eventDate") for e in d.get("events", [])}
    registrar = None
    for ent in d.get("entities", []):
        if "registrar" in ent.get("roles", []):
            registrar = _vcard_name(ent) or ent.get("handle")
    emails: set[str] = set()
    names: list[str] = []

    def walk(ents: list[dict[str, Any]]) -> None:
        for ent in ents or []:
            for item in (ent.get("vcardArray") or [None, []])[1]:
                if item and item[0] == "email" and item[3]:
                    emails.add(str(item[3]).strip().lower())
                if item and item[0] in ("fn", "org") and item[3] and "registrant" in ent.get("roles", []):
                    names.append(str(item[3]))
            walk(ent.get("entities", []))

    walk(d.get("entities", []))
    return {
        "emails": sorted(emails),
        "registrant": names[0] if names else None,
        "handle": d.get("handle"),
        "registrar": registrar,
        "created": events.get("registration"),
        "updated": events.get("last changed"),
        "expires": events.get("expiration"),
        "status": d.get("status", []),
        "nameservers": sorted({n.get("ldhName", "").lower() for n in d.get("nameservers", []) if n.get("ldhName")}),
        "dnssec": (d.get("secureDNS") or {}).get("delegationSigned"),
    }


async def whois43(domain: str, timeout: float = 10.0) -> str:
    """Plain WHOIS fallback for TLDs without RDAP (IANA referral)."""

    async def ask(server: str, q: str) -> str:
        r, w = await asyncio.wait_for(asyncio.open_connection(server, 43), timeout)
        w.write((q + "\r\n").encode())
        await w.drain()
        data = await asyncio.wait_for(r.read(200_000), timeout)
        w.close()
        return data.decode("utf-8", errors="replace")

    iana = await ask("whois.iana.org", domain.rsplit(".", 1)[-1])
    m = re.search(r"^(?:refer|whois):\s*(\S+)", iana, re.M)
    return await ask(m.group(1), domain) if m else iana


def parse_whois_text(txt: str) -> dict[str, Any]:
    def grab(*keys: str) -> str | None:
        for k in keys:
            m = re.search(rf"^\s*{k}\s*:\s*(.+)$", txt, re.I | re.M)
            if m:
                return m.group(1).strip()
        return None

    return {
        "registrar": grab("Registrar", "registrar name", "Sponsoring Registrar"),
        "created": grab("Creation Date", "created", "Registered on", "Registration Time"),
        "expires": grab("Registry Expiry Date", "Expiration Date", "expire-date", "Expiry date", "paid-till"),
        "nameservers": sorted({m.lower().rstrip(".") for m in re.findall(r"^\s*(?:Name Server|nserver)\s*:\s*(\S+)", txt, re.I | re.M)}),
        "source": "whois",
        "emails": sorted({e.lower() for e in re.findall(r"^\s*[^:\n]*e-?mail[^:\n]*:\s*(\S+@\S+)", txt, re.I | re.M)}),
    }


async def registration(domain: str, net: Net, settings: Settings) -> dict[str, Any]:
    try:
        data = await net.get_json(f"https://rdap.org/domain/{domain}", headers={"Accept": "application/rdap+json"})
        return {**parse_rdap_domain(data), "source": "rdap"}
    except Exception:
        if settings.proxy:
            return {"source": "unavailable", "note": "RDAP failed and raw WHOIS (port 43) is disabled behind a proxy"}
        try:
            return parse_whois_text(await whois43(domain, settings.timeout))
        except Exception as e:
            return {"source": "unavailable", "error": str(e)[:200]}


# ---------------------------------------------------------------- certificate transparency
def parse_ct_names(names: list[str], domain: str, limit: int) -> list[str]:
    out = set()
    for raw in names:
        for n in str(raw).split("\n"):
            n = n.strip().lower().lstrip("*.").rstrip(".")
            if n and (n == domain or n.endswith("." + domain)) and " " not in n and "@" not in n:
                out.add(n)
    return sorted(out)[:limit]


async def ct_subdomains(domain: str, net: Net, settings: Settings) -> dict[str, Any]:
    try:
        data = await net.get_json(f"https://crt.sh/?q=%25.{domain}&output=json")
        names = [row.get("name_value", "") for row in data] + [row.get("common_name", "") for row in data]
        return {"source": "crt.sh", "subdomains": parse_ct_names(names, domain, settings.max_subdomains), "certificates": len(data)}
    except Exception as e1:
        try:
            data = await net.get_json(f"https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names")
            names = [n for row in data for n in row.get("dns_names", [])]
            return {"source": "certspotter", "subdomains": parse_ct_names(names, domain, settings.max_subdomains), "certificates": len(data)}
        except Exception as e2:
            return {"source": "unavailable", "subdomains": [], "error": f"crt.sh: {e1}; certspotter: {e2}"[:300]}


# ---------------------------------------------------------------- HTTP & tech fingerprint
_TECH: list[dict[str, Any]] | None = None


def tech_rules() -> list[dict[str, Any]]:
    global _TECH
    if _TECH is None:
        _TECH = json.loads(resources.files("pivotscope.data").joinpath("tech.json").read_text("utf-8"))
    return _TECH


def fingerprint(headers: dict[str, str], body: str) -> list[dict[str, str]]:
    hits = []
    h = {k.lower(): v for k, v in headers.items()}
    cookies = h.get("set-cookie", "")
    for rule in tech_rules():
        ev = None
        for hk, pat in rule.get("headers", {}).items():
            if hk in h and re.search(pat, h[hk], re.I):
                ev = f"header {hk}"
                break
        if not ev:
            for pat in rule.get("cookies", []):
                if re.search(pat, cookies, re.I):
                    ev = "cookie"
                    break
        if not ev:
            for pat in rule.get("html", []):
                if re.search(pat, body[:400_000], re.I):
                    ev = "html"
                    break
        if ev:
            hits.append({"name": rule["name"], "category": rule["category"], "evidence": ev})
    return hits


async def http_probe(domain: str, net: Net) -> dict[str, Any]:
    err = "unreachable"
    for scheme in ("https", "http"):
        try:
            r = await net.get(f"{scheme}://{domain}/", browser=True)
        except Exception as e:
            err = str(e)
            continue
        title = re.search(r"<title[^>]*>(.*?)</title>", r.text, re.I | re.S)
        present = {v: k in r.headers for k, v in SECURITY_HEADERS.items()}
        return {
            "url": r.url,
            "status": r.status,
            "redirects": r.history,
            "server": r.headers.get("server"),
            "title": re.sub(r"\s+", " ", title.group(1)).strip()[:200] if title else None,
            "security_headers": present,
            "security_score": f"{sum(present.values())}/{len(present)}",
            "tech": fingerprint(r.headers, r.text),
            "https": r.url.startswith("https://"),
        }
    return {"error": err}


# ---------------------------------------------------------------- module entry
async def run(
    target: str, inv: Investigation, net: Net, settings: Settings, depth: int = 0, ct: bool = True, http: bool = True, sources: bool | None = None, **_: Any
) -> dict[str, Any]:
    domain = normalize(target)
    if not is_domain(domain):
        raise ValueError(f"not a domain: {target}")
    did = inv.add_entity("domain", domain, source=MODULE, depth=depth)
    multi = ct and (settings.passive_sources if sources is None else sources)

    async def rr(t: str) -> tuple[str, list[str]]:
        return t, await net.dns(domain, t)

    dns_pairs, reg, ctres, web = await asyncio.gather(
        asyncio.gather(*(rr(t) for t in RECORD_TYPES)),
        registration(domain, net, settings),
        ct_subdomains(domain, net, settings) if (ct and not multi) else _none(),
        http_probe(domain, net) if http else _none(),
    )
    dns = {t: v for t, v in dns_pairs if v}
    mail = await email_security(domain, net, settings, dns.get("TXT", []))

    for a in dns.get("A", []) + dns.get("AAAA", []):
        inv.link(did, inv.add_entity("ip", a, source=MODULE, depth=depth + 1), "resolves to", MODULE)
    for ns in dns.get("NS", []):
        inv.link(did, inv.add_entity("nameserver", ns.rstrip("."), source=MODULE, depth=depth + 1), "nameserver", MODULE)
    for mx in dns.get("MX", []):
        host = mx.split()[-1].rstrip(".")
        inv.link(did, inv.add_entity("mailserver", host, source=MODULE, depth=depth + 1), "mail handled by", MODULE)
    if reg.get("registrar"):
        inv.link(did, inv.add_entity("organization", reg["registrar"], source=MODULE, depth=depth + 1, role="registrar"), "registered via", MODULE)
    disco: dict[str, Any] | None = None
    if multi:
        from pivotscope.modules import sources as S
        from pivotscope.modules.emailformat import candidates, infer_format

        rep = await S.run_sources(domain, net, settings)
        merged = rep.merged()
        for tag, f in (("dns", S.dns_emails(dns, await net.dns("_dmarc." + domain, "TXT"), domain)), ("whois", S.whois_emails(reg, domain))):
            for e in f.emails:
                merged["emails"].setdefault(e, []).append(tag)
            for e in f.other_emails:
                merged["external_emails"].setdefault(e, []).append(tag)
        ctres = {
            "source": ", ".join(n for n, st in rep.status.items() if st.get("ok")),
            "subdomains": sorted(merged["subdomains"])[: settings.max_subdomains],
            "certificates": sum(f.extra.get("certificates", 0) for n, f in rep.found.items()),
        }
        fmt = infer_format(list(merged["emails"]))
        disco = {
            "sources": rep.status,
            "subdomain_sources": merged["subdomains"],
            "emails": merged["emails"],
            "external_emails": merged["external_emails"],
            "urls": dict(list(merged["urls"].items())[:300]),
            "url_count": len(merged["urls"]),
            "resolved": merged["resolved"],
            "email_format": fmt,
            "candidate_emails": candidates(reg["registrant"], domain, fmt["pattern"]) if reg.get("registrant") and " " in str(reg.get("registrant")) else [],
        }
    subs = (ctres or {}).get("subdomains", [])
    prov = (disco or {}).get("subdomain_sources", {})
    for s in subs[:150]:
        if s != domain:
            inv.link(did, inv.add_entity("subdomain", s, source=",".join(prov.get(s, ["ct"])) or "ct", depth=depth + 1), "subdomain", MODULE)
    for e in (disco or {}).get("emails", {}):
        inv.link(did, inv.add_entity("email", e, source="public sources", depth=depth + 1), "published email", MODULE)
    for e in list((disco or {}).get("external_emails", {}))[:30]:
        inv.link(did, inv.add_entity("contact", e, source="public sources", depth=depth + 1), "contact email", MODULE)
    if web and not web.get("error"):
        for t in web["tech"]:
            inv.link(did, inv.add_entity("technology", t["name"], source=MODULE, depth=depth + 1, category=t["category"]), "runs", MODULE)

    # findings
    for part, label in (("spf", "SPF"), ("dmarc", "DMARC")):
        for issue in mail[part]["issues"]:
            inv.add_finding(MODULE, did, f"{label}: {issue}", "medium" if mail[part]["grade"] in ("D", "F") else "low")
    inv.add_finding(
        MODULE, did, f"Email-spoofing protection grade: {mail['grade']}", {"A": "info", "B": "info", "C": "low", "D": "medium", "F": "high"}[mail["grade"]]
    )
    if web and not web.get("error"):
        missing = [k for k, v in web["security_headers"].items() if not v]
        if missing:
            inv.add_finding(MODULE, did, f"Missing security headers: {', '.join(missing)}", "low")
        if not web["https"]:
            inv.add_finding(MODULE, did, "Website does not end up on HTTPS", "medium")
    if subs:
        inv.add_finding(MODULE, did, f"{len(subs)} hostnames in certificate-transparency logs", "info", ", ".join(subs[:20]))
    if reg.get("expires"):
        inv.add_finding(MODULE, did, f"Registration expires {str(reg['expires'])[:10]}", "info")

    # resolve a slice of subdomains so they join the graph
    if subs and settings.resolve_subdomains:

        async def res(s: str) -> None:
            for a in (await net.dns(s, "A"))[:3]:
                inv.link(inv.add_entity("subdomain", s, depth=depth + 1), inv.add_entity("ip", a, source=MODULE, depth=depth + 2), "resolves to", MODULE)

        await asyncio.gather(*(res(s) for s in subs[: settings.resolve_subdomains] if s != domain))

    if disco:
        ok = sum(1 for st in disco["sources"].values() if st.get("ok"))
        inv.add_finding(MODULE, did, f"{len(subs)} hostnames, {len(disco['emails'])} emails and {disco['url_count']} URLs from {ok}/{len(disco['sources'])} passive sources", "info")
        if disco["email_format"].get("pattern"):
            ef = disco["email_format"]
            inv.add_finding(MODULE, did, f"Likely email format: {ef['pattern']} ({int(ef['confidence'] * 100)}% of {ef['samples']} addresses)", "low")
    payload = {"domain": domain, "dns": dns, "registration": reg, "certificate_transparency": ctres, "http": web, "email_security": mail}
    if disco:
        payload["discovery"] = disco
    inv.add_result(MODULE, domain, payload)
    return payload


async def _none() -> None:
    return None
