"""SPF evaluation that follows include/redirect chains (RFC 7208), and stricter DMARC checks."""

from __future__ import annotations

import re
from typing import Any

from pivotscope.net import Net

LOOKUP_TERMS = re.compile(r"^[+\-~?]?(include:|redirect=|exists:|ptr\b|ptr:|a\b|a:|a/|mx\b|mx:|mx/)", re.I)
MAX_QUERIES = 60


def spf_records(txts: list[str]) -> list[str]:
    return [t for t in txts if t.lower().startswith("v=spf1") and (len(t) == 6 or t[6] in " \t")]


def all_policy(record: str) -> str:
    for t in record.split()[1:]:
        if t.lstrip("+-~?") == "all":
            return {"-all": "hardfail", "~all": "softfail", "?all": "neutral"}.get(t, "pass-all")
    return "none"


async def evaluate_spf(domain: str, net: Net, txts: list[str] | None = None) -> dict[str, Any]:
    """Count DNS-lookup terms across the whole include/redirect tree, plus void lookups, loops and policy problems."""
    txts = txts if txts is not None else await net.dns(domain, "TXT")
    recs = spf_records(txts)
    if not recs:
        return {"present": False, "grade": "F", "issues": ["No SPF record: anyone can spoof mail from this domain"], "lookups": 0}
    issues: list[str] = []
    permerrors: list[str] = []
    if len(recs) > 1:
        permerrors.append("Multiple SPF records (RFC 7208 permerror: receivers treat SPF as failed)")
    state = {"lookups": 0, "void": 0, "queries": 0}
    chain: list[str] = []
    loops: list[str] = []

    async def walk(dom: str, rec: str, path: tuple[str, ...]) -> None:
        redirect = None
        for term in rec.split()[1:]:
            low = term.lower()
            if low.startswith("exp="):
                continue
            if low.lstrip("+-~?").startswith("redirect="):
                redirect = term.split("=", 1)[1].lower().rstrip(".")
                continue
            if not LOOKUP_TERMS.match(term):
                continue
            state["lookups"] += 1
            body = low.lstrip("+-~?")
            if body.startswith("include:"):
                target = body.split(":", 1)[1].rstrip(".")
                await follow(target, path, "include")
            elif body.startswith(("a", "mx", "exists:", "ptr")):
                # these resolve A/MX/PTR; a missing target is a void lookup
                target = dom
                if ":" in body:
                    target = body.split(":", 1)[1].split("/")[0].rstrip(".") or dom
                elif body.startswith(("a/", "mx/")):
                    target = dom
                if "%" in target:
                    continue
                state["queries"] += 1
                if state["queries"] > MAX_QUERIES:
                    continue
                kind = "MX" if body.startswith("mx") else "PTR" if body.startswith("ptr") else "A"
                if kind == "PTR":
                    continue
                if not await net.dns(target, kind) and not (kind == "A" and await net.dns(target, "AAAA")):
                    state["void"] += 1
        if redirect:
            state["lookups"] += 1
            await follow(redirect, path, "redirect")

    async def follow(target: str, path: tuple[str, ...], how: str) -> None:
        if "%" in target:
            return  # macros depend on the message; cannot evaluate statically
        if target in path:
            loops.append(" -> ".join((*path, target)))
            return
        state["queries"] += 1
        if state["queries"] > MAX_QUERIES:
            return
        sub = spf_records(await net.dns(target, "TXT"))
        chain.append(f"{how}:{target}")
        if not sub:
            state["void"] += 1
            permerrors.append(f"{how}:{target} has no SPF record (permerror)")
            return
        if len(sub) > 1:
            permerrors.append(f"{how}:{target} publishes multiple SPF records (permerror)")
        await walk(target, sub[0], (*path, target))

    rec = recs[0]
    await walk(domain.lower(), rec, (domain.lower(),))
    policy = all_policy(rec)
    if "redirect=" in rec.lower() and policy == "none":
        # the redirect target's policy applies
        red = re.search(r"redirect=(\S+)", rec, re.I)
        if red and "%" not in red.group(1):
            sub = spf_records(await net.dns(red.group(1).rstrip("."), "TXT"))
            if sub:
                policy = all_policy(sub[0])
    if policy == "pass-all":
        issues.append("'+all' authorises every server on the internet")
    elif policy == "neutral":
        issues.append("'?all' gives no protection")
    elif policy == "none":
        issues.append("No 'all' mechanism and no redirect: unmatched senders get a neutral result")
    if state["lookups"] > 10:
        permerrors.append(f"{state['lookups']} DNS lookups across the include/redirect chain (RFC 7208 limit is 10, permerror)")
    if state["void"] > 2:
        permerrors.append(f"{state['void']} void lookups (RFC 7208 recommends a limit of 2)")
    if loops:
        permerrors.append("Include/redirect loop: " + "; ".join(loops))
    issues = permerrors + issues
    if permerrors or policy == "pass-all":
        grade = "F" if policy == "pass-all" or state["lookups"] > 10 or loops else "D"
    elif policy == "hardfail" and not issues:
        grade = "A"
    elif policy in ("hardfail", "softfail") and len(issues) <= 1:
        grade = "B"
    else:
        grade = "D"
    return {
        "present": True,
        "record": rec,
        "records": len(recs),
        "policy": policy,
        "lookups": state["lookups"],
        "void_lookups": state["void"],
        "chain": chain,
        "issues": issues,
        "grade": grade,
    }


def _org_domain(d: str) -> str:
    parts = d.lower().strip(".").split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in {"co", "com", "org", "net", "ac", "gov", "edu"}:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def check_dmarc(domain: str, txts: list[str], tree_txts: list[str] | None = None) -> dict[str, Any]:
    recs = [t for t in txts if t.lower().startswith("v=dmarc1")]
    inherited = False
    if not recs and tree_txts:
        recs = [t for t in tree_txts if t.lower().startswith("v=dmarc1")]
        inherited = bool(recs)
    if not recs:
        return {"present": False, "grade": "F", "issues": ["No DMARC record: spoofed mail is not rejected or reported"]}
    issues: list[str] = []
    if len(recs) > 1:
        issues.append("Multiple DMARC records: receivers ignore DMARC")
    tags: dict[str, str] = {}
    for kv in recs[0].split(";"):
        if "=" in kv:
            k, v = kv.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    p = tags.get("p", "").lower()
    if not p:
        issues.append("No p= tag (required)")
        p = "none"
    sp = tags.get("sp", p).lower()
    if inherited and "sp" in tags:
        p = sp  # for subdomains the sp policy applies
    pct_raw = tags.get("pct", "100")
    pct = int(pct_raw) if pct_raw.isdigit() and 0 <= int(pct_raw) <= 100 else -1
    if pct == -1:
        issues.append(f"Invalid pct={pct_raw}")
        pct = 100
    if p == "none":
        issues.append("p=none: monitoring only, spoofed mail still delivered")
    if pct < 100 and p != "none":
        issues.append(f"pct={pct}: policy applied to only {pct}% of the mail")
    if sp == "none" and p != "none":
        issues.append("sp=none: subdomains are not protected")
    rua = tags.get("rua")
    external: list[str] = []
    if not rua:
        issues.append("No aggregate reporting (rua)")
    else:
        for uri in rua.split(","):
            uri = uri.strip()
            if not uri.lower().startswith("mailto:") or "@" not in uri:
                issues.append(f"rua entry is not a mailto: URI ({uri})")
                continue
            dest = uri[7:].split("!")[0].rsplit("@", 1)[1].lower()
            if _org_domain(dest) != _org_domain(domain):
                external.append(dest)
    grade = {"reject": "A", "quarantine": "B", "none": "D"}.get(p, "D")
    if grade == "A" and (pct < 100 or len(recs) > 1):
        grade = "B"
    if len(recs) > 1:
        grade = "D"
    return {
        "present": True,
        "record": recs[0],
        "policy": p,
        "subdomain_policy": sp,
        "pct": pct,
        "adkim": tags.get("adkim", "r"),
        "aspf": tags.get("aspf", "r"),
        "rua": rua,
        "ruf": tags.get("ruf"),
        "external_report_destinations": external,
        "inherited_from_org_domain": inherited,
        "issues": issues,
        "grade": grade,
        "_external": external,
    }


async def verify_external_rua(domain: str, dmarc: dict[str, Any], net: Net) -> None:
    """RFC 7489 7.1: an outside report address only counts if it publishes <domain>._report._dmarc.<dest>."""
    ext = dmarc.pop("_external", [])
    for dest in ext:
        txts = await net.dns(f"{domain}._report._dmarc.{dest}", "TXT")
        if any(t.lower().startswith("v=dmarc1") for t in txts):
            dmarc.setdefault("notes", []).append(f"external rua {dest} authorises reports for {domain}")
        else:
            dmarc["issues"].append(f"external rua {dest} does not authorise reports ({domain}._report._dmarc.{dest} missing), so reports are not delivered there")

