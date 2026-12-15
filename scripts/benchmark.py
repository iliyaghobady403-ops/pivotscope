#!/usr/bin/env python3
"""Reproducible PivotScope benchmark.  Created by @qyyur (https://t.me/qyyur)

Usage:
  python scripts/benchmark.py [--out docs/benchmark-results.json] [--skip-domains]

Username part: every (username, site) pair in tests/benchmark/usernames.json is checked with the
3-control calibration. Precision/recall are computed over pairs where the site answered
(found / not_found / unreliable); blocked or errored pairs are reported separately as coverage.
Domain part: subdomain counts per passive source and combined, compared with theHarvester
(same domains, no API keys) when `theHarvester` is on PATH.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pivotscope import __version__  # noqa: E402
from pivotscope.config import Settings  # noqa: E402
from pivotscope.modules import sources as S  # noqa: E402
from pivotscope.modules.username import check_site, load_sites, random_controls  # noqa: E402
from pivotscope.net import Net  # noqa: E402


async def username_bench(settings: Settings) -> dict:
    spec = json.loads((ROOT / "tests" / "benchmark" / "usernames.json").read_text())
    sites = {s.name.lower(): s for s in load_sites(include_nsfw=False)}
    rows = []
    async with Net(settings) as net:
        sem = asyncio.Semaphore(8)

        async def one(site_name: str, user: str, exists: bool) -> None:
            site = sites.get(site_name.lower())
            if site is None:
                rows.append({"site": site_name, "username": user, "exists": exists, "status": "no_rule"})
                return
            async with sem:
                r = await check_site(net, site, user, True, random_controls(user))
            rows.append({"site": site.name, "username": user, "exists": exists, "status": r["status"], "confidence": r.get("confidence")})

        await asyncio.gather(*(one(p["site"], p["username"], p["exists"]) for p in spec["pairs"]))

    def metrics(pred) -> dict:
        tp = sum(1 for r in rows if r["exists"] and pred(r))
        fp = sum(1 for r in rows if not r["exists"] and pred(r))
        fn = sum(1 for r in rows if r["exists"] and not pred(r) and r["status"] in ("found", "not_found", "unreliable"))
        answered_neg = sum(1 for r in rows if not r["exists"] and r["status"] in ("found", "not_found", "unreliable"))
        return {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": round(tp / (tp + fp), 3) if tp + fp else None,
            "recall": round(tp / (tp + fn), 3) if tp + fn else None,
            "false_positive_rate": round(fp / answered_neg, 3) if answered_neg else None,
        }

    answered = [r for r in rows if r["status"] in ("found", "not_found", "unreliable")]
    return {
        "pairs": len(rows),
        "answered": len(answered),
        "coverage": round(len(answered) / len(rows), 3) if rows else 0,
        "status_counts": {s: sum(1 for r in rows if r["status"] == s) for s in sorted({r["status"] for r in rows})},
        "reported_found": metrics(lambda r: r["status"] == "found"),
        "found_or_unreliable": metrics(lambda r: r["status"] in ("found", "unreliable")),
        "high_confidence_only": metrics(lambda r: r["status"] == "found" and r.get("confidence") == "high"),
        "rows": sorted(rows, key=lambda r: (r["site"], r["username"])),
    }


async def domain_bench(settings: Settings, domains: list[str]) -> dict:
    out = {}
    async with Net(settings) as net:
        for d in domains:
            t0 = time.monotonic()
            rep = await S.run_sources(d, net, settings)
            m = rep.merged()
            row = {
                "pivotscope_subdomains": len([h for h in m["subdomains"] if h != d]),
                "pivotscope_emails": len(m["emails"]),
                "pivotscope_urls": len(m["urls"]),
                "sources_ok": sum(1 for s in rep.status.values() if s["ok"]),
                "sources_total": len(rep.status),
                "per_source": {k: (v.get("subdomains") if v["ok"] else v.get("error")) for k, v in rep.status.items()},
                "pivotscope_seconds": round(time.monotonic() - t0, 1),
                "_subs": sorted(m["subdomains"]),
            }
            th = shutil.which("theHarvester")
            if th:
                with tempfile.TemporaryDirectory() as tmp:
                    base = Path(tmp) / "th"
                    t1 = time.monotonic()
                    try:
                        subprocess.run([th, "-d", d, "-b", "crtsh,certspotter,hackertarget,otx,rapiddns,urlscan,commoncrawl,waybackarchive,dnsdumpster,robtex,subdomaincenter,crt-name,thc", "-f", str(base)], capture_output=True, timeout=300)
                        data = json.loads(Path(str(base) + ".json").read_text())
                        hosts = {h.split(":")[0].lower() for h in data.get("hosts", [])}
                        row["theharvester_subdomains"] = len([h for h in hosts if h != d])
                        row["theharvester_emails"] = len(data.get("emails", []))
                        both = hosts & set(m["subdomains"])
                        row["overlap"] = len(both)
                        row["only_pivotscope"] = len(set(m["subdomains"]) - hosts - {d})
                        row["only_theharvester"] = len(hosts - set(m["subdomains"]) - {d})
                    except Exception as e:  # noqa: BLE001
                        row["theharvester_error"] = f"{type(e).__name__}: {e}"[:200]
                    row["theharvester_seconds"] = round(time.monotonic() - t1, 1)
            row.pop("_subs")
            out[d] = row
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "docs" / "benchmark-results.json"))
    ap.add_argument("--skip-domains", action="store_true")
    ap.add_argument("--skip-usernames", action="store_true")
    ap.add_argument("--domains", default="python.org,owasp.org,debian.org")
    a = ap.parse_args()
    settings = Settings(cache=False)
    result = {"pivotscope_version": __version__, "date": time.strftime("%Y-%m-%d %H:%M %Z"), "theharvester_available": bool(shutil.which("theHarvester"))}

    async def go() -> None:
        if not a.skip_usernames:
            result["usernames"] = await username_bench(settings)
        if not a.skip_domains:
            result["domains"] = await domain_bench(settings, [d.strip() for d in a.domains.split(",") if d.strip()])

    asyncio.run(go())
    Path(a.out).write_text(json.dumps(result, indent=1), encoding="utf-8")
    summary = {k: v for k, v in result.items()}
    if "usernames" in summary:
        summary["usernames"] = {k: v for k, v in result["usernames"].items() if k != "rows"}
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()

