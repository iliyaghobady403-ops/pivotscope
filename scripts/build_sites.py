#!/usr/bin/env python3
"""Maintainer tool: rebuild src/pivotscope/data/sites.json.

Candidate rules come from (1) PivotScope's own curated rules, (2) the current sites.json,
(3) WhatsMyName (CC BY-SA 4.0), (4) Maigret (MIT) and (5) Sherlock (MIT). Every candidate must pass
TWO independent live self-tests (known username => found, random username => not found) to be kept.
A few high-value sites that block datacenter IPs or are geo-restricted are kept as
"reliability": "limited" (clearly flagged in results). See NOTICE for attribution.

    python scripts/build_sites.py --out src/pivotscope/data/sites.json [--maigret-top 2500]
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import sys
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

from pivotscope.config import load_settings
from pivotscope.modules.username import FOUND, NOT_FOUND, Site, check_site, random_username
from pivotscope.net import Net

SHERLOCK = "https://raw.githubusercontent.com/sherlock-project/sherlock/master/sherlock_project/resources/data.json"
MAIGRET = "https://raw.githubusercontent.com/soxoj/maigret/main/maigret/resources/data.json"
WMN = "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json"

# No breach / leak / infostealer / people-search lookups, ever.
BANNED = re.compile(r"hudson|leak|breach|dehash|intelx|snusbase|stealer|combolist|haveibeenpwned|psbdmp|spyse|pipl|truecaller|getcontact|numbuster", re.I)
NSFW_TAGS = {"porn", "xxx", "adult", "nsfw", "erotic", "sex", "webcam", "dating"}

UA_HDR = {"x-ig-app-id": "936619743392459"}
LIMITED = "limited"

# Curated rules (validated by hand; "limited" = blocks datacenter IPs or geo-restricted, verified manually).
CURATED = {
    "Telegram": {
        "url": "https://t.me/{}",
        "main": "https://telegram.org",
        "check": "message",
        "present": ["tgme_page_title"],
        "category": "social",
        "claimed": "durov",
        "regex": "^[A-Za-z][A-Za-z0-9_]{4,31}$",
    },
    "Eitaa": {
        "url": "https://eitaa.com/{}",
        "main": "https://eitaa.com",
        "check": "message",
        "absent": ["- Contact @"],
        "category": "iran",
        "claimed": "eitaa",
        "regex": "^[A-Za-z][A-Za-z0-9_]{4,31}$",
    },
    "Bale": {"url": "https://ble.ir/{}", "main": "https://bale.ai", "check": "status", "category": "iran", "claimed": "bale"},
    "Soroush Plus": {
        "url": "https://splus.ir/{}",
        "main": "https://splus.ir",
        "check": "message",
        "absent": ['og:title" content="سروش+"'],
        "category": "iran",
        "claimed": "soroush",
    },
    "Quera": {"url": "https://quera.org/profile/{}", "main": "https://quera.org", "check": "status", "category": "iran", "claimed": "quera"},
    "Ponisha": {"url": "https://ponisha.ir/profile/{}", "main": "https://ponisha.ir", "check": "status", "category": "iran", "claimed": "ponisha"},
    "X (Twitter)": {
        "url": "https://x.com/{}",
        "probe": "https://api.fxtwitter.com/{}",
        "main": "https://x.com",
        "check": "status",
        "category": "social",
        "claimed": "jack",
        "regex": "^[A-Za-z0-9_]{1,15}$",
        "reliability": LIMITED,
        "note": "Checked through the public FxTwitter API, which sometimes returns a false 'not found'. Re-run or confirm manually.",
    },
    "YouTube": {
        "url": "https://www.youtube.com/@{}",
        "main": "https://www.youtube.com",
        "check": "status",
        "category": "media",
        "claimed": "youtube",
        "headers": {"Cookie": "SOCS=CAI; CONSENT=YES+1"},
    },
    "Lichess": {
        "url": "https://lichess.org/@/{}",
        "probe": "https://lichess.org/api/user/{}",
        "main": "https://lichess.org",
        "check": "status",
        "category": "gaming",
        "claimed": "thibault",
    },
    "Dribbble": {"url": "https://dribbble.com/{}", "main": "https://dribbble.com", "check": "status", "category": "media", "claimed": "dribbble"},
    "Roblox": {
        "url": "https://www.roblox.com/users/profile?username={}",
        "main": "https://www.roblox.com",
        "check": "message",
        "absent": ["request-error"],
        "category": "gaming",
        "claimed": "builderman",
    },
    # high-value sites that block automated checks from datacenter IPs: kept, but flagged
    "Instagram": {
        "url": "https://www.instagram.com/{}/",
        "probe": "https://i.instagram.com/api/v1/users/web_profile_info/?username={}",
        "headers": UA_HDR,
        "main": "https://www.instagram.com",
        "check": "status",
        "category": "social",
        "claimed": "instagram",
        "regex": "^[A-Za-z0-9_.]{1,30}$",
        "reliability": LIMITED,
        "note": "Instagram rate-limits anonymous checks (HTTP 429) — best from a residential IP; confirm manually",
    },
    "Reddit": {
        "url": "https://www.reddit.com/user/{}",
        "probe": "https://www.reddit.com/user/{}/about.json",
        "main": "https://www.reddit.com",
        "check": "status",
        "category": "social",
        "claimed": "spez",
        "reliability": LIMITED,
        "note": "Reddit blocks many datacenter/VPN IPs — confirm manually",
    },
    "Medium": {
        "url": "https://medium.com/@{}",
        "main": "https://medium.com",
        "check": "status",
        "category": "blog",
        "claimed": "ev",
        "reliability": LIMITED,
        "note": "Medium sits behind a Cloudflare challenge for many IPs — confirm manually",
    },
    "Behance": {
        "url": "https://www.behance.net/{}",
        "main": "https://www.behance.net",
        "check": "status",
        "category": "media",
        "claimed": "behance",
        "reliability": LIMITED,
        "note": "Behance blocks many automated requests — confirm manually",
    },
    "Last.fm": {
        "url": "https://www.last.fm/user/{}",
        "main": "https://www.last.fm",
        "check": "status",
        "category": "media",
        "claimed": "rj",
        "reliability": LIMITED,
        "note": "Last.fm serves a JavaScript client challenge to many automated requests — confirm manually",
    },
    "Virgool": {
        "url": "https://virgool.io/@{}",
        "main": "https://virgool.io",
        "check": "status",
        "category": "iran",
        "claimed": "virgool",
        "reliability": LIMITED,
        "note": "Virgool is geo-restricted to Iranian IPs — run from Iran or confirm manually",
    },
}

CAT_MAP = [
    ("iran", {"ir", "iran", "persian"}),
    ("dev", {"coding", "tech", "programming", "developer", "it", "hacking", "cybersecurity", "security", "crypto", "blockchain"}),
    ("gaming", {"gaming", "games", "game"}),
    ("media", {"music", "video", "photo", "art", "design", "streaming", "images", "movies", "anime", "podcast", "audio"}),
    ("social", {"social", "messaging", "networking", "dating"}),
    ("blog", {"blog", "news", "writing", "books", "education", "science", "wiki", "q&a"}),
    ("commerce", {"shopping", "finance", "business", "freelance", "marketplace", "career", "jobs", "crowdfunding", "payments"}),
    ("forum", {"forum", "discussion"}),
    ("lifestyle", {"hobby", "sports", "travel", "health", "food", "fitness", "auto", "lifestyle", "maps", "hobbies"}),
]


def category_from(tags: list[str], fallback: str = "other") -> str:
    t = {x.lower().strip() for x in tags}
    for cat, keys in CAT_MAP:
        if t & keys:
            return cat
    return fallback


def key_of(url: str) -> str:
    u = urlsplit(url.replace("{}", "USER"))
    host = (u.hostname or "").lower()
    host = host[4:] if host.startswith("www.") else host
    return host + u.path.lower().rstrip("/") + ("?" + u.query.lower() if u.query else "")


def fetch(url: str) -> dict:
    return json.loads(urllib.request.urlopen(url, timeout=90).read())


def from_maigret(data: dict, top: int) -> dict:
    sites = []
    for name, d in data.get("sites", {}).items():
        ct = d.get("checkType")
        if d.get("disabled") or ct not in ("status_code", "message", "response_url") or d.get("requestMethod", "GET") != "GET" or d.get("requestPayload"):
            continue
        url = (d.get("url") or "").replace("{username}", "{}")
        if "{}" not in url or not d.get("usernameClaimed") or "{urlMain}" in url or "{urlSubpath}" in url:
            continue
        sites.append((d.get("alexaRank") or 10**9, name, d, url))
    out = {}
    for _, name, d, url in sorted(sites, key=lambda x: x[0])[:top]:
        tags = d.get("tags", [])
        rule = {
            "url": url,
            "main": d.get("urlMain", url),
            "category": category_from(tags),
            "claimed": d["usernameClaimed"],
            "nsfw": bool(set(map(str.lower, tags)) & NSFW_TAGS),
        }
        if ct := d.get("checkType"):
            rule["check"] = {"status_code": "status", "message": "message", "response_url": "redirect"}[ct]
        if rule["check"] == "message":
            rule["absent"] = [s for s in d.get("absenceStrs", []) if s]
            rule["present"] = [s for s in d.get("presenseStrs", []) if s]
            if not rule["absent"] and not rule["present"]:
                continue
        if d.get("urlProbe"):
            rule["probe"] = d["urlProbe"].replace("{username}", "{}")
            if "{}" not in rule["probe"] or "{urlMain}" in rule["probe"]:
                continue
        if d.get("regexCheck"):
            rule["regex"] = d["regexCheck"]
        if d.get("headers"):
            rule["headers"] = d["headers"]
        out[name] = rule
    return out


def from_wmn(data: dict) -> dict:
    out = {}
    for s in data.get("sites", []):
        if s.get("post_body") or "{account}" not in s.get("uri_check", "") or not s.get("known"):
            continue
        rule = {
            "url": (s.get("uri_pretty") or s["uri_check"]).replace("{account}", "{}"),
            "main": s["uri_check"].split("/{")[0],
            "check": "message",
            "present": [s["e_string"]] if s.get("e_string") else [],
            "found_code": s.get("e_code"),
            "category": category_from([s.get("cat", "")]),
            "claimed": s["known"][0],
            "nsfw": "nsfw" in s.get("cat", "").lower(),
        }
        if s.get("uri_pretty"):
            rule["probe"] = s["uri_check"].replace("{account}", "{}")
        if s.get("headers"):
            rule["headers"] = s["headers"]
        if not rule["present"]:
            continue
        out[s["name"]] = rule
    return out


def from_sherlock(data: dict) -> dict:
    out = {}
    for name, d in data.items():
        if name.startswith("$") or not isinstance(d, dict):
            continue
        if d.get("request_method", "GET") not in ("GET", "HEAD") or d.get("request_payload"):
            continue
        et = d.get("errorType")
        types = et if isinstance(et, list) else [et]
        check = "message" if "message" in types else "status" if "status_code" in types else "redirect" if "response_url" in types else None
        if not check or not d.get("username_claimed"):
            continue
        rule = {
            "url": d["url"],
            "main": d.get("urlMain", d["url"]),
            "check": check,
            "category": "other",
            "claimed": d["username_claimed"],
            "nsfw": bool(d.get("isNSFW")),
        }
        if check == "message":
            msg = d.get("errorMsg")
            rule["absent"] = msg if isinstance(msg, list) else [msg]
        if d.get("urlProbe"):
            rule["probe"] = d["urlProbe"]
        if d.get("regexCheck"):
            rule["regex"] = d["regexCheck"]
        if d.get("headers"):
            rule["headers"] = d["headers"]
        out[name] = rule
    return out


def to_site(name: str, r: dict) -> Site:
    return Site(
        name=name,
        url=r["url"],
        main=r.get("main", r["url"]),
        check=r["check"],
        absent=r.get("absent", []),
        present=r.get("present", []),
        found_code=r.get("found_code"),
        probe=r.get("probe"),
        regex=r.get("regex"),
        headers=r.get("headers", {}),
    )


async def validate(rules: dict, rounds: int = 2) -> tuple[dict, dict]:
    settings = load_settings(cache=False, retries=1, timeout=15.0, per_host_rps=1.0, concurrency=64)
    passed, why = dict(rules), {}
    async with Net(settings) as net:
        for rnd in range(rounds):

            async def one(name: str, r: dict, rnd: int = rnd) -> None:
                s = to_site(name, r)
                a = await check_site(net, s, r["claimed"], calibrate=False)
                b = await check_site(net, s, random_username(), calibrate=False)
                if not (a["status"] == FOUND and b["status"] == NOT_FOUND):
                    why[name] = (a["status"], b["status"], rnd)
                    passed.pop(name, None)

            names = list(passed)
            t0 = time.time()
            await asyncio.gather(*(one(n, passed[n]) for n in names))
            print(f"round {rnd + 1}: {len(passed)}/{len(names)} passed in {time.time() - t0:.0f}s", flush=True)
    return passed, why


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="src/pivotscope/data/sites.json")
    ap.add_argument("--maigret-top", type=int, default=2500)
    a = ap.parse_args()
    existing = json.loads(Path(a.out).read_text("utf-8")) if Path(a.out).exists() else {}
    existing = {k: v for k, v in existing.items() if not k.startswith("$") and v.get("reliability", "verified") == "verified" and k not in CURATED}
    sources = [
        ("curated", {k: v for k, v in CURATED.items() if v.get("reliability") != LIMITED}),
        ("existing", existing),
        ("whatsmyname", from_wmn(fetch(WMN))),
        ("maigret", from_maigret(fetch(MAIGRET), a.maigret_top)),
        ("sherlock", from_sherlock(fetch(SHERLOCK))),
    ]
    cand, seen_keys, seen_names, origin = {}, set(), set(), {}
    for src, rules in sources:
        for name, r in rules.items():
            if BANNED.search(name) or BANNED.search(r["url"]) or "{}" not in r["url"]:
                continue
            k, nk = key_of(r["url"]), re.sub(r"[^a-z0-9]", "", name.lower())
            if k in seen_keys or nk in seen_names:
                continue
            seen_keys.add(k)
            seen_names.add(nk)
            cand[name] = {kk: vv for kk, vv in r.items() if vv not in (None, [], {}, False)}
            origin[name] = src
    print({s: sum(1 for v in origin.values() if v == s) for s, _ in sources}, "candidates:", len(cand), flush=True)
    keep, why = asyncio.run(validate(cand))
    for name, r in CURATED.items():
        if r.get("reliability") == LIMITED:
            keep[name] = r
    Path("/tmp/pivotscope_rejected.json").write_text(json.dumps(why, indent=0))
    out = {
        "$comment": "PivotScope username rules. Sources: PivotScope curated rules; WhatsMyName (CC BY-SA 4.0, github.com/WebBreacher/WhatsMyName); "
        "Maigret (MIT, github.com/soxoj/maigret); Sherlock (MIT, github.com/sherlock-project/sherlock). Each 'verified' rule passed two live "
        "claimed/random self-tests on " + time.strftime("%Y-%m-%d") + ". Run 'pivotscope sites check' to re-verify."
    }
    for name in sorted(keep, key=str.lower):
        r = dict(keep[name])
        r["source"] = origin.get(name, "curated")
        out[name] = r
    Path(a.out).write_text(json.dumps(out, indent=1, ensure_ascii=False), encoding="utf-8")
    print(f"kept={len(keep)} rejected={len(why)}")


if __name__ == "__main__":
    sys.exit(main())
