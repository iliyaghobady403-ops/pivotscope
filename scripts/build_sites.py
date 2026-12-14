#!/usr/bin/env python3
"""Maintainer tool: import candidate site rules (Sherlock Project data, MIT) and keep only the
ones that pass a live self-test (claimed username => found, random username => not found).

    python scripts/build_sites.py --out src/pivotscope/data/sites.json
"""

from __future__ import annotations

import argparse
import asyncio
import json
import urllib.request

from pivotscope.config import load_settings
from pivotscope.modules.username import FOUND, NOT_FOUND, Site, check_site, random_username
from pivotscope.net import Net

SRC = "https://raw.githubusercontent.com/sherlock-project/sherlock/master/sherlock_project/resources/data.json"
CATEGORIES = {
    "social": [
        "twitter",
        "x",
        "facebook",
        "instagram",
        "tiktok",
        "mastodon",
        "bluesky",
        "threads",
        "vk",
        "ok",
        "reddit",
        "tumblr",
        "pinterest",
        "snapchat",
        "telegram",
        "linktree",
        "about.me",
        "gravatar",
        "myspace",
        "periscope",
        "ask.fm",
        "weibo",
        "lemmy",
    ],
    "dev": [
        "github",
        "gitlab",
        "bitbucket",
        "codeberg",
        "sourceforge",
        "npm",
        "pypi",
        "docker",
        "hackerrank",
        "leetcode",
        "codewars",
        "replit",
        "kaggle",
        "hugging",
        "stack",
        "dev community",
        "hashnode",
        "codepen",
        "jsfiddle",
        "hackerone",
        "bugcrowd",
        "tryhackme",
        "hackthebox",
        "pastebin",
        "gist",
        "rubygems",
        "packagist",
        "crates",
        "launchpad",
        "freecodecamp",
        "exercism",
        "observable",
        "codecademy",
        "topcoder",
        "codechef",
        "atcoder",
        "cpan",
        "wordpress",
        "trello",
        "notion",
        "itch",
    ],
    "media": [
        "youtube",
        "twitch",
        "vimeo",
        "soundcloud",
        "spotify",
        "bandcamp",
        "mixcloud",
        "dailymotion",
        "kick",
        "rumble",
        "audiojungle",
        "last.fm",
        "genius",
        "letterboxd",
        "imdb",
        "myanimelist",
        "anilist",
        "trakt",
        "flickr",
        "500px",
        "behance",
        "dribbble",
        "deviantart",
        "artstation",
        "unsplash",
        "vsco",
        "giphy",
        "imgur",
        "pixiv",
        "smule",
        "podcast",
    ],
    "gaming": [
        "steam",
        "steam community",
        "xbox",
        "playstation",
        "chess",
        "lichess",
        "roblox",
        "minecraft",
        "epic",
        "fortnite",
        "osu",
        "speedrun",
        "nexus",
        "faceit",
        "battle",
        "valorant",
        "kongregate",
        "itch.io",
        "gog",
        "mod",
    ],
    "blog": [
        "medium",
        "substack",
        "blogger",
        "wordpress",
        "livejournal",
        "telegraph",
        "write.as",
        "wattpad",
        "quora",
        "goodreads",
        "archive.org",
        "slideshare",
        "scribd",
        "issuu",
        "academia",
        "researchgate",
        "orcid",
    ],
    "commerce": [
        "ebay",
        "etsy",
        "fiverr",
        "freelancer",
        "upwork",
        "gumroad",
        "patreon",
        "ko-fi",
        "buymeacoffee",
        "kofi",
        "opensea",
        "venmo",
        "cash",
        "producthunt",
        "kickstarter",
        "indiegogo",
        "poshmark",
        "depop",
        "carousell",
    ],
    "forum": ["forum", "hackernews", "hacker news", "slashdot", "disqus", "discourse", "4pda", "xda", "linus", "tradingview", "keybase"],
}


EXCLUDE = {"HudsonRock", "ShitpostBot5000", "Bezuzyteczna", "jbzd.com.pl", "pr0gramm", "Nyaa.si", "d3RU", "nnRU"}
EXTRA = {
    "social": [
        "mastodon",
        "mstdn",
        "mamot",
        "framapiaf",
        "minds",
        "plurk",
        "spacehey",
        "signal",
        "clubhouse",
        "discord",
        "interpals",
        "naver",
        "imood",
        "younow",
        "flipboard",
        "wykop",
        "pikabu",
        "dcinside",
        "kaskus",
        "drive2",
        "status cafe",
        "omg.lol",
    ],
    "dev": [
        "asciinema",
        "atcoder",
        "codeforces",
        "coders rank",
        "coderwall",
        "crowdin",
        "ctan",
        "gitbook",
        "gitea",
        "gitee",
        "gradle",
        "hackerearth",
        "hackmd",
        "hackaday",
        "instructables",
        "laracast",
        "listed",
        "lottiefiles",
        "pentesterlab",
        "cryptohack",
        "scratch",
        "slides",
        "virustotal",
        "wakatime",
        "aws skills",
        "credly",
        "sessionize",
        "nightbot",
        "ifttt",
        "habr",
        "velog",
        "tistory",
        "lobsters",
        "lor",
        "linuxfr",
        "devrant",
        "cplusplus",
        "open collective",
    ],
    "media": [
        "aparat",
        "airbit",
        "blipfoto",
        "carbonmade",
        "cgtrader",
        "crevado",
        "freesound",
        "ifunny",
        "itemfix",
        "reverbnation",
        "sketchfab",
        "tenor",
        "youpic",
        "ourdjtalk",
        "soop",
        "opengameart",
        "mydramalist",
        "akniga",
        "livelib",
        "note",
        "wordnik",
    ],
    "gaming": [
        "blitz tactics",
        "playstrategy",
        "pokemon",
        "star citizen",
        "tetr.io",
        "typeracer",
        "warframe",
        "vlr",
        "nintendo",
        "boardgamegeek",
        "geocaching",
        "outgress",
        "addons.wago",
        "clozemaster",
    ],
    "commerce": ["themeforest", "tiendanube", "mydealz", "kwork", "fl", "airbit", "carrd", "webnode", "weebly", "biggerpockets", "leasehackr"],
    "lifestyle": [
        "strava",
        "untappd",
        "trawelling",
        "windy",
        "openstreetmap",
        "couchsurfing",
        "football",
        "spells8",
        "car talk",
        "biohacking",
        "spletnik",
        "cnet",
    ],
}


def category(name: str) -> str:
    n = name.lower()
    for table in (CATEGORIES, EXTRA):
        for cat, keys in table.items():
            if any(n == k or n.startswith(k + " ") or n.startswith(k + ".") or n == k + "s" for k in keys):
                return cat
    if any(k in n for k in ("forum", "community", "discuss")):
        return "forum"
    for table in (CATEGORIES, EXTRA):
        for cat, keys in table.items():
            if any(n.startswith(k) for k in keys if len(k) > 3):
                return cat
    return "other"


def convert(src: dict) -> dict:
    out = {}
    for name, d in src.items():
        if name.startswith("$") or not isinstance(d, dict) or d.get("isNSFW") or name in EXCLUDE:
            continue
        if d.get("request_method", "GET") not in ("GET", "HEAD") or d.get("request_payload"):
            continue
        et = d.get("errorType")
        types = et if isinstance(et, list) else [et]
        if "message" in types:
            check = "message"
        elif "status_code" in types:
            check = "status"
        elif "response_url" in types:
            check = "redirect"
        else:
            continue
        rule = {"url": d["url"], "main": d.get("urlMain", d["url"]), "check": check, "category": category(name), "claimed": d.get("username_claimed")}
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


async def validate(rules: dict) -> tuple[dict, list]:
    settings = load_settings(cache=False, retries=1, timeout=15.0, per_host_rps=1.5, concurrency=48)
    keep, rejected = {}, []
    async with Net(settings) as net:

        async def one(name: str, r: dict) -> None:
            s = Site(
                name=name,
                url=r["url"],
                main=r["main"],
                check=r["check"],
                absent=r.get("absent", []),
                probe=r.get("probe"),
                regex=r.get("regex"),
                headers=r.get("headers", {}),
            )
            if not r.get("claimed"):
                rejected.append((name, "no claimed username"))
                return
            a = await check_site(net, s, r["claimed"], calibrate=False)
            b = await check_site(net, s, random_username(), calibrate=False)
            if a["status"] == FOUND and b["status"] == NOT_FOUND:
                keep[name] = r
            else:
                rejected.append((name, f"claimed={a['status']} random={b['status']}"))

        await asyncio.gather(*(one(n, r) for n, r in rules.items()))
    return dict(sorted(keep.items(), key=lambda kv: kv[0].lower())), rejected


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="src/pivotscope/data/sites.json")
    ap.add_argument("--source", default=SRC)
    a = ap.parse_args()
    src = json.loads(urllib.request.urlopen(a.source, timeout=60).read())
    rules = convert(src)
    keep, rejected = asyncio.run(validate(rules))
    keep = {
        "$comment": "Site rules for PivotScope. Partially derived from the Sherlock Project (MIT). Each rule passed a live "
        "claimed/random self-test when generated; run 'pivotscope sites check' to re-verify.",
        **keep,
    }
    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump(keep, fh, indent=1, ensure_ascii=False)
    print(f"candidates={len(rules)} kept={len(keep) - 1} rejected={len(rejected)}")


if __name__ == "__main__":
    main()
