"""Passive, keyless domain sources: subdomains, emails and URLs from public datasets.

Every source is an async function `f(domain, net, settings, keys) -> Found` that only reads public data.
Sources run concurrently, each with its own timeout; one failing never breaks the others.
Optional API keys (Shodan, Hunter, VirusTotal, SecurityTrails) add extra sources, and are never required.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import sys
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from pivotscope.config import Settings
from pivotscope.net import Net

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover
    import tomli as tomllib

EMAIL_FIND = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}", re.I)
OBFUSCATED = [
    (re.compile(r"\s*[\[\(\{]\s*at\s*[\]\)\}]\s*", re.I), "@"),
    (re.compile(r"\s*[\[\(\{]\s*dot\s*[\]\)\}]\s*", re.I), "."),
    (re.compile(r"&#0*64;|&commat;|%40", re.I), "@"),
]
JUNK_TLDS = {"png", "jpg", "jpeg", "gif", "svg", "webp", "css", "js", "woff", "woff2", "ico", "mp4"}


@dataclass
class Found:
    subdomains: set[str] = field(default_factory=set)
    emails: set[str] = field(default_factory=set)  # addresses on the target domain
    other_emails: set[str] = field(default_factory=set)  # addresses on other domains (contacts, whois)
    urls: set[str] = field(default_factory=set)
    resolved: dict[str, set[str]] = field(default_factory=dict)  # host -> IPs, when the source returns them
    extra: dict[str, Any] = field(default_factory=dict)

    def count(self) -> int:
        return len(self.subdomains) + len(self.emails) + len(self.urls)


# ---------------------------------------------------------------- parsing helpers
def in_domain(name: str, domain: str) -> bool:
    return name == domain or name.endswith("." + domain)


def clean_hosts(raw: Any, domain: str) -> set[str]:
    out = set()
    for item in raw:
        for n in str(item).replace(",", "\n").split("\n"):
            n = n.strip().lower().lstrip("*.").rstrip(".")
            if n and " " not in n and "@" not in n and "/" not in n and in_domain(n, domain) and re.fullmatch(r"[a-z0-9_.-]+", n):
                out.add(n)
    return out


def hosts_from_urls(urls: Any, domain: str) -> set[str]:
    out = set()
    for u in urls:
        try:
            h = (urlsplit(u if "://" in u else "http://" + u).hostname or "").lower().rstrip(".")
        except ValueError:
            continue
        if h and in_domain(h, domain):
            out.add(h)
    return out


def deobfuscate(text: str) -> str:
    for pat, rep in OBFUSCATED:
        text = pat.sub(rep, text)
    return text


def extract_emails(text: str, domain: str | None = None) -> tuple[set[str], set[str]]:
    """Return (addresses on `domain`, addresses elsewhere) found in a block of text."""
    mine: set[str] = set()
    other: set[str] = set()
    for m in EMAIL_FIND.findall(deobfuscate(unquote(text))):
        e = m.lower().rstrip(".")
        host = e.rsplit("@", 1)[1]
        if host.rsplit(".", 1)[-1] in JUNK_TLDS or "example" in host:
            continue
        (mine if domain and in_domain(host, domain) else other).add(e)
    return mine, other


def parse_hackertarget(text: str, domain: str) -> Found:
    f = Found()
    if text.lstrip().lower().startswith(("error", "api count exceeded")):
        raise ConnectionError(text.strip()[:80])
    for line in text.splitlines():
        host, _, ip = line.partition(",")
        for h in clean_hosts([host], domain):
            f.subdomains.add(h)
            if ip.strip():
                f.resolved.setdefault(h, set()).add(ip.strip())
    return f


def parse_otx_passive(data: dict[str, Any], domain: str) -> Found:
    f = Found()
    for row in data.get("passive_dns", []) or []:
        f.subdomains |= clean_hosts([row.get("hostname", "")], domain)
        if row.get("address") and row.get("hostname") and clean_hosts([row["hostname"]], domain):
            f.resolved.setdefault(row["hostname"].lower(), set()).add(row["address"])
    return f


def parse_otx_urls(data: dict[str, Any], domain: str) -> Found:
    f = Found()
    for row in data.get("url_list", []) or []:
        u = row.get("url") or ""
        if u:
            f.urls.add(u)
    f.subdomains |= hosts_from_urls(f.urls, domain)
    return f


def parse_urlscan(data: dict[str, Any], domain: str) -> Found:
    f = Found()
    for row in data.get("results", []) or []:
        page = row.get("page") or {}
        f.subdomains |= clean_hosts([page.get("domain", "")], domain)
        if page.get("url"):
            f.urls.add(page["url"])
        if page.get("ip"):
            f.resolved.setdefault((page.get("domain") or "").lower(), set()).add(page["ip"])
    f.resolved = {h: ips for h, ips in f.resolved.items() if h in f.subdomains}
    return f


def parse_url_lines(text: str, domain: str) -> Found:
    f = Found()
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                line = json.loads(line).get("url", "")
            except ValueError:
                continue
        if line.startswith("http"):
            f.urls.add(line)
    f.subdomains = hosts_from_urls(f.urls, domain)
    for u in list(f.urls):  # emails hidden in archived URLs (mailto:, contact forms)
        mine, other = extract_emails(u, domain)
        f.emails |= mine
        f.other_emails |= other
    return f


def parse_rapiddns(html: str, domain: str) -> Found:
    return Found(subdomains=clean_hosts(re.findall(r"<td>\s*([a-z0-9_.*-]+\.[a-z0-9.-]+)\s*</td>", html, re.I), domain))


def parse_certdetails(html: str, domain: str) -> Found:
    return Found(subdomains=clean_hosts(re.findall(r"(?:^|[^a-z0-9_.-])([a-z0-9_*.-]+\." + re.escape(domain) + r")\b", html, re.I), domain))


def parse_keyserver(text: str, domain: str) -> Found:
    f = Found()
    for line in text.splitlines():
        if line.startswith("uid:"):
            mine, other = extract_emails(line, domain)
            f.emails |= mine
            f.other_emails |= other
    return f


def parse_page(url: str, body: str, domain: str) -> Found:
    f = Found()
    mine, other = extract_emails(body, domain)
    f.emails |= mine
    f.other_emails |= other if url.endswith(("security.txt", "humans.txt")) or "mailto:" in body else set()
    f.subdomains |= clean_hosts(re.findall(r"https?://([a-z0-9_.-]+)", body, re.I), domain)
    if url.endswith("robots.txt"):
        for m in re.findall(r"^(?:Sitemap|Allow|Disallow):\s*(\S+)", body, re.I | re.M):
            f.urls.add(m if m.startswith("http") else f"https://{domain}{m}")
    if "<loc>" in body:
        f.urls |= set(re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", body)[:500])
    f.subdomains |= hosts_from_urls(f.urls, domain)
    return f


def dns_emails(dns: dict[str, list[str]], dmarc_txts: list[str], domain: str) -> Found:
    """Contacts that the domain publishes itself: DMARC report addresses and the SOA RNAME."""
    f = Found()
    for txt in dmarc_txts:
        if txt.lower().startswith("v=dmarc1"):
            for addr in re.findall(r"mailto:([^,;\s]+)", txt, re.I):
                mine, other = extract_emails(addr, domain)
                f.emails |= mine
                f.other_emails |= other
    for soa in dns.get("SOA", []):
        parts = soa.split()
        if len(parts) >= 2 and "." in parts[1]:
            local, _, host = parts[1].rstrip(".").partition(".")
            mine, other = extract_emails(f"{local}@{host}", domain)
            f.emails |= mine
            f.other_emails |= other
    return f


def whois_emails(reg: dict[str, Any], domain: str) -> Found:
    f = Found()
    for e in reg.get("emails", []) or []:
        mine, other = extract_emails(e, domain)
        f.emails |= mine
        f.other_emails |= {x for x in other if "abuse" not in x and "privacy" not in x and "redacted" not in x and "whoisguard" not in x}
    return f


# ---------------------------------------------------------------- sources
Fn = Callable[[str, Net, Settings, dict[str, str]], Awaitable[Found]]


async def _text(net: Net, url: str, **kw: Any) -> str:
    r = await net.get(url, **kw)
    if r.status >= 400:
        raise ConnectionError(f"HTTP {r.status}")
    return r.text


async def s_crtsh(d: str, net: Net, s: Settings, k: dict[str, str]) -> Found:
    data = await net.get_json(f"https://crt.sh/?q=%25.{d}&output=json", max_bytes=12_000_000)
    f = Found(subdomains=clean_hosts([r.get("name_value", "") for r in data] + [r.get("common_name", "") for r in data], d))
    f.extra["certificates"] = len(data)
    return f


async def s_certspotter(d: str, net: Net, s: Settings, k: dict[str, str]) -> Found:
    data = await net.get_json(f"https://api.certspotter.com/v1/issuances?domain={d}&include_subdomains=true&expand=dns_names", max_bytes=8_000_000)
    f = Found(subdomains=clean_hosts([n for row in data for n in row.get("dns_names", [])], d))
    f.extra["certificates"] = len(data)
    return f


async def s_hackertarget(d: str, net: Net, s: Settings, k: dict[str, str]) -> Found:
    return parse_hackertarget(await _text(net, f"https://api.hackertarget.com/hostsearch/?q={d}"), d)


async def s_otx(d: str, net: Net, s: Settings, k: dict[str, str]) -> Found:
    a, b = await asyncio.gather(
        net.get_json(f"https://otx.alienvault.com/api/v1/indicators/domain/{d}/passive_dns"),
        net.get_json(f"https://otx.alienvault.com/api/v1/indicators/domain/{d}/url_list?limit=500"),
        return_exceptions=True,
    )
    if isinstance(a, BaseException) and isinstance(b, BaseException):
        raise a
    f = Found()
    for part, fn in ((a, parse_otx_passive), (b, parse_otx_urls)):
        if not isinstance(part, BaseException):
            g = fn(part, d)
            f.subdomains |= g.subdomains
            f.urls |= g.urls
            for h, ips in g.resolved.items():
                f.resolved.setdefault(h, set()).update(ips)
    return f


async def s_urlscan(d: str, net: Net, s: Settings, k: dict[str, str]) -> Found:
    return parse_urlscan(await net.get_json(f"https://urlscan.io/api/v1/search/?q=domain:{d}&size=100"), d)


async def s_wayback(d: str, net: Net, s: Settings, k: dict[str, str]) -> Found:
    text = await _text(net, f"https://web.archive.org/cdx/search/cdx?url=*.{d}&output=txt&fl=original&collapse=urlkey&limit=4000", max_bytes=8_000_000)
    return parse_url_lines(text, d)


async def s_commoncrawl(d: str, net: Net, s: Settings, k: dict[str, str]) -> Found:
    info = await net.get_json("https://index.commoncrawl.org/collinfo.json")
    api = info[0]["cdx-api"]
    text = await _text(net, f"{api}?url=*.{d}&output=json&fl=url&limit=3000", max_bytes=8_000_000)
    return parse_url_lines(text, d)


async def s_rapiddns(d: str, net: Net, s: Settings, k: dict[str, str]) -> Found:
    return parse_rapiddns(await _text(net, f"https://rapiddns.io/subdomain/{d}?full=1", browser=True, max_bytes=6_000_000), d)


async def s_anubis(d: str, net: Net, s: Settings, k: dict[str, str]) -> Found:
    return Found(subdomains=clean_hosts(await net.get_json(f"https://jldc.me/anubis/subdomains/{d}"), d))


async def s_threatminer(d: str, net: Net, s: Settings, k: dict[str, str]) -> Found:
    data = await net.get_json(f"https://api.threatminer.org/v2/domain.php?q={d}&rt=5")
    return Found(subdomains=clean_hosts(data.get("results", []) or [], d))


async def s_certdetails(d: str, net: Net, s: Settings, k: dict[str, str]) -> Found:
    return parse_certdetails(await _text(net, f"https://certificatedetails.com/{d}", browser=True), d)


async def s_keyserver(d: str, net: Net, s: Settings, k: dict[str, str]) -> Found:
    return parse_keyserver(await _text(net, f"https://keyserver.ubuntu.com/pks/lookup?op=index&options=mr&search=%40{d}"), d)


CRAWL_PATHS = ["/", "/contact", "/contact-us", "/about", "/about-us", "/team", "/privacy", "/privacy-policy", "/terms", "/.well-known/security.txt", "/security.txt", "/humans.txt", "/robots.txt", "/sitemap.xml"]


async def s_sitecrawl(d: str, net: Net, s: Settings, k: dict[str, str]) -> Found:
    async def one(path: str) -> Found | None:
        for host in (d, "www." + d):
            try:
                r = await net.get(f"https://{host}{path}", browser=True, max_bytes=1_500_000)
            except Exception:
                continue
            if r.status < 400:
                return parse_page(r.url if path != "/" else r.url, r.text, d)
        return None

    parts = [p for p in await asyncio.gather(*(one(p) for p in CRAWL_PATHS)) if p]
    if not parts:
        raise ConnectionError("no public page reachable")
    f = Found()
    for p in parts:
        f.subdomains |= p.subdomains
        f.emails |= p.emails
        f.other_emails |= p.other_emails
        f.urls |= p.urls
    return f


async def s_mnemonic(d: str, net: Net, s: Settings, k: dict[str, str]) -> Found:
    """Mnemonic passive DNS: hosts that point at the domain, and historical records."""
    data = await net.get_json(f"https://api.mnemonic.no/pdns/v3/{d}?limit=1000")
    names = []
    for row in data.get("data", []) or []:
        names.append(row.get("query", ""))
        if str(row.get("rrtype", "")).lower() in ("cname", "ns", "mx"):
            names.append(str(row.get("answer", "")).split()[-1] if row.get("answer") else "")
    return Found(subdomains=clean_hosts(names, d))


ANSI = re.compile(r"\[[0-9;]*[A-Za-z]")


async def s_crtname(d: str, net: Net, s: Settings, k: dict[str, str]) -> Found:
    """crt.name: plain-text list of names from certificate transparency."""
    return Found(subdomains=clean_hosts(ANSI.sub("", await _text(net, f"https://crt.name/v1/search?apex={d}", max_bytes=6_000_000)).splitlines(), d))


async def s_thc(d: str, net: Net, s: Settings, k: dict[str, str]) -> Found:
    """ip.thc.org subdomain list (plain text with ANSI colours)."""
    text = ANSI.sub("", await _text(net, f"https://ip.thc.org/sb/{d}?l=500", max_bytes=6_000_000))
    return Found(subdomains=clean_hosts([x for x in text.splitlines() if not x.startswith(";;")], d))


# -- optional keyed sources (only run when a key is configured) ------------------
async def s_shodan(d: str, net: Net, s: Settings, k: dict[str, str]) -> Found:
    data = await net.get_json(f"https://api.shodan.io/dns/domain/{d}?key={k['shodan']}", use_cache=False)
    return Found(subdomains=clean_hosts([f"{x}.{d}" if x else d for x in data.get("subdomains", [])], d))


async def s_hunter(d: str, net: Net, s: Settings, k: dict[str, str]) -> Found:
    data = await net.get_json(f"https://api.hunter.io/v2/domain-search?domain={d}&limit=100&api_key={k['hunter']}", use_cache=False)
    f = Found()
    for row in (data.get("data") or {}).get("emails", []):
        mine, other = extract_emails(row.get("value", ""), d)
        f.emails |= mine
        f.other_emails |= other
    return f


async def s_virustotal(d: str, net: Net, s: Settings, k: dict[str, str]) -> Found:
    data = await net.get_json(f"https://www.virustotal.com/api/v3/domains/{d}/subdomains?limit=100", headers={"x-apikey": k["virustotal"]}, use_cache=False)
    return Found(subdomains=clean_hosts([x.get("id", "") for x in data.get("data", [])], d))


async def s_securitytrails(d: str, net: Net, s: Settings, k: dict[str, str]) -> Found:
    data = await net.get_json(f"https://api.securitytrails.com/v1/domain/{d}/subdomains", headers={"APIKEY": k["securitytrails"]}, use_cache=False)
    return Found(subdomains=clean_hosts([f"{x}.{d}" for x in data.get("subdomains", [])], d))


KEYLESS: dict[str, Fn] = {
    "crt.sh": s_crtsh,
    "certspotter": s_certspotter,
    "hackertarget": s_hackertarget,
    "alienvault-otx": s_otx,
    "urlscan.io": s_urlscan,
    "wayback": s_wayback,
    "commoncrawl": s_commoncrawl,
    "rapiddns": s_rapiddns,
    "anubisdb": s_anubis,
    "threatminer": s_threatminer,
    "certificatedetails": s_certdetails,
    "pgp-keyserver": s_keyserver,
    "mnemonic-pdns": s_mnemonic,
    "crt.name": s_crtname,
    "thc": s_thc,
    "site-pages": s_sitecrawl,
}
KEYED: dict[str, Fn] = {"shodan": s_shodan, "hunter": s_hunter, "virustotal": s_virustotal, "securitytrails": s_securitytrails}


def load_api_keys(settings: Settings) -> dict[str, str]:
    """Optional keys from a TOML file ([keys] shodan = "...") or PIVOTSCOPE_KEY_<NAME> env vars. Never required, never printed."""
    keys: dict[str, str] = {}
    candidates = [Path(settings.api_keys_file)] if settings.api_keys_file else []
    candidates.append(Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "pivotscope" / "api-keys.toml")
    for p in candidates:
        if p.is_file():
            try:
                raw = tomllib.loads(p.read_text("utf-8"))
            except (OSError, ValueError):
                continue
            for k, v in (raw.get("keys", raw)).items():
                if isinstance(v, str) and v.strip():
                    keys[k.lower()] = v.strip()
            break
    for name in KEYED:
        v = os.environ.get(f"PIVOTSCOPE_KEY_{name.upper()}")
        if v:
            keys[name] = v.strip()
    return {k: v for k, v in keys.items() if k in KEYED}


def short_error(kind: str, msg: str) -> str:
    """Human-readable failure reason without long URLs."""
    m = re.search(r"HTTP (\d{3})", msg)
    if m:
        code = m.group(1)
        return {"403": "blocked (HTTP 403)", "404": "not found (HTTP 404)", "429": "rate limited (HTTP 429)"}.get(code, f"HTTP {code}")
    if "Connect" in kind or "Timeout" in kind or "Connect" in msg or "Timeout" in msg:
        return "unreachable or timed out"
    if "JSONDecode" in kind or "Expecting value" in msg:
        return "unexpected response"
    return f"{kind}: {msg}"[:80]


@dataclass
class SourceReport:
    found: dict[str, Found]
    status: dict[str, dict[str, Any]]

    def merged(self) -> dict[str, Any]:
        subs: dict[str, set[str]] = {}
        emails: dict[str, set[str]] = {}
        other: dict[str, set[str]] = {}
        urls: dict[str, set[str]] = {}
        resolved: dict[str, set[str]] = {}
        for name, f in self.found.items():
            for x in f.subdomains:
                subs.setdefault(x, set()).add(name)
            for x in f.emails:
                emails.setdefault(x, set()).add(name)
            for x in f.other_emails:
                other.setdefault(x, set()).add(name)
            for x in f.urls:
                urls.setdefault(x, set()).add(name)
            for h, ips in f.resolved.items():
                resolved.setdefault(h, set()).update(ips)
        prov = lambda m: {k: sorted(v) for k, v in sorted(m.items())}  # noqa: E731
        return {
            "subdomains": prov(subs),
            "emails": prov(emails),
            "external_emails": prov(other),
            "urls": prov(urls),
            "resolved": {h: sorted(i) for h, i in sorted(resolved.items())},
        }


async def run_sources(domain: str, net: Net, settings: Settings, only: list[str] | None = None, keys: dict[str, str] | None = None) -> SourceReport:
    keys = load_api_keys(settings) if keys is None else keys
    table: dict[str, Fn] = {**KEYLESS, **{n: f for n, f in KEYED.items() if n in keys}}
    if only:
        table = {n: f for n, f in table.items() if n in only}
    found: dict[str, Found] = {}
    status: dict[str, dict[str, Any]] = {}

    async def one(name: str, fn: Fn) -> None:
        t0 = time.monotonic()
        try:
            f = await asyncio.wait_for(fn(domain, net, settings, keys), settings.source_timeout)
            found[name] = f
            status[name] = {"ok": True, "subdomains": len(f.subdomains), "emails": len(f.emails), "urls": len(f.urls), "keyed": name in KEYED}
        except asyncio.TimeoutError:
            status[name] = {"ok": False, "error": f"timeout after {settings.source_timeout:g}s", "keyed": name in KEYED}
        except Exception as e:  # noqa: BLE001 - a source must never break the scan
            msg = str(e).replace(keys.get(name, "\0"), "***")
            status[name] = {"ok": False, "error": short_error(type(e).__name__, msg), "keyed": name in KEYED}
        status[name]["seconds"] = round(time.monotonic() - t0, 1)

    await asyncio.gather(*(one(n, f) for n, f in table.items()))
    return SourceReport(found=found, status=dict(sorted(status.items())))
