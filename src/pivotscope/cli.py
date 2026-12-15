"""PivotScope command-line interface."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any, Optional

import typer
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.progress import BarColumn, MofNCompleteColumn, Progress, SpinnerColumn, TextColumn
from rich.table import Table

from pivotscope import CREDIT, __creator__, __creator_url__, __version__
from pivotscope.config import EXAMPLE_CONFIG, Settings, load_settings
from pivotscope.engine import Engine, detect
from pivotscope.export import write
from pivotscope.models import Investigation
from pivotscope.net import Net

app = typer.Typer(
    add_completion=False,
    rich_markup_mode="rich",
    no_args_is_help=True,
    help="[bold cyan]PivotScope[/] — passive, keyless OSINT recon that [bold]pivots[/] between usernames, emails, "
    f"domains and IPs and draws the links as a graph.  Created by {__creator__} ({__creator_url__})",
)
sites_app = typer.Typer(help="Inspect and self-test the username site database.", no_args_is_help=True)
cache_app = typer.Typer(help="Manage the local response cache.", no_args_is_help=True)
app.add_typer(sites_app, name="sites")
app.add_typer(cache_app, name="cache")

console = Console(stderr=True, highlight=False)


def _keep_valid(values: list[str], ok, kind: str) -> list[str]:
    """Drop and report seeds that are not a valid <kind>; exit 2 when none remain."""
    good = [v for v in values if ok(v)]
    for v in values:
        if v not in good:
            console.print(f"[red]error:[/red] not a valid {kind}: {v!r}")
    if not good:
        raise typer.Exit(2)
    return good
out = Console(highlight=False)
SEV_STYLE = {"high": "bold red", "medium": "bold dark_orange", "low": "yellow", "info": "cyan"}
STATE: dict[str, Any] = {}

BANNER = r"""[bold cyan]   ___  _          _   ___
  | _ \(_)_ _____ | |_/ __| __ ___ _ __  ___
  |  _/| \ V / _ \|  _\__ \/ _/ _ \ '_ \/ -_)
  |_|  |_|\_/\___/ \__|___/\__\___/ .__/\___|
                                  |_|[/]"""


def banner() -> None:
    if STATE.get("quiet"):
        return
    console.print(BANNER)
    console.print(f"  [dim]v{__version__} · passive public-data OSINT · created by[/] [bold magenta]{__creator__}[/] [dim]{__creator_url__}[/]\n")


def version_cb(value: bool) -> None:
    if value:
        out.print(CREDIT)
        raise typer.Exit()


@app.callback()
def main_cb(
    ctx: typer.Context,
    config: Optional[Path] = typer.Option(None, "--config", "-c", help="Path to a pivotscope.toml config file."),
    proxy: Optional[str] = typer.Option(None, "--proxy", help="http://, https:// or socks5:// proxy for all lookups (DNS goes via DoH through it)."),
    timeout: Optional[float] = typer.Option(None, "--timeout", help="Per-request timeout in seconds."),
    rps: Optional[float] = typer.Option(None, "--rps", help="Max requests per second to any single host."),
    no_cache: bool = typer.Option(False, "--no-cache", help="Bypass the response cache."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="No banner or progress output."),
    version: bool = typer.Option(False, "--version", "-V", callback=version_cb, is_eager=True, help="Show version and creator."),
) -> None:
    STATE["quiet"] = quiet
    STATE["settings"] = load_settings(config, proxy=proxy, timeout=timeout, per_host_rps=rps, cache=False if no_cache else None)


def settings() -> Settings:
    return STATE.get("settings") or load_settings()


# ------------------------------------------------------------------ helpers
async def _run(fn) -> Investigation:  # type: ignore[no-untyped-def]
    async with Net(settings()) as net:
        return await fn(net)


def finish(inv: Investigation, output: list[Path], as_json: bool) -> None:
    for p in output:
        path = write(inv, p)
        console.print(f"[green]✔[/] wrote [bold]{path}[/]")
    if as_json:
        from pivotscope.export import to_json

        sys.stdout.write(to_json(inv) + "\n")
        return
    print_findings(inv)
    st = inv.stats()
    console.print(
        f"\n[dim]{st['entities']} entities · {st['edges']} links · {st['findings']} findings · {st['duration_s']}s · "
        f"created by {__creator__} {__creator_url__}[/]"
    )


def print_findings(inv: Investigation) -> None:
    if not inv.findings:
        return
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    t = Table(title="Findings", box=box.SIMPLE_HEAVY, title_style="bold", expand=False)
    t.add_column("Severity")
    t.add_column("Finding", overflow="fold", max_width=80)
    t.add_column("Entity", style="dim", overflow="fold", max_width=36)
    for f in sorted(inv.findings, key=lambda f: order[f.severity]):
        ent = inv.entities.get(f.entity)
        t.add_row(f"[{SEV_STYLE[f.severity]}]{f.severity.upper()}[/]", f.title, ent.value if ent else f.entity)
    out.print(t)


def kv_table(title: str, rows: dict[str, Any]) -> Table:
    t = Table(title=title, box=box.ROUNDED, show_header=False, title_style="bold cyan", title_justify="left")
    t.add_column(style="dim")
    t.add_column(overflow="fold")
    for k, v in rows.items():
        if v in (None, "", [], {}):
            continue
        t.add_row(k, ", ".join(map(str, v)) if isinstance(v, list) else str(v))
    return t


OutOpt = typer.Option([], "--output", "-o", help="Write report(s): .html .json .csv .graphml (repeatable).")
JsonOpt = typer.Option(False, "--json", help="Print the full result as JSON to stdout.")


# ------------------------------------------------------------------ commands
@app.command()
def username(
    names: list[str] = typer.Argument(..., help="One or more usernames."),
    site: list[str] = typer.Option([], "--site", "-s", help="Only these sites or categories (repeatable)."),
    show_all: bool = typer.Option(False, "--all", "-a", help="Also list not-found / blocked sites."),
    no_calibrate: bool = typer.Option(False, "--no-calibrate", help="Skip false-positive calibration (faster, noisier)."),
    nsfw: bool = typer.Option(False, "--nsfw", help="Include adult sites."),
    output: list[Path] = OutOpt,
    as_json: bool = JsonOpt,
) -> None:
    """Find public profiles for a username across [bold]1,800+[/] sites, with false-positive calibration."""
    banner()
    s = settings().merged(calibrate=not no_calibrate, include_nsfw=nsfw)
    STATE["settings"] = s
    from pivotscope.modules import username as mod

    sites = mod.load_sites(s.sites_file, s.include_nsfw)
    if site:
        wanted = {x.lower() for x in site}
        sites = [x for x in sites if x.name.lower() in wanted or x.category.lower() in wanted]
    inv = Investigation(seeds=list(names))

    async def go(net: Net) -> Investigation:
        for name in names:
            with Progress(
                SpinnerColumn(),
                TextColumn("[cyan]{task.description}"),
                BarColumn(),
                MofNCompleteColumn(),
                TextColumn("[green]{task.fields[found]} found"),
                console=console,
                transient=True,
                disable=STATE.get("quiet", False),
            ) as pr:
                task = pr.add_task(f"@{name}", total=len(sites), found=0)
                hits = 0

                def tick(r: dict[str, Any], task: Any = task) -> None:
                    nonlocal hits
                    hits += r["status"] == "found"
                    pr.update(task, advance=1, found=hits)

                res = await mod.run(name, inv, net, s, sites=sites, progress=tick)
            if not as_json:
                show_username(res, show_all)
        inv.finished = __import__("time").time()
        return inv

    finish(asyncio.run(_run(go)), output, as_json)


def show_username(res: dict[str, Any], show_all: bool) -> None:
    style = {"found": "bold green", "unreliable": "yellow", "blocked": "dark_orange", "error": "red", "not_found": "dim", "invalid": "dim"}
    t = Table(title=f"@{res['username']}", box=box.ROUNDED, title_style="bold cyan", title_justify="left")
    t.add_column("Site")
    t.add_column("Category", style="dim")
    t.add_column("Status")
    t.add_column("Confidence")
    t.add_column("URL", overflow="fold")
    conf_style = {"high": "green", "medium": "yellow", "low": "dark_orange"}
    for r in res["results"]:
        if show_all or r["status"] in ("found", "unreliable"):
            c = r.get("confidence")
            t.add_row(r["site"], r["category"], f"[{style[r['status']]}]{r['status'].replace('_', ' ')}[/]", f"[{conf_style[c]}]{c}[/]" if c else "", r["url"])
    out.print(t)
    s = res["summary"]
    out.print(
        f"  [bold green]{s['found']} found[/] · [yellow]{s['unreliable']} unreliable[/] · [dark_orange]{s['blocked']} blocked[/] · "
        f"[dim]{s['not_found']} not found · {s['error']} errors · {s['checked']} checked[/]"
    )


@app.command()
def domain(
    domains: list[str] = typer.Argument(..., help="Domain(s) or URL(s)."),
    no_ct: bool = typer.Option(False, "--no-ct", help="Skip certificate-transparency subdomain discovery."),
    no_http: bool = typer.Option(False, "--no-http", help="Skip the HTTP probe / tech fingerprint."),
    output: list[Path] = OutOpt,
    as_json: bool = JsonOpt,
) -> None:
    """DNS, RDAP/WHOIS, CT-log subdomains, HTTP & tech fingerprint, SPF/DMARC/DKIM posture."""
    banner()
    from pivotscope.modules.domain import is_domain, normalize
    domains = _keep_valid(domains, lambda d: is_domain(normalize(d)), "domain")
    inv = Investigation(seeds=list(domains))

    async def go(net: Net) -> Investigation:
        eng = Engine(settings(), net, on_event=_event)
        for d in domains:
            res = await eng.run_module(inv, "domain", d, ct=not no_ct, http=not no_http)
            if res and not as_json:
                show_domain(res)
        inv.finished = __import__("time").time()
        return inv

    finish(asyncio.run(_run(go)), output, as_json)


def show_domain(r: dict[str, Any]) -> None:
    dns = Table(title=f"DNS · {r['domain']}", box=box.ROUNDED, title_style="bold cyan", title_justify="left", show_header=False)
    dns.add_column(style="bold")
    dns.add_column(overflow="fold")
    for k, v in r["dns"].items():
        dns.add_row(k, "\n".join(v[:12]))
    out.print(dns)
    g = r["registration"]
    out.print(kv_table("Registration (" + str(g.get("source")) + ")", {k: g.get(k) for k in ("registrar", "created", "expires", "nameservers", "dnssec")}))
    m = r["email_security"]
    gc = {"A": "green", "B": "green", "C": "yellow", "D": "dark_orange", "F": "red"}
    out.print(
        Panel(
            f"[bold {gc[m['grade']]}]{m['grade']}[/]  SPF [bold]{m['spf']['grade']}[/] ({m['spf'].get('policy', 'missing')}) · "
            f"DMARC [bold]{m['dmarc']['grade']}[/] ({m['dmarc'].get('policy', 'missing')}) · DKIM "
            f"[bold]{', '.join(m['dkim_selectors']) or 'not found'}[/] · MTA-STS {'yes' if m['mta_sts'] else 'no'} · BIMI {'yes' if m['bimi'] else 'no'}",
            title="Email-spoofing protection",
            title_align="left",
            border_style=gc[m["grade"]],
            expand=False,
        )
    )
    h = r.get("http") or {}
    if h and not h.get("error"):
        out.print(
            kv_table(
                "Website",
                {
                    "url": h["url"],
                    "status": h["status"],
                    "title": h["title"],
                    "server": h["server"],
                    "security headers": h["security_score"],
                    "tech": [t["name"] for t in h["tech"]],
                },
            )
        )
    ct = r.get("certificate_transparency") or {}
    subs = ct.get("subdomains", [])
    dv = r.get("discovery")
    if subs:
        label = "Subdomains" if dv else "CT logs"
        out.print(f"[bold cyan]{label}[/]: {len(subs)} hostnames — " + ", ".join(subs[:15]) + (" …" if len(subs) > 15 else ""))
    if dv:
        st = Table(title="Passive sources", box=box.SIMPLE, title_style="bold cyan", title_justify="left")
        for col in ("Source", "Status", "Hosts", "Emails", "URLs", "Time"):
            st.add_column(col, justify="right" if col not in ("Source", "Status") else "left", overflow="fold")
        for name, s_ in dv["sources"].items():
            status = "[green]ok[/]" if s_.get("ok") else f"[dim]{s_.get('error', 'failed')}[/]"
            st.add_row(name + (" [dim](key)[/]" if s_.get("keyed") else ""), status, *(str(s_.get(k, "")) if s_.get("ok") else "" for k in ("subdomains", "emails", "urls")), f"{s_.get('seconds', '')}s")
        out.print(st)
        em = dv.get("emails", {})
        if em:
            out.print("[bold cyan]Emails[/] [dim](public sources)[/]: " + ", ".join(list(em)[:20]) + (" …" if len(em) > 20 else ""))
        ef = dv.get("email_format") or {}
        if ef.get("pattern"):
            out.print(f"[bold cyan]Likely email format[/]: {ef['pattern']} [dim]({int(ef['confidence'] * 100)}% of {ef['samples']})[/]")
        if dv.get("url_count"):
            out.print(f"[bold cyan]Archived / indexed URLs[/]: {dv['url_count']}")


@app.command()
def email(addresses: list[str] = typer.Argument(..., help="Email address(es)."), output: list[Path] = OutOpt, as_json: bool = JsonOpt) -> None:
    """Syntax, MX/deliverability, disposable & role detection, public Gravatar profile."""
    banner()
    inv = Investigation(seeds=list(addresses))

    async def go(net: Net) -> Investigation:
        eng = Engine(settings(), net, on_event=_event)
        for a in addresses:
            r = await eng.run_module(inv, "email", a)
            if r and not as_json:
                g = r.get("gravatar", {})
                out.print(
                    kv_table(
                        f"Email · {a}",
                        {
                            "syntax": "valid" if r["valid_syntax"] else "invalid",
                            "domain": r.get("domain"),
                            "canonical": r.get("canonical"),
                            "mx": r.get("mx"),
                            "deliverable domain": r.get("deliverable_domain"),
                            "disposable": r.get("disposable"),
                            "role account": r.get("role_account"),
                            "free provider": r.get("free_provider"),
                            "gravatar": (g.get("profile") or g.get("avatar")) if g.get("exists") else "none",
                            "gravatar name": g.get("display_name"),
                        },
                    )
                )
        inv.finished = __import__("time").time()
        return inv

    finish(asyncio.run(_run(go)), output, as_json)


@app.command()
def ip(addresses: list[str] = typer.Argument(..., help="IPv4/IPv6 address(es)."), output: list[Path] = OutOpt, as_json: bool = JsonOpt) -> None:
    """RDAP owner & abuse contact, ASN, reverse DNS, approximate geolocation."""
    banner()
    import ipaddress

    def _is_ip(a: str) -> bool:
        try:
            ipaddress.ip_address(a.strip())
            return True
        except ValueError:
            return False

    addresses = _keep_valid(addresses, _is_ip, "IP address")
    inv = Investigation(seeds=list(addresses))

    async def go(net: Net) -> Investigation:
        eng = Engine(settings(), net, on_event=_event)
        for a in addresses:
            r = await eng.run_module(inv, "ip", a)
            if r and not as_json:
                g, rd = r.get("geo") or {}, r.get("rdap") or {}
                out.print(
                    kv_table(
                        f"IP · {a}",
                        {
                            "public": r["global"],
                            "network": rd.get("network"),
                            "org": rd.get("org"),
                            "cidr": rd.get("cidr"),
                            "abuse": rd.get("abuse_contact"),
                            "asn": f"AS{g['asn']}" if g.get("asn") else None,
                            "as org": g.get("as_org"),
                            "isp": g.get("isp"),
                            "ptr": r.get("ptr"),
                            "location": ", ".join(str(x) for x in (g.get("city"), g.get("region"), g.get("country")) if x),
                        },
                    )
                )
        inv.finished = __import__("time").time()
        return inv

    finish(asyncio.run(_run(go)), output, as_json)


@app.command()
def phone(
    numbers: list[str] = typer.Argument(..., help="Phone number(s), ideally in +E.164."),
    region: Optional[str] = typer.Option(None, "--region", "-r", help="Default region for national numbers, e.g. IR, US."),
    output: list[Path] = OutOpt,
    as_json: bool = JsonOpt,
) -> None:
    """Offline parsing: validity, type, region, original carrier, time zones. No lookups."""
    banner()
    inv = Investigation(seeds=list(numbers))

    async def go(net: Net) -> Investigation:
        from pivotscope.modules import phone as mod

        for n in numbers:
            r = await mod.run(n, inv, None, None, region=region)
            if not as_json:
                out.print(kv_table(f"Phone · {n}", {k: v for k, v in r.items() if k != "input"}))
        inv.finished = __import__("time").time()
        return inv

    finish(asyncio.run(_run(go)), output, as_json)


@app.command()
def exif(
    files: list[Path] = typer.Argument(..., exists=True, dir_okay=False, help="Image file(s)."), output: list[Path] = OutOpt, as_json: bool = JsonOpt
) -> None:
    """Extract EXIF, GPS (with map link), camera serials and editing software from images."""
    banner()
    inv = Investigation(seeds=[str(f) for f in files])

    async def go(net: Net) -> Investigation:
        eng = Engine(settings(), net, on_event=_event)
        for f in files:
            r = await eng.run_module(inv, "exif", str(f))
            if r and not as_json:
                g = r.get("gps") or {}
                out.print(
                    kv_table(
                        f"Image · {r['file']}",
                        {
                            "format": r["format"],
                            "size": "×".join(map(str, r["size"])),
                            "camera": r.get("camera"),
                            "taken": r.get("taken"),
                            "software": r.get("software"),
                            "GPS": f"[bold red]{g['lat']}, {g['lon']}[/]  {g['map']}" if g else "none",
                            "sensitive": r.get("sensitive"),
                            "tags": len(r.get("exif", {})),
                        },
                    )
                )
        inv.finished = __import__("time").time()
        return inv

    finish(asyncio.run(_run(go)), output, as_json)


@app.command()
def scan(
    seeds: list[str] = typer.Argument(..., help="Any mix of usernames, emails, domains, IPs, phone numbers, image files."),
    depth: int = typer.Option(1, "--depth", "-d", min=0, max=3, help="How many pivot hops to follow."),
    max_pivots: int = typer.Option(25, "--max-pivots", min=1, max=500, help="Max new targets followed per hop (best leads first; skipped leads are listed)."),
    pivot: list[str] = typer.Option(["email", "domain", "ip"], "--pivot", "-p", help="Entity types to pivot on (add 'username' to hunt handles)."),
    output: list[Path] = OutOpt,
    as_json: bool = JsonOpt,
) -> None:
    """[bold]Auto-detect[/] each seed, run the right module, then [bold]pivot[/] on what was discovered and correlate it all."""
    banner()
    for s in seeds:
        try:
            console.print(f"  [dim]seed[/] [bold]{s}[/] → [cyan]{detect(s)}[/]")
        except ValueError as e:
            console.print(f"[red]{e}[/]")
            raise typer.Exit(2) from e

    async def go(net: Net) -> Investigation:
        eng = Engine(settings(), net, on_event=_event)
        return await eng.scan(seeds, depth=depth, max_pivots=max_pivots, pivot_types=set(pivot))

    inv = asyncio.run(_run(go))
    if not as_json:
        t = Table(title="Correlated entities", box=box.SIMPLE_HEAVY, title_style="bold")
        t.add_column("Type")
        t.add_column("Count", justify="right")
        for k, v in sorted(inv.stats()["entity_types"].items(), key=lambda kv: -kv[1]):
            t.add_row(k, str(v))
        out.print(t)
    finish(inv, output, as_json)


@app.command()
def report(
    source: Path = typer.Argument(..., exists=True, help="A PivotScope JSON export."),
    output: list[Path] = typer.Option(..., "--output", "-o", help="Re-render to .html/.csv/.graphml/.json"),
) -> None:
    """Re-render a saved JSON investigation into HTML / CSV / GraphML."""
    inv = Investigation.from_dict(json.loads(source.read_text("utf-8")))
    for p in output:
        console.print(f"[green]✔[/] wrote [bold]{write(inv, p)}[/]")


@app.command()
def bot(
    token: Optional[str] = typer.Option(None, "--token", envvar="TELEGRAM_BOT_TOKEN", help="Bot token (default: $TELEGRAM_BOT_TOKEN)."),
    allow: list[int] = typer.Option([], "--allow", help="Allowed Telegram user ID (repeatable). Default: config / $TELEGRAM_ALLOWED_USERS / anyone."),
    rate: Optional[int] = typer.Option(None, "--rate", help="Max commands per user per minute."),
) -> None:
    """Run the Telegram bot front-end (needs: pip install 'pivotscope[telegram]')."""
    banner()
    if not token:
        console.print("[red]Set TELEGRAM_BOT_TOKEN (get one from @BotFather) or pass --token.[/]")
        raise typer.Exit(2)
    try:
        from pivotscope.telegram_bot import run_bot
    except ImportError as e:
        console.print("[red]Telegram support is not installed.[/] Run: [bold]pip install 'pivotscope[telegram]'[/]")
        raise typer.Exit(2) from e
    s = settings()
    if allow:
        s = s.merged(telegram_allowed_users=list(allow))
    if rate:
        s = s.merged(telegram_rate_per_minute=rate)
    who = ", ".join(map(str, s.telegram_allowed_users)) or "anyone (set --allow to restrict)"
    console.print(f"[green]●[/] bot running · allowed: {who} · {s.telegram_rate_per_minute}/min per user · Ctrl+C to stop")
    run_bot(token, s)


@sites_app.command("list")
def sites_list(category: Optional[str] = typer.Option(None, "--category")) -> None:
    """List supported sites."""
    from pivotscope.modules.username import load_sites

    sites = [s for s in load_sites(settings().sites_file, True) if not category or s.category == category]
    t = Table(box=box.SIMPLE, title=f"{len(sites)} sites")
    t.add_column("Site")
    t.add_column("Category")
    t.add_column("Check")
    t.add_column("URL", overflow="fold")
    for s in sites:
        t.add_row(s.name, s.category, s.check, s.url)
    out.print(t)


@sites_app.command("check")
def sites_check(
    limit: int = typer.Option(0, "--limit", help="Only test the first N sites."),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Write the full result as JSON."),
    fail_under: Optional[float] = typer.Option(None, "--fail-under", help="Exit 1 if fewer than this percentage of rules are healthy (or more than 25 points below the previous run)."),
    previous: Optional[Path] = typer.Option(None, "--previous", help="JSON from an earlier run, to detect rules that broke since then."),
) -> None:
    """Self-test every site rule: the claimed username must be found, and 3 random controls of different shapes must not."""
    import time as _time

    from pivotscope.modules.username import BLOCKED, ERROR, FOUND, NOT_FOUND, check_site, load_sites, random_controls

    sites = [s for s in load_sites(settings().sites_file, True) if s.claimed]
    sites = sites[:limit] if limit else sites
    s0 = settings().merged(cache=False)

    async def go() -> list[dict[str, Any]]:
        async with Net(s0) as net:

            async def one(site):  # type: ignore[no-untyped-def]
                a = await check_site(net, site, site.claimed, calibrate=False)
                controls = {}
                for c in random_controls(site.claimed):
                    controls[c] = (await check_site(net, site, c, calibrate=False))["status"]
                vals = [v for v in controls.values() if v != "invalid"] or ["invalid"]  # controls the site's format rejects say nothing
                if a["status"] == FOUND and all(v == NOT_FOUND for v in vals):
                    verdict = "healthy"
                elif a["status"] in (BLOCKED, ERROR) or any(v in (BLOCKED, ERROR) for v in vals):
                    verdict = "unreachable"  # blocked, rate limited or down: not proof the rule is broken
                else:
                    verdict = "broken"
                return {"site": site.name, "claimed": a["status"], "controls": controls, "verdict": verdict, "reliability": site.reliability}

            return list(await asyncio.gather(*(one(x) for x in sites)))

    res = asyncio.run(go())
    counts = {v: sum(1 for r in res if r["verdict"] == v) for v in ("healthy", "broken", "unreachable")}
    reachable = counts["healthy"] + counts["broken"]
    pct = round(100.0 * counts["healthy"] / reachable, 1) if reachable else 0.0
    prev_broken: set[str] = set()
    prev_pct = None
    if previous and previous.is_file():
        old = json.loads(previous.read_text("utf-8"))
        prev_broken = {r["site"] for r in old.get("sites", []) if r["verdict"] == "broken"}
        prev_pct = old.get("healthy_pct")
    newly_broken = sorted(r["site"] for r in res if r["verdict"] == "broken" and r["site"] not in prev_broken) if previous else []
    for r in res:
        if r["verdict"] != "healthy":
            out.print(f"[{'red' if r['verdict'] == 'broken' else 'yellow'}]{'✘' if r['verdict'] == 'broken' else '?'}[/] {r['site']}: {r['verdict']}, claimed={r['claimed']} controls={','.join(r['controls'].values())}")
    out.print(f"[bold]{counts['healthy']}/{reachable}[/] reachable site rules healthy ({pct}%) · {counts['broken']} broken · {counts['unreachable']} unreachable · {len(res)} tested")
    if newly_broken:
        out.print("[red]Newly broken since previous run:[/] " + ", ".join(newly_broken))
    if output:
        output.write_text(
            json.dumps({"checked_at": _time.strftime("%Y-%m-%dT%H:%M:%SZ", _time.gmtime()), "counts": counts, "healthy_pct": pct, "newly_broken": newly_broken, "sites": res}, indent=1),
            encoding="utf-8",
        )
    if fail_under is not None and (pct < fail_under or (prev_pct is not None and pct < prev_pct - 25)):
        raise typer.Exit(1)


@cache_app.command("clear")
def cache_clear() -> None:
    """Delete all cached responses."""
    from pivotscope.cache import Cache

    s = settings()
    out.print(f"cleared {Cache(s.cache_dir, s.cache_ttl, True).clear()} cached responses")


@app.command("init-config")
def init_config(path: Path = typer.Argument(Path("pivotscope.toml"))) -> None:
    """Write an example config file."""
    if path.exists():
        console.print(f"[yellow]{path} exists — not overwriting[/]")
        raise typer.Exit(1)
    path.write_text(EXAMPLE_CONFIG, encoding="utf-8")
    console.print(f"[green]✔[/] wrote {path}")


@app.command()
def about() -> None:
    """Credits, scope and responsible-use reminder."""
    banner()
    out.print(
        Panel.fit(
            f"[bold]PivotScope v{__version__}[/]\nCreated by [bold magenta]{__creator__}[/] — {__creator_url__}\n"
            "https://github.com/iliyaghobady403-ops/pivotscope · MIT License\n\n"
            "[dim]Passive, public-data reconnaissance only: no logins, no credential use, no breach data,\n"
            "no exploitation, no bypassing of CAPTCHAs/WAFs. Use lawfully and with authorization.[/]",
            title="about",
            border_style="cyan",
        )
    )


@app.command()
def web(
    port: int = typer.Option(8765, "--port", "-p", help="Port on localhost."),
    host: str = typer.Option("127.0.0.1", "--host", help="Bind address (keep 127.0.0.1 unless you know what you are doing)."),
    no_browser: bool = typer.Option(False, "--no-browser", help="Do not open the browser automatically."),
) -> None:
    """Open the simple local web UI: one search box, live progress, tabs, graph and exports."""
    from pivotscope.web import run

    run(settings(), host=host, port=port, open_browser=not no_browser)


def _event(kind: str, d: dict[str, Any]) -> None:
    if STATE.get("quiet"):
        return
    if kind == "start":
        console.print(f"  [cyan]▸[/] {d['module']:<9} {d['target']}" + (f" [dim](hop {d['depth']})[/]" if d.get("depth") else ""))
    elif kind == "error":
        console.print(f"  [red]✘ {d['module']} {d['target']}: {d['error']}[/]")
    elif kind == "pivot":
        console.print(f"  [magenta]⤳ pivot hop {d['level']}[/]: " + ", ".join(d["targets"][:8]) + (" …" if len(d["targets"]) > 8 else ""))


COMMANDS = {
    "username", "domain", "email", "ip", "phone", "exif", "scan", "report", "bot", "sites", "cache", "init-config", "about", "web",
}


def rewrite_argv(argv: list[str]) -> list[str]:
    """`pivotscope example.com` means `pivotscope scan example.com`: the first positional that is not a command becomes a scan seed."""
    takes_value = {"--config", "-c", "--proxy", "--timeout", "--rps"}
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in takes_value:
            i += 2
            continue
        if a in COMMANDS:
            return argv
        if a.startswith("-"):
            i += 1
            continue
        return argv[:i] + ["scan"] + argv[i:]
    return argv


def main() -> None:
    sys.argv[1:] = rewrite_argv(sys.argv[1:])
    if sys.platform == "win32":  # pragma: no cover
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())  # type: ignore[attr-defined]
    app()


if __name__ == "__main__":  # pragma: no cover
    main()
