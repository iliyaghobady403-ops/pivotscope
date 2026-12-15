"""Settings: defaults < config file (TOML) < environment < CLI flags."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover
    import tomli as tomllib

from pivotscope import __version__

CONFIG_LOCATIONS = (
    Path("pivotscope.toml"),
    Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "pivotscope" / "config.toml",
)


def default_cache_dir() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "pivotscope"


@dataclass
class Settings:
    timeout: float = 15.0
    concurrency: int = 32
    per_host_rps: float = 2.0
    retries: int = 2
    max_redirects: int = 10
    proxy: str | None = None
    user_agent: str = f"Mozilla/5.0 (X11; Linux x86_64) PivotScope/{__version__} (+https://github.com/iliyaghobady403-ops/pivotscope)"
    browser_user_agent: str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
    cache: bool = True
    cache_ttl: int = 6 * 3600
    cache_dir: str = field(default_factory=lambda: str(default_cache_dir()))
    doh_url: str = "https://cloudflare-dns.com/dns-query"
    calibrate: bool = True
    include_nsfw: bool = False
    sites_file: str | None = None
    dkim_selectors: list[str] = field(
        default_factory=lambda: [
            "default",
            "google",
            "selector1",
            "selector2",
            "k1",
            "k2",
            "k3",
            "mail",
            "dkim",
            "s1",
            "s2",
            "smtp",
            "mandrill",
            "mailjet",
            "zoho",
            "protonmail",
            "protonmail2",
            "protonmail3",
            "fm1",
            "fm2",
            "fm3",
            "everlytic",
            "mxvault",
            "sig1",
            "amazonses",
            "sendgrid",
            "pm",
            "mailo",
            "key1",
            "key2",
        ]
    )
    max_subdomains: int = 500
    source_timeout: float = 30.0
    passive_sources: bool = True
    api_keys_file: str | None = None
    resolve_subdomains: int = 40
    # telegram bot
    telegram_allowed_users: list[int] = field(default_factory=list)
    telegram_rate_per_minute: int = 6

    def merged(self, **overrides: Any) -> Settings:
        data = {f.name: getattr(self, f.name) for f in fields(self)}
        for k, v in overrides.items():
            if v is not None and k in data:
                data[k] = v
        return Settings(**data)


def _coerce(name: str, value: str) -> Any:
    target = {f.name: f for f in fields(Settings)}[name]
    t = str(target.type)
    if "bool" in t:
        return value.strip().lower() in ("1", "true", "yes", "on")
    if "list[int]" in t:
        return [int(x) for x in value.replace(";", ",").split(",") if x.strip()]
    if "list[str]" in t:
        return [x.strip() for x in value.split(",") if x.strip()]
    if "float" in t:
        return float(value)
    if "int" in t:
        return int(value)
    return value


def load_settings(path: str | Path | None = None, **overrides: Any) -> Settings:
    data: dict[str, Any] = {}
    candidates = [Path(path)] if path else [p for p in CONFIG_LOCATIONS]
    if os.environ.get("PIVOTSCOPE_CONFIG") and not path:
        candidates.insert(0, Path(os.environ["PIVOTSCOPE_CONFIG"]))
    for p in candidates:
        if p.is_file():
            with open(p, "rb") as fh:
                raw = tomllib.load(fh)
            data.update(raw.get("pivotscope", raw))
            tg = raw.get("telegram", {})
            if "allowed_users" in tg:
                data["telegram_allowed_users"] = tg["allowed_users"]
            if "rate_per_minute" in tg:
                data["telegram_rate_per_minute"] = tg["rate_per_minute"]
            break
        elif path:
            raise FileNotFoundError(f"config file not found: {p}")
    names = {f.name for f in fields(Settings)}
    for k, v in os.environ.items():
        if k.startswith("PIVOTSCOPE_") and k != "PIVOTSCOPE_CONFIG":
            name = k[len("PIVOTSCOPE_") :].lower()
            if name in names:
                data[name] = _coerce(name, v)
    if os.environ.get("TELEGRAM_ALLOWED_USERS"):
        data["telegram_allowed_users"] = _coerce("telegram_allowed_users", os.environ["TELEGRAM_ALLOWED_USERS"])
    clean = {k: v for k, v in data.items() if k in names}
    return Settings(**clean).merged(**overrides)


EXAMPLE_CONFIG = """# pivotscope.toml — every key is optional
[pivotscope]
timeout = 15            # seconds per request
concurrency = 32        # parallel requests overall
per_host_rps = 2.0      # politeness: max requests/second to any single host
retries = 2
# proxy = "socks5://127.0.0.1:9050"   # http://, https:// or socks5:// (DNS goes over DoH through it)
cache = true
cache_ttl = 21600       # seconds
calibrate = true        # false-positive calibration for username checks
include_nsfw = false
# sites_file = "my_sites.json"        # extra / override site definitions

[telegram]
allowed_users = []      # Telegram numeric user IDs; empty = anyone
rate_per_minute = 6
"""
