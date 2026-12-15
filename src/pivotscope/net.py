"""Polite async HTTP client: per-host rate limiting, retries, proxy, caching and DNS-over-HTTPS."""

from __future__ import annotations

import asyncio
import random
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

from pivotscope.cache import Cache
from pivotscope.config import Settings

RETRY_STATUS = {429, 500, 502, 503, 504}


@dataclass
class Response:
    status: int
    url: str
    headers: dict[str, str]
    text: str
    elapsed: float = 0.0
    cached: bool = False
    history: list[str] = field(default_factory=list)
    raw: bytes = b""

    def json(self) -> Any:
        import json

        return json.loads(self.text)


BLOCKED_HOSTS = {"localhost", "metadata.google.internal", "metadata"}


def redirect_block_reason(frm: str, to: str) -> str | None:
    """Refuse redirects to non-http schemes or to private/loopback/link-local addresses (SSRF guard),
    unless the request already started on a private address."""
    import ipaddress

    u = urlsplit(to)
    if u.scheme not in ("http", "https"):
        return f"redirect to unsupported scheme {u.scheme or '?'}"
    host = (u.hostname or "").lower().rstrip(".")
    if not host:
        return "redirect without host"

    def private(h: str) -> bool:
        if h in BLOCKED_HOSTS or h.endswith((".localhost", ".local", ".internal")):
            return True
        try:
            a = ipaddress.ip_address(h)
        except ValueError:
            return False
        return not a.is_global

    src = (urlsplit(frm).hostname or "").lower()
    if private(host) and not private(src):
        return f"redirect to private/local address {host} refused"
    return None


class HostRateLimiter:
    """Spaces requests to the same host at least 1/rps seconds apart."""

    def __init__(self, rps: float) -> None:
        self.interval = 1.0 / rps if rps > 0 else 0.0
        self._next: dict[str, float] = {}
        self._lock = asyncio.Lock()

    async def wait(self, host: str) -> None:
        if not self.interval:
            return
        async with self._lock:
            now = time.monotonic()
            slot = max(now, self._next.get(host, 0.0))
            self._next[host] = slot + self.interval
        delay = slot - now
        if delay > 0:
            await asyncio.sleep(delay)


class Net:
    def __init__(self, settings: Settings, cache: Cache | None = None) -> None:
        self.s = settings
        self.cache = cache or Cache(settings.cache_dir, settings.cache_ttl, settings.cache)
        self.limiter = HostRateLimiter(settings.per_host_rps)
        self.sem = asyncio.Semaphore(max(1, settings.concurrency))
        self.client = httpx.AsyncClient(
            proxy=settings.proxy or None,
            timeout=httpx.Timeout(settings.timeout),
            follow_redirects=True,
            headers={"User-Agent": settings.user_agent, "Accept-Language": "en-US,en;q=0.8"},
            limits=httpx.Limits(max_connections=max(4, settings.concurrency), max_keepalive_connections=20),
        )
        self.requests_made = 0

    async def __aenter__(self) -> Net:
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self.client.aclose()

    async def _hop(self, url: str, hdrs: dict[str, str], max_bytes: int) -> tuple[int, dict[str, str], bytes, str | None]:
        """One request, never following redirects itself, body streamed and cut at max_bytes."""
        async with self.client.stream("GET", url, headers=hdrs, follow_redirects=False) as r:
            self.requests_made += 1
            status = r.status_code
            headers = {k.lower(): v for k, v in r.headers.items()}
            if status in RETRY_STATUS or (r.is_redirect and "location" in headers):
                return status, headers, b"", r.encoding
            chunks: list[bytes] = []
            size = 0
            async for chunk in r.aiter_bytes():
                chunks.append(chunk)
                size += len(chunk)
                if size >= max_bytes:
                    break
            return status, headers, b"".join(chunks)[:max_bytes], r.encoding

    async def get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        use_cache: bool = True,
        browser: bool = False,
        max_bytes: int = 2_000_000,
        follow_redirects: bool = True,
    ) -> Response:
        hdrs = dict(headers or {})
        if browser:
            hdrs.setdefault("User-Agent", self.s.browser_user_agent)
            hdrs.setdefault("Accept", "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8")
        key = Cache.key("GET", url, sorted(hdrs.items()), follow_redirects)
        if use_cache:
            hit = self.cache.get(key)
            if hit:
                return Response(**{**hit, "cached": True})
        t0 = time.monotonic()
        current = url
        history: list[str] = []
        blocked: str | None = None
        while True:
            host = urlsplit(current).hostname or ""
            last_exc: Exception | None = None
            got = None
            for attempt in range(self.s.retries + 1):
                await self.limiter.wait(host)  # every redirect hop is rate limited on its own host
                async with self.sem:
                    try:
                        got = await self._hop(current, hdrs, max_bytes)
                    except (httpx.TransportError, httpx.TimeoutException, httpx.StreamError) as e:
                        last_exc = e
                        got = None
                if got is None:
                    await asyncio.sleep(0.5 * (2**attempt) + random.random() * 0.3)
                    continue
                if got[0] in RETRY_STATUS and attempt < self.s.retries:
                    ra = got[1].get("retry-after", "")
                    await asyncio.sleep(min(float(ra), 10.0) if ra.isdigit() else 0.8 * (2**attempt))
                    continue
                break
            if got is None:
                raise ConnectionError(f"{type(last_exc).__name__ if last_exc else 'HTTP'} error for {current}: {last_exc}")
            status, rh, raw, enc = got
            if follow_redirects and status in (301, 302, 303, 307, 308) and rh.get("location"):
                nxt = str(httpx.URL(current).join(rh["location"]))
                reason = redirect_block_reason(current, nxt)
                if len(history) >= self.s.max_redirects:
                    reason = reason or f"more than {self.s.max_redirects} redirects"
                if reason:
                    blocked = reason
                    break
                history.append(current)
                current = nxt
                continue
            break
        body = raw.decode(enc or "utf-8", errors="replace")
        resp = Response(
            status=status,
            url=current,
            headers=rh,
            text=body,
            elapsed=round(time.monotonic() - t0, 3),
            history=history,
            raw=raw,
        )
        if blocked:
            resp.headers = {**rh, "x-pivotscope-redirect-blocked": blocked}
        if use_cache and status < 500 and status != 429:
            self.cache.set(key, {k: getattr(resp, k) for k in ("status", "url", "headers", "text", "elapsed", "history")})
        return resp

    async def get_json(self, url: str, **kw: Any) -> Any:
        r = await self.get(url, headers={"Accept": "application/json", **kw.pop("headers", {})}, **kw)
        if r.status >= 400:
            raise ConnectionError(f"HTTP {r.status} from {url}")
        return r.json()

    # -- DNS over HTTPS ------------------------------------------------------
    async def dns(self, name: str, rdtype: str) -> list[str]:
        """Resolve via DoH (goes through the proxy -> no DNS leaks); fall back to the system resolver."""
        try:
            data = await self.get_json(f"{self.s.doh_url}?name={name}&type={rdtype}", headers={"Accept": "application/dns-json"})
            if data.get("Status") not in (0, 3):
                raise ConnectionError(f"DoH status {data.get('Status')}")
            want = DNS_TYPES.get(rdtype.upper())
            return [_clean_rr(rdtype, a["data"]) for a in data.get("Answer", []) or [] if a.get("type") == want]
        except Exception:
            if self.s.proxy:
                return []  # never leak DNS outside the proxy
            return await _system_dns(name, rdtype)


DNS_TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33, "CAA": 257}


def _clean_rr(rdtype: str, data: str) -> str:
    data = data.strip()
    if rdtype.upper() == "TXT":
        parts = [p for p in data.split('" "')]
        return "".join(parts).strip('"')
    return data.rstrip(".") if rdtype.upper() in ("NS", "CNAME", "PTR") else data


async def _system_dns(name: str, rdtype: str) -> list[str]:
    try:
        import dns.asyncresolver

        ans = await dns.asyncresolver.resolve(name, rdtype, lifetime=8)
        out = []
        for r in ans:
            t = r.to_text()
            out.append(_clean_rr(rdtype, t))
        return out
    except Exception:
        return []
