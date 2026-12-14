import time

import httpx
import respx

from pivotscope.config import Settings
from pivotscope.net import HostRateLimiter, Net

from .helpers import doh


async def test_get_caches_and_retries(tmp_path):
    s = Settings(cache=True, cache_dir=str(tmp_path), per_host_rps=0, retries=2)
    with respx.mock:
        route = respx.get("https://x.test/a").mock(side_effect=[httpx.Response(503), httpx.Response(200, text="ok")])
        async with Net(s) as net:
            r = await net.get("https://x.test/a")
            assert r.status == 200 and r.text == "ok" and not r.cached
            r2 = await net.get("https://x.test/a")
            assert r2.cached and r2.text == "ok"
        assert route.call_count == 2


async def test_rate_limiter_spacing():
    lim = HostRateLimiter(20)  # 50 ms
    t0 = time.monotonic()
    for _ in range(4):
        await lim.wait("h")
    assert time.monotonic() - t0 >= 0.11  # coarse timers on Windows


async def test_doh_parsing(settings):
    recs = {("ex.test", "TXT"): ['"v=spf1 " "-all"'], ("ex.test", "NS"): ["ns1.ex.test."]}
    with respx.mock:
        respx.get(url__startswith=settings.doh_url).mock(side_effect=doh(recs))
        async with Net(settings) as net:
            assert await net.dns("ex.test", "TXT") == ["v=spf1 -all"]
            assert await net.dns("ex.test", "NS") == ["ns1.ex.test"]
            assert await net.dns("ex.test", "A") == []


async def test_proxy_never_leaks_dns(settings):
    s = settings.merged(proxy="http://127.0.0.1:9")
    with respx.mock:
        respx.get(url__startswith=s.doh_url).mock(side_effect=httpx.ConnectError("down"))
        async with Net(s) as net:
            assert await net.dns("example.com", "A") == []
