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


async def test_redirects_are_followed_manually_and_limited(settings):
    with respx.mock:
        respx.get("https://a.test/").mock(return_value=httpx.Response(302, headers={"location": "https://b.test/x"}))
        respx.get("https://b.test/x").mock(return_value=httpx.Response(200, text="landed"))
        async with Net(settings) as net:
            r = await net.get("https://a.test/")
            assert r.status == 200 and r.text == "landed" and r.url == "https://b.test/x" and r.history == ["https://a.test/"]
            r2 = await net.get("https://a.test/", follow_redirects=False)
            assert r2.status == 302


async def test_redirect_hops_pass_rate_limiter(settings):
    seen = []
    with respx.mock:
        respx.get("https://a.test/").mock(return_value=httpx.Response(301, headers={"location": "/next"}))
        respx.get("https://a.test/next").mock(return_value=httpx.Response(302, headers={"location": "https://c.test/"}))
        respx.get("https://c.test/").mock(return_value=httpx.Response(200, text="ok"))
        async with Net(settings) as net:
            orig = net.limiter.wait

            async def spy(host):
                seen.append(host)
                await orig(host)

            net.limiter.wait = spy
            r = await net.get("https://a.test/")
    assert r.text == "ok" and seen == ["a.test", "a.test", "c.test"]


async def test_redirect_to_private_or_loop_is_refused(settings):
    with respx.mock:
        respx.get("https://pub.test/").mock(return_value=httpx.Response(302, headers={"location": "http://169.254.169.254/latest/meta-data/"}))
        meta = respx.get(url__startswith="http://169.254.169.254/").mock(return_value=httpx.Response(200, text="secret"))
        respx.get("https://loop.test/").mock(return_value=httpx.Response(302, headers={"location": "https://loop.test/"}))
        async with Net(settings) as net:
            r = await net.get("https://pub.test/")
            assert r.status == 302 and "private" in r.headers["x-pivotscope-redirect-blocked"] and meta.call_count == 0
            r2 = await net.get("https://loop.test/")
            assert "more than" in r2.headers["x-pivotscope-redirect-blocked"]


async def test_max_bytes_stops_streaming(settings):
    async def big():
        for _ in range(100):
            yield b"x" * 1000

    with respx.mock:
        respx.get("https://big.test/").mock(return_value=httpx.Response(200, content=big()))
        async with Net(settings) as net:
            r = await net.get("https://big.test/", max_bytes=2500)
    assert len(r.text) == 2500
