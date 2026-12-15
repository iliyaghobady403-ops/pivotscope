import json
from importlib import resources

import httpx
import respx

from pivotscope.models import Investigation
from pivotscope.modules import username as U
from pivotscope.net import Net, Response


def site(**kw):
    base = dict(name="T", url="https://t.test/{}", main="https://t.test", check="status")
    base.update(kw)
    return U.Site(**base)


def resp(status=200, text="", history=None):
    return Response(status=status, url="https://t.test/x", headers={}, text=text, history=history or [])


def test_classify_rules():
    assert U.classify(site(), resp(200), "a") == U.FOUND
    assert U.classify(site(), resp(404), "a") == U.NOT_FOUND
    assert U.classify(site(), resp(429), "a") == U.BLOCKED
    assert U.classify(site(), resp(200, "<title>Just a moment...</title> challenge-platform"), "a") == U.BLOCKED
    m = site(check="message", absent=["User not found"])
    assert U.classify(m, resp(200, "hello"), "a") == U.FOUND
    assert U.classify(m, resp(200, "oops User not found"), "a") == U.NOT_FOUND
    r = site(check="redirect")
    assert U.classify(r, resp(200), "a") == U.FOUND
    assert U.classify(r, resp(302), "a") == U.NOT_FOUND


def test_classify_present_and_found_code():
    tg = site(check="message", present=["tgme_page_title"])
    assert U.classify(tg, resp(200, '<div class="tgme_page_title">Pavel</div>'), "durov") == U.FOUND
    assert U.classify(tg, resp(200, "<title>Telegram: Contact @x</title>"), "x") == U.NOT_FOUND
    w = site(check="message", present=["profile-header"], found_code=200)
    assert U.classify(w, resp(200, "profile-header"), "a") == U.FOUND
    assert U.classify(w, resp(404, "profile-header"), "a") == U.NOT_FOUND
    rb = site(check="message", absent=["request-error"])
    r404 = Response(status=200, url="https://t.test/request-error?code=404", headers={}, text="x")
    assert U.classify(rb, r404, "a") == U.NOT_FOUND
    # a normal page that merely loads Cloudflare's bot-management script is not "blocked"
    assert U.classify(site(), resp(200, '<script src="/cdn-cgi/challenge-platform/x.js"></script>'), "a") == U.FOUND


def test_regex_invalid():
    s = site(regex="^[a-z]+$")
    assert s.valid("abc") and not s.valid("ab-1")


def test_sites_database_quality():
    raw = json.loads(resources.files("pivotscope.data").joinpath("sites.json").read_text("utf-8"))
    sites = {k: v for k, v in raw.items() if not k.startswith("$")}
    assert len(sites) >= 450
    for name, d in sites.items():
        assert "{}" in d["url"], name
        assert d["check"] in ("status", "message", "redirect"), name
        if d["check"] == "message":
            assert d.get("absent") or d.get("present"), name
        assert d.get("claimed"), name
        assert d.get("reliability", "verified") in ("verified", "limited"), name
        assert not any(b in (name + d["url"]).lower() for b in ("hudson", "leak", "breach", "dehash", "stealer")), name
    for must in ("Telegram", "Instagram", "X (Twitter)", "YouTube", "Reddit", "GitHub", "Aparat", "Eitaa", "Virgool"):
        assert must in sites, must
    assert len(U.load_sites()) == len([1 for d in sites.values() if not d.get("nsfw")])


async def test_calibration_marks_soft_404_unreliable(settings):
    from pivotscope.net import Net

    s = site(url="https://soft.test/{}")
    with respx.mock:
        respx.get(url__startswith="https://soft.test/").mock(return_value=httpx.Response(200, text="profile"))
        async with Net(settings) as net:
            r = await U.check_site(net, s, "alice", calibrate=True)
    assert r["status"] == U.UNRELIABLE


async def test_run_builds_graph(settings):
    from pivotscope.net import Net

    good = site(name="Good", url="https://good.test/{}")
    bad = site(name="Bad", url="https://bad.test/{}")
    inv = Investigation()
    with respx.mock:
        respx.get("https://good.test/alice").mock(return_value=httpx.Response(200))
        respx.get(url__startswith="https://good.test/zq").mock(return_value=httpx.Response(404))
        respx.get(url__startswith="https://bad.test/").mock(return_value=httpx.Response(404))
        async with Net(settings) as net:
            res = await U.run("@alice", inv, net, settings, sites=[good, bad])
    assert res["summary"]["found"] == 1 and res["summary"]["not_found"] == 1
    assert "account:https://good.test/alice" in inv.entities
    assert inv.edges[0].source == "username:alice"


def test_random_controls_have_different_shapes():
    c = U.random_controls("someone")
    assert len(c) == 3 and len({len(x) for x in c}) == 3
    assert any("." in x for x in c) and any(ch.isdigit() for ch in c[0])


async def _check(settings, control_status):
    """control_status: callable(url) -> http status for control requests."""
    s = site(url="https://t.test/{}")

    def handler(request):
        u = request.url.path.strip("/")
        return httpx.Response(200 if u == "alice" else control_status(u))

    with respx.mock:
        respx.get(url__startswith="https://t.test/").mock(side_effect=handler)
        async with Net(settings) as net:
            return await U.check_site(net, s, "alice")


async def test_confidence_high_when_all_controls_absent(settings):
    r = await _check(settings, lambda u: 404)
    assert r["status"] == "found" and r["confidence"] == "high" and len(r["controls"]) == 3


async def test_one_control_found_makes_hit_unreliable(settings):
    calls = {"n": 0}

    def cs(u):
        calls["n"] += 1
        return 200 if calls["n"] == 2 else 404

    r = await _check(settings, cs)
    assert r["status"] == "unreliable" and "1 of 3" in r["reason"]


async def test_blocked_controls_lower_confidence(settings):
    r = await _check(settings, lambda u: 429)
    assert r["status"] == "found" and r["confidence"] == "low"
