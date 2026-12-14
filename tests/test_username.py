import json
from importlib import resources

import httpx
import respx

from pivotscope.models import Investigation
from pivotscope.modules import username as U
from pivotscope.net import Response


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


def test_regex_invalid():
    s = site(regex="^[a-z]+$")
    assert s.valid("abc") and not s.valid("ab-1")


def test_sites_database_quality():
    raw = json.loads(resources.files("pivotscope.data").joinpath("sites.json").read_text("utf-8"))
    sites = {k: v for k, v in raw.items() if not k.startswith("$")}
    assert len(sites) >= 150
    for name, d in sites.items():
        assert "{}" in d["url"], name
        assert d["check"] in ("status", "message", "redirect"), name
        if d["check"] == "message":
            assert d["absent"] and all(d["absent"]), name
        assert d.get("claimed"), name
    assert "HudsonRock" not in sites  # no breach / infostealer databases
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
