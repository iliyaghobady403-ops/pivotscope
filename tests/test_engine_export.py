import json

import pytest

from pivotscope import engine
from pivotscope.export import to_csv, to_graphml, write
from pivotscope.models import Investigation
from pivotscope.report import render_html


def test_detect(tmp_path):
    assert engine.detect("8.8.8.8") == "ip"
    assert engine.detect("2001:db8::1") == "ip"
    assert engine.detect("a@b.com") == "email"
    assert engine.detect("+98 912 123 4567") == "phone"
    assert engine.detect("https://example.com/x") == "domain"
    assert engine.detect("example.co.uk") == "domain"
    assert engine.detect("@john_doe") == "username"
    img = tmp_path / "a.jpg"
    img.write_bytes(b"x")
    assert engine.detect(str(img)) == "exif"
    with pytest.raises(ValueError):
        engine.detect("not valid !!")


async def test_scan_pivots(monkeypatch, settings):
    calls = []

    class FakeDomain:
        @staticmethod
        async def run(target, inv, net, s, depth=0, **kw):
            calls.append(("domain", target, depth))
            d = inv.add_entity("domain", target, depth=depth)
            inv.link(d, inv.add_entity("ip", "1.1.1.1", depth=depth + 1), "resolves to")
            return {}

    class FakeIP:
        @staticmethod
        async def run(target, inv, net, s, depth=0, **kw):
            calls.append(("ip", target, depth))
            return {}

    monkeypatch.setitem(engine.REGISTRY, "domain", FakeDomain)
    monkeypatch.setitem(engine.REGISTRY, "ip", FakeIP)
    await engine.Engine(settings).scan(["example.com"], depth=1)
    assert calls == [("domain", "example.com", 0), ("ip", "1.1.1.1", 1)]
    inv0 = await engine.Engine(settings).scan(["example.org"], depth=0)
    assert inv0.finished and len(calls) == 3


def sample():
    inv = Investigation(seeds=["evil</script><script>alert(1)</script>"])
    a = inv.add_entity("username", "x</script>")
    b = inv.add_entity("account", "https://site.test/x")
    inv.link(a, b, "has account")
    inv.add_finding("username", a, "<img src=x onerror=alert(1)>", "high")
    return inv


def test_html_report_is_safe_and_credited():
    html = render_html(sample())
    assert "@qyyur" in html and "https://t.me/qyyur" in html
    data = html.split('id="data">', 1)[1].split("</script>", 1)[0]
    assert "</script>" not in data.lower()
    assert json.loads(data)["tool"]["creator"] == "@qyyur"
    assert "<img src=x onerror" not in html.split("<script")[0]


def test_csv_graphml_and_write(tmp_path):
    inv = sample()
    assert "finding" in to_csv(inv) and "edge" in to_csv(inv)
    gm = to_graphml(inv)
    assert gm.count("<node ") == 2 and "has account" in gm
    for ext in ("html", "json", "csv", "graphml"):
        assert write(inv, tmp_path / f"r.{ext}").stat().st_size > 100
    with pytest.raises(ValueError):
        write(inv, tmp_path / "r.txt")
