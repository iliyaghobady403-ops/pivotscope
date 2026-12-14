import json

from pivotscope import CREDIT, __creator__, __creator_url__
from pivotscope.cache import Cache
from pivotscope.config import load_settings
from pivotscope.models import Investigation


def test_credit_constants():
    assert __creator__ == "@qyyur"
    assert __creator_url__ == "https://t.me/qyyur"
    assert "@qyyur" in CREDIT


def test_investigation_dedup_and_roundtrip():
    inv = Investigation(seeds=["x"])
    a = inv.add_entity("domain", "Example.com", source="t")
    b = inv.add_entity("domain", "example.com", source="t2", foo="bar")
    assert a == b == "domain:example.com"
    assert inv.entities[a].sources == ["t", "t2"]
    c = inv.add_entity("ip", "1.2.3.4")
    inv.link(a, c, "resolves to")
    inv.link(a, c, "resolves to")
    inv.link(a, a, "self")
    assert len(inv.edges) == 1
    inv.add_finding("m", a, "t", "bogus")
    assert inv.findings[0].severity == "info"
    d = json.loads(json.dumps(inv.to_dict()))
    assert d["tool"]["creator"] == "@qyyur"
    inv2 = Investigation.from_dict(d)
    assert set(inv2.entities) == set(inv.entities) and len(inv2.edges) == 1
    assert inv2.stats()["entity_types"] == {"domain": 1, "ip": 1}


def test_config_file_env_and_overrides(tmp_path, monkeypatch):
    cfg = tmp_path / "p.toml"
    cfg.write_text('[pivotscope]\ntimeout = 3\nproxy = "socks5://127.0.0.1:9050"\n[telegram]\nallowed_users = [1, 2]\nrate_per_minute = 2\n')
    s = load_settings(cfg)
    assert s.timeout == 3 and s.proxy.startswith("socks5") and s.telegram_allowed_users == [1, 2] and s.telegram_rate_per_minute == 2
    monkeypatch.setenv("PIVOTSCOPE_PER_HOST_RPS", "5.5")
    monkeypatch.setenv("TELEGRAM_ALLOWED_USERS", "7,8")
    s = load_settings(cfg, timeout=9)
    assert s.per_host_rps == 5.5 and s.timeout == 9 and s.telegram_allowed_users == [7, 8]


def test_cache_ttl(tmp_path):
    c = Cache(tmp_path, ttl=100)
    c.set("k", {"a": 1})
    assert c.get("k") == {"a": 1}
    c.ttl = -1
    assert c.get("k") is None
    assert c.clear() == 1
    off = Cache(tmp_path, enabled=False)
    off.set("k", 1)
    assert off.get("k") is None
