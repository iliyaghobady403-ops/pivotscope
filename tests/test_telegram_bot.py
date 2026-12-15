import pytest

tg = pytest.importorskip("telegram")

from pivotscope.modules.phone import parse  # noqa: E402
from pivotscope.telegram_bot import ABOUT_TEXT, START_TEXT, RateLimiter, build_application, clip, fmt_domain, fmt_phone, fmt_username, is_allowed  # noqa: E402


def test_rate_limiter():
    rl = RateLimiter(2, window=60)
    assert rl.check(1, now=0) == 0
    assert rl.check(1, now=1) == 0
    assert rl.check(1, now=2) > 0
    assert rl.check(2, now=2) == 0  # per-user
    assert rl.check(1, now=61) == 0  # window slides


def test_whitelist():
    assert is_allowed(5, [])
    assert is_allowed(5, [5, 6]) and not is_allowed(7, [5, 6]) and not is_allowed(None, [])


def test_credit_in_start_and_about():
    for t in (START_TEXT, ABOUT_TEXT):
        assert "{creator}" in t and "{url}" in t
    s = START_TEXT.format(v="1", url="https://t.me/qyyur", creator="@qyyur")
    assert "@qyyur" in s
    a = ABOUT_TEXT.format(v="1", url="https://t.me/qyyur", creator="@qyyur", repo="r")
    assert "breach" in a and "phone" in a


def test_formatters_escape_and_clip():
    u = fmt_username(
        {
            "username": "<b>x",
            "summary": {"found": 1, "checked": 2, "unreliable": 0, "blocked": 0},
            "results": [{"site": "S<", "url": "https://s.test/x", "status": "found"}],
        }
    )
    assert "&lt;b&gt;x" in u and "S&lt;" in u
    assert "offline" in fmt_phone(parse("+14155552671")).lower()
    assert len(clip("a\n" * 5000)) <= 3900
    d = fmt_domain(
        {
            "domain": "ex.test",
            "dns": {"A": ["1.1.1.1"]},
            "registration": {},
            "http": {"error": "x"},
            "certificate_transparency": {"subdomains": ["a.ex.test"]},
            "email_security": {"grade": "B", "spf": {"grade": "A"}, "dmarc": {"grade": "B"}, "dkim_selectors": []},
        }
    )
    assert "a.ex.test" in d and "grade" in d


def test_build_application_registers_handlers(settings):
    app = build_application("123456:TEST-token", settings)
    cmds = {c for h in app.handlers[0] for c in getattr(h, "commands", [])}
    assert {"start", "about", "username", "domain", "email", "ip", "phone"} <= cmds
    assert not any("lookup" in c or "tg" == c for c in cmds)


def test_safe_upload_name():
    from pathlib import Path

    from pivotscope.telegram_bot import safe_upload_name

    for evil in ("../../etc/passwd", "..", "/abs/path.jpg", "a/b\\c.jpg", "\u0000x.png"):
        name = safe_upload_name(evil)
        assert "/" not in name and "\\" not in name and not name.startswith(".")
        assert (Path("/tmp/x") / name).resolve().parent == Path("/tmp/x").resolve()
    assert safe_upload_name(None) == "image.jpg" and safe_upload_name("..") == "image.jpg"
    assert safe_upload_name("photo.jpg") == "photo.jpg"
