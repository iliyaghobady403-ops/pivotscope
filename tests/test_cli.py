import json

from PIL import Image
from typer.testing import CliRunner

from pivotscope import __version__
from pivotscope.cli import app

runner = CliRunner()


def test_version_has_credit():
    r = runner.invoke(app, ["--version"])
    assert r.exit_code == 0 and "@qyyur" in r.output and "t.me/qyyur" in r.output and __version__ in r.output


def test_about_and_help():
    r = runner.invoke(app, ["about"])
    assert r.exit_code == 0 and "@qyyur" in r.output
    r = runner.invoke(app, ["--help"])
    assert r.exit_code == 0 and "scan" in r.output


def test_phone_json(tmp_path):
    r = runner.invoke(app, ["-q", "phone", "+14155552671", "--json"])
    assert r.exit_code == 0, r.output
    d = json.loads(r.stdout)
    assert d["results"]["phone"]["+14155552671"]["region"] == "US"


def test_exif_report(tmp_path):
    p = tmp_path / "a.png"
    Image.new("RGB", (4, 4)).save(p)
    out = tmp_path / "r.html"
    r = runner.invoke(app, ["-q", "exif", str(p), "-o", str(out)])
    assert r.exit_code == 0, r.output
    assert "@qyyur" in out.read_text()
    r = runner.invoke(app, ["report", str(tmp_path / "missing.json"), "-o", "x.html"])
    assert r.exit_code != 0


def test_report_rerender(tmp_path):
    p = tmp_path / "a.png"
    Image.new("RGB", (4, 4)).save(p)
    js = tmp_path / "r.json"
    runner.invoke(app, ["-q", "exif", str(p), "-o", str(js)])
    r = runner.invoke(app, ["report", str(js), "-o", str(tmp_path / "r.graphml")])
    assert r.exit_code == 0 and (tmp_path / "r.graphml").exists()


def test_init_config_and_sites_list(tmp_path):
    r = runner.invoke(app, ["init-config", str(tmp_path / "c.toml")])
    assert r.exit_code == 0 and "[telegram]" in (tmp_path / "c.toml").read_text()
    r = runner.invoke(app, ["sites", "list", "--category", "dev"])
    assert r.exit_code == 0 and "GitHub" in r.output


def test_bot_requires_token(monkeypatch):
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    r = runner.invoke(app, ["-q", "bot"])
    assert r.exit_code == 2


def test_scan_rejects_garbage():
    r = runner.invoke(app, ["-q", "scan", "!!nope!!"])
    assert r.exit_code == 2
