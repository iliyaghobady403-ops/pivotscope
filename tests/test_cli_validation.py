from typer.testing import CliRunner

from pivotscope.cli import app

runner = CliRunner()


def test_ip_rejects_garbage():
    r = runner.invoke(app, ["-q", "ip", "not-an-ip"])
    assert r.exit_code == 2
    assert "not a valid IP address" in r.output


def test_domain_rejects_garbage():
    r = runner.invoke(app, ["-q", "domain", "bad_domain!!"])
    assert r.exit_code == 2
    assert "not a valid domain" in r.output
