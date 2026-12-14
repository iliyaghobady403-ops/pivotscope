import pytest

from pivotscope.config import Settings


@pytest.fixture(autouse=True)
def _isolate(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.chdir(tmp_path)
    for k in ("TELEGRAM_ALLOWED_USERS", "PIVOTSCOPE_PROXY", "PIVOTSCOPE_CONFIG"):
        monkeypatch.delenv(k, raising=False)


@pytest.fixture
def settings(tmp_path):
    return Settings(
        cache=False, cache_dir=str(tmp_path / "c"), per_host_rps=0, retries=1, timeout=5, dkim_selectors=["default", "google"], resolve_subdomains=0
    )
