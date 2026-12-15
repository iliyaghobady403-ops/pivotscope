import json
import threading
import time
import urllib.error
import urllib.request

from pivotscope.cli import rewrite_argv
from pivotscope.web import serve


def test_rewrite_argv_bare_target():
    assert rewrite_argv(["example.com"]) == ["scan", "example.com"]
    assert rewrite_argv(["-q", "jane.doe"]) == ["-q", "scan", "jane.doe"]
    assert rewrite_argv(["--proxy", "socks5://x", "example.com"]) == ["--proxy", "socks5://x", "scan", "example.com"]
    assert rewrite_argv(["domain", "example.com"]) == ["domain", "example.com"]
    assert rewrite_argv(["--help"]) == ["--help"]
    assert rewrite_argv([]) == []


def get(url):
    with urllib.request.urlopen(url, timeout=10) as r:
        return r.status, r.read().decode(), r.headers


def post(url, data, ctype="application/json"):
    req = urllib.request.Request(url, data=data, method="POST", headers={"Content-Type": ctype})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def test_web_ui_endpoints(settings):
    httpd = serve(settings, port=0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        st, html, _ = get(base + "/")
        assert st == 200 and "PivotScope" in html and "@qyyur" in html and "{{VERSION}}" not in html
        assert json.loads(get(base + "/api/detect?target=jane%40ex.test")[1])["kind"] == "email"
        assert json.loads(get(base + "/api/detect?target=8.8.8.8")[1])["kind"] == "ip"
        assert json.loads(get(base + "/api/detect?target=ex.test")[1])["kind"] == "domain"
        assert post(base + "/api/scan", b'{"target": ""}')[0] == 400
        st, d = post(base + "/api/scan", json.dumps({"target": "+14155552671", "depth": 0}).encode())
        assert st == 200 and d["kind"] == "phone"
        for _ in range(50):
            job = json.loads(get(base + f"/api/jobs/{d['id']}")[1])
            if job["state"] != "running":
                break
            time.sleep(0.1)
        assert job["state"] == "done" and job["result"]["results"]["phone"]
        assert any(e["kind"] == "done" for e in job["events"])
        for fmt in ("json", "csv", "graphml", "html"):
            st, body, hdr = get(base + f"/api/jobs/{d['id']}/export.{fmt}")
            assert st == 200 and "attachment" in hdr["Content-Disposition"] and body
        assert "PivotScope" in get(base + f"/api/jobs/{d['id']}/graph")[1]
        assert post(base + "/api/upload?name=x.exe", b"123")[0] == 400
        st, up = post(base + "/api/upload?name=photo.png", b"\x89PNG")
        assert st == 200 and up["path"].endswith(".png")
    finally:
        httpd.shutdown()
