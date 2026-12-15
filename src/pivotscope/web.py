"""Local web UI: `pivotscope web`. Standard library only, bound to 127.0.0.1."""

from __future__ import annotations

import asyncio
import json
import threading
import time
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from pivotscope import __version__
from pivotscope.config import Settings
from pivotscope.engine import Engine, detect
from pivotscope.export import to_csv, to_graphml, to_json
from pivotscope.net import Net
from pivotscope.report import render_html

JOBS: dict[str, dict[str, Any]] = {}
UPLOADS = Path.home() / ".cache" / "pivotscope" / "uploads"
MAX_BODY = 30_000_000
MAX_UPLOAD = 20_000_000
MAX_TARGET = 512
IMAGE_MAGIC = {
    b"\xff\xd8\xff": "jpeg",
    b"\x89PNG\r\n\x1a\n": "png",
    b"II*\x00": "tiff",
    b"MM\x00*": "tiff",
}
LOOPBACK = {"127.0.0.1", "localhost", "::1", "[::1]"}


def sniff_image(data: bytes) -> str | None:
    for magic, kind in IMAGE_MAGIC.items():
        if data.startswith(magic):
            return kind
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    if data[4:8] == b"ftyp" and data[8:12] in (b"heic", b"heix", b"hevc", b"mif1", b"msf1"):
        return "heic"
    return None


def _job_view(job: dict[str, Any]) -> dict[str, Any]:
    out = {k: job[k] for k in ("id", "target", "kind", "depth", "max_pivots", "state", "events", "started")}
    out["elapsed"] = round((job.get("finished") or time.time()) - job["started"], 1)
    if job.get("error"):
        out["error"] = job["error"]
    inv = job.get("inv")
    if inv is not None and job["state"] == "done":
        out["result"] = inv.to_dict()
    return out


async def _run_job(job: dict[str, Any], settings: Settings) -> None:
    def on_event(kind: str, d: dict[str, Any]) -> None:
        job["events"].append({"kind": kind, **{k: v for k, v in d.items() if k != "targets"}, **({"targets": d["targets"]} if "targets" in d else {})})

    try:
        async with Net(settings) as net:
            eng = Engine(settings, net, on_event=on_event)
            job["inv"] = await eng.scan([job["target"]], depth=job["depth"], max_pivots=job.get("max_pivots", 25))
        job["state"] = "done"
    except Exception as e:  # noqa: BLE001
        job["state"] = "error"
        job["error"] = f"{type(e).__name__}: {e}"
    job["finished"] = time.time()


def _start_job(target: str, depth: int, settings: Settings, max_pivots: int = 25) -> dict[str, Any]:
    kind = detect(target)
    job = {"id": uuid.uuid4().hex[:12], "target": target, "kind": kind, "depth": depth, "max_pivots": max_pivots, "state": "running", "events": [], "started": time.time()}
    JOBS[job["id"]] = job
    for old in sorted(JOBS.values(), key=lambda j: j["started"])[:-20]:
        JOBS.pop(old["id"], None)
    threading.Thread(target=lambda: asyncio.run(_run_job(job, settings)), daemon=True).start()
    return job


EXPORTS = {
    "json": (to_json, "application/json", "json"),
    "csv": (to_csv, "text/csv", "csv"),
    "graphml": (to_graphml, "application/graphml+xml", "graphml"),
    "html": (render_html, "text/html; charset=utf-8", "html"),
}


def make_handler(settings: Settings) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = f"PivotScope/{__version__}"

        def log_message(self, fmt: str, *args: Any) -> None:  # quiet
            pass

        def _send(self, status: int, body: bytes | str, ctype: str = "application/json", extra: dict[str, str] | None = None) -> None:
            data = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            if ctype.startswith("text/html"):
                self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; frame-src 'self'; frame-ancestors 'self'")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _json(self, status: int, obj: Any) -> None:
            self._send(status, json.dumps(obj, ensure_ascii=False, default=str))

        def _local_only(self) -> bool:
            """Block DNS-rebinding and cross-site requests: the Host must be loopback (or the configured bind address)
            and a browser Origin, when sent, must be this same server."""
            host = (self.headers.get("Host") or "").strip().lower()
            hostname = host.rsplit(":", 1)[0] if not host.endswith("]") else host
            allowed = LOOPBACK | {self.server.server_address[0].lower()}
            if hostname not in allowed:
                self._json(403, {"error": "forbidden host"})
                return False
            origin = self.headers.get("Origin")
            if origin and urlsplit(origin).netloc.lower() != host:
                self._json(403, {"error": "cross-origin request refused"})
                return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            if not self._local_only():
                return
            url = urlsplit(self.path)
            parts = [p for p in url.path.split("/") if p]
            if url.path in ("/", "/index.html"):
                html = resources.files("pivotscope.data").joinpath("web.html").read_text("utf-8")
                return self._send(200, html.replace("{{VERSION}}", __version__), "text/html; charset=utf-8")
            if parts == ["api", "detect"]:
                target = (parse_qs(url.query).get("target") or [""])[0].strip()
                try:
                    return self._json(200, {"kind": detect(target) if target else None})
                except ValueError:
                    return self._json(200, {"kind": None})
            if len(parts) == 3 and parts[:2] == ["api", "jobs"]:
                job = JOBS.get(parts[2])
                return self._json(200, _job_view(job)) if job else self._json(404, {"error": "unknown job"})
            if len(parts) == 4 and parts[:2] == ["api", "jobs"] and parts[3] == "graph":
                job = JOBS.get(parts[2])
                if not job or job.get("inv") is None:
                    return self._json(404, {"error": "no result yet"})
                return self._send(200, render_html(job["inv"]), "text/html; charset=utf-8")
            if len(parts) == 4 and parts[:2] == ["api", "jobs"] and parts[3].startswith("export."):
                job = JOBS.get(parts[2])
                fmt = parts[3].split(".", 1)[1]
                if not job or job.get("inv") is None or fmt not in EXPORTS:
                    return self._json(404, {"error": "no result or unknown format"})
                fn, ctype, ext = EXPORTS[fmt]
                safe = "".join(c if c.isalnum() or c in ".-_" else "_" for c in job["target"])[:60] or "result"
                return self._send(200, fn(job["inv"]), ctype, {"Content-Disposition": f'attachment; filename="pivotscope-{safe}.{ext}"'})
            self._json(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            if not self._local_only():
                return
            url = urlsplit(self.path)
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return self._json(400, {"error": "bad Content-Length"})
            if length < 0:
                return self._json(400, {"error": "bad Content-Length"})
            if length > MAX_BODY:
                return self._json(413, {"error": "file too large (30 MB max)"})
            body = self.rfile.read(length) if length else b""
            if url.path == "/api/scan":
                try:
                    req = json.loads(body or b"{}")
                    if not isinstance(req, dict):
                        return self._json(400, {"error": "bad request"})
                    target = str(req.get("target", "")).strip()
                    depth = max(0, min(3, int(req.get("depth", 1))))
                    max_pivots = max(1, min(500, int(req.get("max_pivots", 25))))
                except (ValueError, TypeError):
                    return self._json(400, {"error": "bad request"})
                if len(target) > MAX_TARGET:
                    return self._json(400, {"error": f"Target too long ({MAX_TARGET} characters max)."})
                if not target:
                    return self._json(400, {"error": "Enter a username, email, domain, IP, phone number or image."})
                try:
                    job = _start_job(target, depth, settings, max_pivots)
                except ValueError as e:
                    return self._json(400, {"error": str(e)})
                return self._json(200, {"id": job["id"], "kind": job["kind"]})
            if url.path == "/api/upload":
                name = (parse_qs(url.query).get("name") or ["image.jpg"])[0]
                ext = Path(name).suffix.lower()
                if ext not in {".jpg", ".jpeg", ".png", ".tif", ".tiff", ".webp", ".heic", ".jfif"}:
                    return self._json(400, {"error": "Use a JPG, PNG, TIFF, WebP or HEIC image."})
                if len(body) > MAX_UPLOAD:
                    return self._json(413, {"error": "file too large (20 MB max)"})
                if not sniff_image(body):
                    return self._json(400, {"error": "This file is not a JPG, PNG, TIFF, WebP or HEIC image."})
                UPLOADS.mkdir(parents=True, exist_ok=True)
                path = UPLOADS / f"{uuid.uuid4().hex[:8]}{ext}"
                path.write_bytes(body)
                return self._json(200, {"path": str(path), "name": Path(name).name})
            self._json(404, {"error": "not found"})

    return Handler


def serve(settings: Settings, host: str = "127.0.0.1", port: int = 8765, open_browser: bool = True) -> ThreadingHTTPServer:
    httpd = ThreadingHTTPServer((host, port), make_handler(settings))
    return httpd


def run(settings: Settings, host: str = "127.0.0.1", port: int = 8765, open_browser: bool = True) -> None:
    httpd = serve(settings, host, port)
    url = f"http://{host}:{httpd.server_address[1]}/"
    print(f"PivotScope web UI: {url}  (Ctrl+C to stop)  created by @qyyur https://t.me/qyyur", flush=True)
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
