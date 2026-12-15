"""Seed-type detection and the auto-pivot engine (breadth-first, depth-limited)."""

from __future__ import annotations

import ipaddress
import re
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from pivotscope.config import Settings
from pivotscope.models import Investigation
from pivotscope.modules import REGISTRY
from pivotscope.modules.domain import is_domain, normalize
from pivotscope.modules.email import EMAIL_RE
from pivotscope.net import Net

IMAGE_EXT = {".jpg", ".jpeg", ".png", ".tif", ".tiff", ".webp", ".heic", ".jfif"}
PHONE_RE = re.compile(r"^\+?[\d\s().-]{7,20}$")
USERNAME_RE = re.compile(r"^@?[A-Za-z0-9_.-]{2,40}$")

# which entity types may be scanned automatically when pivoting (and with which module)
PIVOTS = {"email": "email", "domain": "domain", "ip": "ip", "username": "username"}


def detect(seed: str) -> str:
    s = seed.strip()
    if Path(s).suffix.lower() in IMAGE_EXT and Path(s).is_file():
        return "exif"
    try:
        ipaddress.ip_address(s)
        return "ip"
    except ValueError:
        pass
    if EMAIL_RE.match(s):
        return "email"
    if PHONE_RE.match(s) and sum(c.isdigit() for c in s) >= 7 and (s.startswith("+") or s.replace(" ", "").isdigit()):
        return "phone"
    if "://" in s or (("." in s) and is_domain(normalize(s))):
        return "domain"
    if USERNAME_RE.match(s):
        return "username"
    raise ValueError(f"cannot detect the type of '{seed}' — use an explicit subcommand")


class Engine:
    def __init__(self, settings: Settings, net: Net | None = None, on_event: Callable[[str, dict[str, Any]], None] | None = None) -> None:
        self.s = settings
        self.net = net
        self.on_event = on_event or (lambda *_: None)

    async def run_module(self, inv: Investigation, module: str, target: str, depth: int = 0, **opts: Any) -> Any:
        self.on_event("start", {"module": module, "target": target, "depth": depth})
        t0 = time.monotonic()
        try:
            res = await REGISTRY[module].run(target, inv, self.net, self.s, depth=depth, **opts)
            self.on_event("done", {"module": module, "target": target, "seconds": round(time.monotonic() - t0, 1)})
            return res
        except Exception as e:
            inv.add_error(module, target, f"{type(e).__name__}: {e}")
            self.on_event("error", {"module": module, "target": target, "error": str(e)})
            return None

    async def scan(
        self, seeds: list[str], depth: int = 1, max_pivots: int = 12, pivot_types: set[str] | None = None, inv: Investigation | None = None, **opts: Any
    ) -> Investigation:
        """Scan every seed, then follow newly discovered entities up to `depth` hops."""
        inv = inv or Investigation(seeds=list(seeds))
        pivot_types = pivot_types if pivot_types is not None else {"email", "domain", "ip"}
        done: set[str] = set()
        frontier: list[tuple[str, str]] = []
        for seed in seeds:
            module = detect(seed)
            frontier.append((module, seed))
        queued: set[str] = set()
        skipped: list[dict[str, Any]] = []
        for level in range(depth + 1):
            next_ids_before = set(inv.entities)
            for module, target in frontier:
                key = f"{module}:{target.lower()}"
                if key in done:
                    continue
                done.add(key)
                await self.run_module(inv, module, target, depth=level, **opts.get(module, {}))
            if level == depth:
                break
            # choose pivots among entities discovered at this level, best leads first
            cands: list[tuple[str, str, str]] = []
            fresh = [e for eid, e in inv.entities.items() if eid not in next_ids_before or e.depth == level + 1]
            for e in fresh:
                mod = PIVOTS.get(e.type)
                key = f"{mod}:{e.value.lower()}"
                if mod and e.type in pivot_types and key not in done and key not in queued and all(k != key for _, _, k in cands):
                    cands.append((mod, e.value, key))
            degree: dict[str, int] = {}
            for ed in inv.edges:
                degree[ed.source] = degree.get(ed.source, 0) + 1
                degree[ed.target] = degree.get(ed.target, 0) + 1

            def priority(c: tuple[str, str, str], degree: dict[str, int] = degree) -> tuple[float, str]:
                mod, value, _ = c
                ent = inv.entities.get(f"{mod}:{value.lower()}")
                score = {"email": 3.0, "username": 2.5, "domain": 2.0, "ip": 1.0}.get(mod, 0.0)
                if ent is not None:
                    score += min(degree.get(ent.id, 0), 5) * 0.2  # well-connected leads first
                    if ent.data.get("external"):
                        score -= 2.0
                return (-score, value.lower())

            cands.sort(key=priority)
            chosen, rest = cands[:max_pivots], cands[max_pivots:]
            for mod, value, key in rest:
                queued.add(key)
                skipped.append({"type": mod, "value": value, "level": level + 1, "reason": f"pivot limit ({max_pivots} per hop)"})
            for _, _, key in chosen:
                queued.add(key)
            frontier = [(mod, value) for mod, value, _ in chosen]
            if rest:
                self.on_event("skipped", {"level": level + 1, "count": len(rest)})
            if frontier:
                self.on_event("pivot", {"level": level + 1, "targets": [t for _, t in frontier]})
            else:
                break
        try:
            from pivotscope.correlate import avatar_hashes, correlate

            if self.net is not None:
                await avatar_hashes(inv, self.net)
            correlate(inv)
        except Exception as e:  # correlation must never break a scan
            inv.add_error("correlation", "", f"{type(e).__name__}: {e}")
        inv.results.setdefault("pivots", {})["skipped"] = skipped
        inv.results["pivots"].update(depth=depth, max_pivots=max_pivots)
        if skipped:
            inv.add_finding("scan", "", f"{len(skipped)} leads not followed because of the pivot limit ({max_pivots} per hop)", "info", ", ".join(x["value"] for x in skipped[:20]))
        inv.finished = time.time()
        return inv
