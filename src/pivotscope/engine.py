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
            # choose pivots among entities discovered at this level
            frontier = []
            fresh = [e for eid, e in inv.entities.items() if eid not in next_ids_before or e.depth == level + 1]
            for e in fresh:
                mod = PIVOTS.get(e.type)
                if mod and e.type in pivot_types and f"{mod}:{e.value.lower()}" not in done:
                    frontier.append((mod, e.value))
            frontier = frontier[:max_pivots]
            if frontier:
                self.on_event("pivot", {"level": level + 1, "targets": [t for _, t in frontier]})
            else:
                break
        inv.finished = time.time()
        return inv
