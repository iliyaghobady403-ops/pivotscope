"""Image metadata: EXIF, GPS (with map link), camera serials and editing software."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from PIL import ExifTags, Image

from pivotscope.config import Settings
from pivotscope.models import Investigation
from pivotscope.net import Net

MODULE = "exif"
MAX_IMAGE_BYTES = 50_000_000
MAX_PIXELS = 120_000_000


def _is_image(head: bytes) -> bool:
    return (
        head.startswith((b"\xff\xd8\xff", b"\x89PNG\r\n\x1a\n", b"II*\x00", b"MM\x00*"))
        or (head[:4] == b"RIFF" and head[8:12] == b"WEBP")
        or (head[4:8] == b"ftyp" and head[8:12] in (b"heic", b"heix", b"hevc", b"mif1", b"msf1"))
    )
SENSITIVE = {"BodySerialNumber", "CameraSerialNumber", "LensSerialNumber", "CameraOwnerName", "Artist", "Copyright", "HostComputer"}


def _num(v: Any) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        if isinstance(v, tuple) and len(v) == 2 and v[1]:
            return v[0] / v[1]
        raise


def _dms(values: Any, ref: str) -> float:
    d, m, s = (_num(x) for x in values)
    dec = d + m / 60 + s / 3600
    return round(-dec if ref in ("S", "W") else dec, 7)


def _plain(v: Any) -> Any:
    if isinstance(v, bytes):
        try:
            return v.decode("utf-8", errors="replace").strip("\x00 ")[:200]
        except Exception:
            return v.hex()[:80]
    if isinstance(v, tuple):
        return [_plain(x) for x in v]
    if hasattr(v, "numerator") and hasattr(v, "denominator"):
        return round(float(v), 6) if v.denominator else None
    return v if isinstance(v, (int, float, str)) or v is None else str(v)


def extract(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    if not p.is_file():
        raise ValueError(f"not a file: {p.name}")
    if p.stat().st_size > MAX_IMAGE_BYTES:
        raise ValueError(f"image too large ({p.stat().st_size // 1_000_000} MB, limit {MAX_IMAGE_BYTES // 1_000_000} MB)")
    with open(p, "rb") as fh:
        head = fh.read(16)
    if not _is_image(head):
        raise ValueError("not a supported image (JPEG, PNG, TIFF, WebP or HEIC)")
    with Image.open(p) as img:
        if img.size[0] * img.size[1] > MAX_PIXELS:
            raise ValueError("image dimensions too large")
        info: dict[str, Any] = {"file": p.name, "format": img.format, "size": list(img.size), "mode": img.mode, "bytes": p.stat().st_size}
        exif = img.getexif()
        tags: dict[str, Any] = {}
        for k, v in exif.items():
            tags[ExifTags.TAGS.get(k, str(k))] = _plain(v)
        try:
            for k, v in exif.get_ifd(ExifTags.IFD.Exif).items():
                tags[ExifTags.TAGS.get(k, str(k))] = _plain(v)
        except Exception:
            pass
        gps_raw = {}
        try:
            gps_raw = {ExifTags.GPSTAGS.get(k, str(k)): v for k, v in exif.get_ifd(ExifTags.IFD.GPSInfo).items()}
        except Exception:
            pass
        for k in ("MakerNote", "UserComment", "PrintImageMatching", "ComponentsConfiguration"):
            tags.pop(k, None)
        info["exif"] = tags
        gps: dict[str, Any] = {}
        if "GPSLatitude" in gps_raw and "GPSLongitude" in gps_raw:
            lat = _dms(gps_raw["GPSLatitude"], str(gps_raw.get("GPSLatitudeRef", "N")))
            lon = _dms(gps_raw["GPSLongitude"], str(gps_raw.get("GPSLongitudeRef", "E")))
            gps = {"lat": lat, "lon": lon, "map": f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=17/{lat}/{lon}"}
            if "GPSAltitude" in gps_raw:
                gps["altitude_m"] = round(_num(gps_raw["GPSAltitude"]), 1)
            if "GPSDateStamp" in gps_raw:
                gps["date"] = str(gps_raw["GPSDateStamp"])
        info["gps"] = gps
        info["camera"] = " ".join(str(tags.get(k, "")).strip() for k in ("Make", "Model")).strip() or None
        info["software"] = tags.get("Software")
        info["taken"] = tags.get("DateTimeOriginal") or tags.get("DateTime")
        info["sensitive"] = {k: tags[k] for k in SENSITIVE if k in tags}
        xmp = img.info.get("xmp") or img.info.get("XML:com.adobe.xmp")
        if xmp:
            info["has_xmp"] = True
    return info


async def run(target: str, inv: Investigation, net: Net | None, settings: Settings | None, depth: int = 0, **_: Any) -> dict[str, Any]:
    info = extract(target)
    fid = inv.add_entity("file", info["file"], source=MODULE, depth=depth, camera=info.get("camera"), taken=info.get("taken"))
    if info["gps"]:
        g = info["gps"]
        lid = inv.add_entity("location", f"{g['lat']},{g['lon']}", source=MODULE, depth=depth, map=g["map"])
        inv.link(fid, lid, "photographed at", MODULE)
        inv.add_finding(MODULE, fid, "GPS coordinates embedded in image", "high", g["map"], **g)
    if info.get("camera"):
        did = inv.add_entity("device", info["camera"], source=MODULE, depth=depth)
        inv.link(fid, did, "taken with", MODULE)
    if info["sensitive"]:
        inv.add_finding(
            MODULE, fid, "Identifying metadata present (serials / owner / author)", "medium", ", ".join(f"{k}={v}" for k, v in info["sensitive"].items())
        )
    if info.get("software"):
        inv.add_finding(MODULE, fid, f"Processed with: {info['software']}", "info")
    if not info["exif"] and not info["gps"]:
        inv.add_finding(MODULE, fid, "No EXIF metadata (stripped or never present)", "info")
    inv.add_result(MODULE, info["file"], info)
    return info
