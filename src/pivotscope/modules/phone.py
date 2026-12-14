"""Offline phone-number parsing (libphonenumber). No lookups, no carrier/owner queries."""

from __future__ import annotations

from typing import Any

import phonenumbers
from phonenumbers import carrier, geocoder, timezone

from pivotscope.config import Settings
from pivotscope.models import Investigation
from pivotscope.net import Net

MODULE = "phone"

TYPES = {getattr(phonenumbers.PhoneNumberType, n): n.lower().replace("_", " ") for n in dir(phonenumbers.PhoneNumberType) if n.isupper()}


def parse(number: str, region: str | None = None) -> dict[str, Any]:
    try:
        p = phonenumbers.parse(number, region.upper() if region else None)
    except phonenumbers.NumberParseException as e:
        return {"input": number, "valid": False, "error": str(e)}
    valid = phonenumbers.is_valid_number(p)
    out = {
        "input": number,
        "valid": valid,
        "possible": phonenumbers.is_possible_number(p),
        "e164": phonenumbers.format_number(p, phonenumbers.PhoneNumberFormat.E164),
        "international": phonenumbers.format_number(p, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
        "national": phonenumbers.format_number(p, phonenumbers.PhoneNumberFormat.NATIONAL),
        "country_code": p.country_code,
        "region": phonenumbers.region_code_for_number(p),
        "location": geocoder.description_for_number(p, "en") or None,
        "original_carrier": carrier.name_for_number(p, "en") or None,
        "type": TYPES.get(phonenumbers.number_type(p), "unknown"),
        "timezones": list(timezone.time_zones_for_number(p)),
        "note": "Offline metadata only. 'original_carrier' is the range allocation and ignores number portability.",
    }
    return out


async def run(
    target: str, inv: Investigation, net: Net | None, settings: Settings | None, depth: int = 0, region: str | None = None, **_: Any
) -> dict[str, Any]:
    info = parse(target, region)
    key = info.get("e164") or target
    pid = inv.add_entity("phone", key, source=MODULE, depth=depth, **{k: info.get(k) for k in ("region", "type", "valid")})
    if info.get("region"):
        cid = inv.add_entity("country", info["region"], source=MODULE, depth=depth)
        inv.link(pid, cid, "numbering plan of", MODULE)
    if not info.get("valid"):
        inv.add_finding(MODULE, pid, "Number is not valid for its numbering plan", "low", info.get("error", ""))
    inv.add_result(MODULE, key, info)
    return info
