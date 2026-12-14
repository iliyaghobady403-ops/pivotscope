"""Recon modules. Each exposes `async def run(target, inv, net, settings, depth=0, **opts)`."""

from pivotscope.modules import domain, email, exif, ip, phone, username

REGISTRY = {
    "username": username,
    "domain": domain,
    "email": email,
    "ip": ip,
    "phone": phone,
    "exif": exif,
}

__all__ = ["REGISTRY"]
