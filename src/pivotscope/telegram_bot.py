"""Telegram bot front-end (optional extra: pip install 'pivotscope[telegram]').

Exposes the same passive, public-data modules as the CLI. It deliberately has NO feature that resolves
a Telegram account (ID / @username) to a phone number or any other private data, and uses no leaked or
breach databases. Created by @qyyur — https://t.me/qyyur
"""

from __future__ import annotations

import asyncio
import io
import tempfile
import time
from collections import defaultdict, deque
from html import escape
from pathlib import Path
from typing import Any

from pivotscope import __creator__, __creator_url__, __repo_url__, __version__
from pivotscope.config import Settings
from pivotscope.engine import Engine
from pivotscope.models import Investigation
from pivotscope.net import Net
from pivotscope.report import render_html

MAX_MSG = 3900
IMAGE_MIME = ("image/jpeg", "image/png", "image/tiff", "image/webp", "image/heic")

START_TEXT = (
    "<b>🛰 PivotScope bot</b> v{v}\n"
    "Passive, public-data OSINT — the same engine as the <code>pivotscope</code> CLI.\n\n"
    "<b>Commands</b>\n"
    "/username <code>name</code> — public profiles on 1,800+ sites\n"
    "/domain <code>example.com</code> — DNS, RDAP, CT subdomains, tech, SPF/DMARC/DKIM\n"
    "/email <code>user@example.com</code> — MX, disposable/role check, public Gravatar\n"
    "/ip <code>1.1.1.1</code> — RDAP owner, ASN, reverse DNS, rough location\n"
    "/phone <code>+14155552671</code> — offline number parsing only\n"
    "📎 Send an image <b>as a file</b> — EXIF / GPS metadata\n"
    "/about — credits &amp; responsible use\n\n"
    "Every result comes with a full interactive HTML report.\n"
    'Created by <a href="{url}">{creator}</a>'
)

ABOUT_TEXT = (
    "<b>PivotScope</b> v{v} — open-source OSINT toolkit\n"
    '👤 Created by <a href="{url}">{creator}</a> ({url})\n'
    '💻 <a href="{repo}">{repo}</a> · MIT\n\n'
    "<b>Responsible use</b>: passive lookups of public data only. No logins, no breach/leak databases, no "
    "Telegram-ID-to-phone (or any private data) lookups, no exploitation, no CAPTCHA/WAF bypassing. "
    "Use it only where you are legally allowed to, and respect people's privacy."
)


def safe_upload_name(file_name: str | None) -> str:
    """Turn an untrusted Telegram file name into a plain name that cannot leave its directory."""
    name = "".join(c if c.isalnum() or c in "-_." else "_" for c in (file_name or "image.jpg")).lstrip(".")[:80]
    return name or "image.jpg"


class RateLimiter:
    """Sliding-window limiter: at most `per_minute` actions per user per 60 s."""

    def __init__(self, per_minute: int, window: float = 60.0) -> None:
        self.per_minute = max(1, per_minute)
        self.window = window
        self.hits: dict[int, deque[float]] = defaultdict(deque)

    def check(self, user_id: int, now: float | None = None) -> float:
        """Return 0 if allowed (and record it), else seconds to wait."""
        now = time.monotonic() if now is None else now
        q = self.hits[user_id]
        while q and now - q[0] >= self.window:
            q.popleft()
        if len(q) >= self.per_minute:
            return round(self.window - (now - q[0]), 1)
        q.append(now)
        return 0.0


def is_allowed(user_id: int | None, allowed: list[int]) -> bool:
    return user_id is not None and (not allowed or user_id in allowed)


def clip(text: str, limit: int = MAX_MSG) -> str:
    return text if len(text) <= limit else text[: limit - 20].rsplit("\n", 1)[0] + "\n…(see HTML report)"


def _row(k: str, v: Any) -> str:
    if v in (None, "", [], {}):
        return ""
    if isinstance(v, list):
        v = ", ".join(map(str, v))
    return f"• <b>{escape(k)}</b>: {escape(str(v))}\n"


def fmt_username(r: dict[str, Any]) -> str:
    s = r["summary"]
    found = [x for x in r["results"] if x["status"] == "found"]
    lines = [f"<b>👤 @{escape(r['username'])}</b> — {s['found']} found / {s['checked']} sites ({s['unreliable']} unreliable, {s['blocked']} blocked)\n"]
    lines += [f'✅ <a href="{escape(x["url"])}">{escape(x["site"])}</a>' + (f" ({escape(x['confidence'])})" if x.get("confidence") else "") for x in found]
    return clip("\n".join(lines) + "\n")


def fmt_domain(r: dict[str, Any]) -> str:
    m, g, h = r["email_security"], r["registration"], r.get("http") or {}
    ct = r.get("certificate_transparency") or {}
    out = f"<b>🌐 {escape(r['domain'])}</b>\n"
    for t in ("A", "AAAA", "MX", "NS"):
        out += _row(t, r["dns"].get(t, [])[:6])
    out += _row("Registrar", g.get("registrar")) + _row("Created", g.get("created")) + _row("Expires", g.get("expires"))
    out += f"• <b>Email spoofing grade</b>: {m['grade']} (SPF {m['spf']['grade']}, DMARC {m['dmarc']['grade']}, DKIM {', '.join(m['dkim_selectors']) or 'not found'})\n"
    if h and not h.get("error"):
        out += _row("Website", f"{h['status']} {h['url']}") + _row("Title", h.get("title")) + _row("Security headers", h.get("security_score"))
        out += _row("Tech", [t["name"] for t in h.get("tech", [])])
    subs = ct.get("subdomains", [])
    if subs:
        out += f"• <b>CT subdomains</b> ({len(subs)}): " + escape(", ".join(subs[:25])) + ("…" if len(subs) > 25 else "") + "\n"
    return clip(out)


def fmt_email(r: dict[str, Any]) -> str:
    g = r.get("gravatar") or {}
    out = f"<b>✉️ {escape(r['address'])}</b>\n" + _row("Syntax", "valid" if r["valid_syntax"] else "invalid")
    for k in ("domain", "mx", "deliverable_domain", "disposable", "role_account", "free_provider"):
        out += _row(k.replace("_", " "), r.get(k))
    if g.get("exists"):
        out += _row("Gravatar", g.get("profile") or g.get("avatar")) + _row("Gravatar name", g.get("display_name"))
    else:
        out += "• <b>Gravatar</b>: none\n"
    return clip(out)


def fmt_ip(r: dict[str, Any]) -> str:
    g, rd = r.get("geo") or {}, r.get("rdap") or {}
    out = f"<b>🖧 {escape(r['ip'])}</b>\n" + _row("Public", r.get("global"))
    out += _row("Network", rd.get("network")) + _row("Owner", rd.get("org")) + _row("CIDR", rd.get("cidr")) + _row("Abuse", rd.get("abuse_contact"))
    out += _row("ASN", f"AS{g['asn']} {g.get('as_org') or ''}" if g.get("asn") else None) + _row("ISP", g.get("isp")) + _row("Reverse DNS", r.get("ptr"))
    out += _row("Location (approx.)", ", ".join(str(x) for x in (g.get("city"), g.get("region"), g.get("country")) if x))
    return clip(out)


def fmt_phone(r: dict[str, Any]) -> str:
    out = f"<b>📞 {escape(r.get('international') or r['input'])}</b>\n"
    for k in ("valid", "possible", "e164", "national", "region", "location", "type", "original_carrier", "timezones"):
        out += _row(k.replace("_", " "), r.get(k))
    return clip(out + "<i>Offline numbering-plan data only — no owner lookups.</i>")


def fmt_exif(r: dict[str, Any]) -> str:
    g = r.get("gps") or {}
    out = f"<b>🖼 {escape(r['file'])}</b> ({escape(str(r.get('format')))}, {'×'.join(map(str, r.get('size', [])))})\n"
    out += _row("Camera", r.get("camera")) + _row("Taken", r.get("taken")) + _row("Software", r.get("software"))
    out += f'• <b>GPS</b>: <a href="{escape(g["map"])}">{g["lat"]}, {g["lon"]}</a> ⚠️\n' if g else "• <b>GPS</b>: none\n"
    if r.get("sensitive"):
        out += _row("Identifying tags", [f"{k}={v}" for k, v in r["sensitive"].items()])
    out += _row("EXIF tags", len(r.get("exif", {})))
    return clip(out)


FORMATTERS = {"username": fmt_username, "domain": fmt_domain, "email": fmt_email, "ip": fmt_ip, "phone": fmt_phone, "exif": fmt_exif}


class PivotBot:
    def __init__(self, settings: Settings) -> None:
        self.s = settings
        self.limiter = RateLimiter(settings.telegram_rate_per_minute)
        self.busy = asyncio.Semaphore(3)

    async def guard(self, update: Any) -> bool:
        uid = update.effective_user.id if update.effective_user else None
        if not is_allowed(uid, self.s.telegram_allowed_users):
            await update.effective_message.reply_text("⛔ This PivotScope bot is private.")
            return False
        wait = self.limiter.check(uid)
        if wait:
            await update.effective_message.reply_text(f"⏳ Rate limit — try again in {int(wait) + 1}s.")
            return False
        return True

    async def start(self, update: Any, context: Any) -> None:
        await update.effective_message.reply_html(START_TEXT.format(v=__version__, url=__creator_url__, creator=__creator__), disable_web_page_preview=True)

    async def about(self, update: Any, context: Any) -> None:
        await update.effective_message.reply_html(
            ABOUT_TEXT.format(v=__version__, url=__creator_url__, creator=__creator__, repo=__repo_url__), disable_web_page_preview=True
        )

    async def run_and_reply(self, update: Any, module: str, target: str, **opts: Any) -> None:
        msg = update.effective_message
        status = await msg.reply_text(f"🔎 {module}: {target} …")
        inv = Investigation(seeds=[target if module != "exif" else Path(target).name])
        async with self.busy:
            try:
                if module == "phone":
                    from pivotscope.modules import phone as mod

                    res = await mod.run(target, inv, None, None, **opts)
                else:
                    async with Net(self.s) as net:
                        res = await Engine(self.s, net).run_module(inv, module, target, **opts)
            except Exception as e:  # pragma: no cover - network dependent
                res = None
                inv.add_error(module, target, str(e))
        inv.finished = time.time()
        if not res:
            err = inv.errors[-1]["error"] if inv.errors else "no result"
            await status.edit_text(f"⚠️ {module} failed: {err[:300]}")
            return
        await status.edit_text(FORMATTERS[module](res), parse_mode="HTML", disable_web_page_preview=True)
        doc = io.BytesIO(render_html(inv).encode("utf-8"))
        safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in (inv.seeds[0] if inv.seeds else module))[:60]
        await msg.reply_document(doc, filename=f"pivotscope-{module}-{safe}.html", caption=f"Full report · PivotScope v{__version__} by {__creator__}")

    def command(self, module: str, usage: str):  # type: ignore[no-untyped-def]
        async def handler(update: Any, context: Any) -> None:
            if not await self.guard(update):
                return
            args = list(context.args or [])
            if args and len(args[0]) > 512:
                await update.effective_message.reply_text("Input too long (512 characters max).")
                return
            if not args:
                await update.effective_message.reply_html(f"Usage: <code>{escape(usage)}</code>")
                return
            opts = {"region": args[1]} if module == "phone" and len(args) > 1 else {}
            await self.run_and_reply(update, module, args[0], **opts)

        return handler

    async def document(self, update: Any, context: Any) -> None:
        if not await self.guard(update):
            return
        msg = update.effective_message
        doc = msg.document
        if not doc or not (
            (doc.mime_type or "") in IMAGE_MIME or (doc.file_name or "").lower().endswith((".jpg", ".jpeg", ".png", ".tif", ".tiff", ".webp", ".heic"))
        ):
            await msg.reply_text("Send an image file (JPEG/PNG/TIFF/WebP) as a document to read its metadata.")
            return
        if doc.file_size and doc.file_size > 20 * 1024 * 1024:
            await msg.reply_text("File too large (20 MB max for bots).")
            return
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / safe_upload_name(doc.file_name)
            f = await doc.get_file()
            await f.download_to_drive(str(path))
            await self.run_and_reply(update, "exif", str(path))

    async def photo(self, update: Any, context: Any) -> None:
        await update.effective_message.reply_text("Telegram re-compresses photos and strips their metadata. Re-send it as a FILE (📎 → File) to read EXIF/GPS.")


def build_application(token: str, settings: Settings):  # type: ignore[no-untyped-def]
    from telegram.ext import Application, CommandHandler, MessageHandler, filters

    pb = PivotBot(settings)
    app = Application.builder().token(token).concurrent_updates(True).build()
    app.add_handler(CommandHandler(["start", "help"], pb.start))
    app.add_handler(CommandHandler("about", pb.about))
    for module, usage in (
        ("username", "/username johndoe"),
        ("domain", "/domain example.com"),
        ("email", "/email name@example.com"),
        ("ip", "/ip 1.1.1.1"),
        ("phone", "/phone +14155552671 [REGION]"),
    ):
        app.add_handler(CommandHandler(module, pb.command(module, usage)))
    app.add_handler(MessageHandler(filters.Document.ALL, pb.document))
    app.add_handler(MessageHandler(filters.PHOTO, pb.photo))
    return app


def run_bot(token: str, settings: Settings) -> None:  # pragma: no cover - needs a live token
    build_application(token, settings).run_polling(drop_pending_updates=True)
