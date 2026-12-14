## PivotScope v1.0.0: passive OSINT that pivots

Created by **[@qyyur](https://t.me/qyyur)**.

PivotScope takes a username, email, domain, IP, phone number or photo, runs the right passive modules, follows what it finds (`--depth`), and correlates everything into one interactive graph. You can export it as a single-file HTML report, JSON, CSV or GraphML. It needs no API keys.

### Highlights
- 🧭 **`scan`**: detects each seed's type, then auto-pivots breadth-first.
- 👤 **Usernames on 198 self-tested sites**, with a random-username control check that cuts false positives.
- 🌐 **Domains**: DNS over HTTPS, RDAP and WHOIS, CT-log subdomains, security headers, 66 tech fingerprints, and an SPF/DMARC/DKIM/MTA-STS/BIMI **A–F spoofing grade**.
- ✉️ **Emails**: MX, 11k disposable domains, role and free-provider flags, public Gravatar.
- 🖧 **IPs**: RDAP owner and abuse contact, ASN, PTR, approximate location.
- 📞 **Phones** (offline parsing only) · 🖼 **EXIF/GPS**.
- 📊 Dark, offline **HTML report** with a force-directed graph you can drag, filter and export to PNG.
- 🤖 Optional **Telegram bot** (`pip install "pivotscope[telegram]"` then `pivotscope bot`), with a whitelist and per-user rate limits.
- ⚙️ TOML config, env overrides, per-host rate limiting, retries, SOCKS/HTTP proxy with leak-free DNS, SQLite cache, Docker image.
- ✅ 47 offline tests. CI runs on Linux (Python 3.10–3.13), macOS and Windows.

### Install
```bash
pip install pivotscope-1.0.0-py3-none-any.whl            # from the assets below
# or
pip install "git+https://github.com/iliyaghobady403-ops/pivotscope@v1.0.0"
```

**Demo report:** https://iliyaghobady403-ops.github.io/pivotscope/demo/report.html

PivotScope does passive, public-data reconnaissance only: no logins, no breach data, no private-data lookups, and no protection bypassing. Please use it responsibly.
