# Changelog

## v1.0.0 — 2026-12-14
First public release, created by [@qyyur](https://t.me/qyyur).

* `scan`: seed auto-detection + breadth-first auto-pivoting with a correlation graph.
* Username presence on 198 self-tested sites with random-username calibration against false positives.
* Domain: DNS over HTTPS, RDAP (+ WHOIS fallback), certificate-transparency subdomains (crt.sh → Cert Spotter), HTTP/security-header audit, 66-rule tech fingerprint, SPF/DMARC/DKIM/MTA-STS/TLS-RPT/BIMI grading.
* Email: syntax, canonical form, MX, disposable (11k domains), role/free-provider, public Gravatar profile.
* IP: RDAP owner + abuse contact, ASN, PTR, approximate geolocation (no key).
* Phone: offline libphonenumber parsing. Image: EXIF/GPS/serials.
* Outputs: single-file interactive dark HTML report, JSON, CSV, GraphML.
* Config file, env overrides, per-host rate limiting, retries, SOCKS/HTTP proxy with leak-free DNS, SQLite cache.
* Optional Telegram bot (`pip install "pivotscope[telegram]"`) with whitelist + per-user rate limits.
* Docker image, CI on Python 3.10–3.13, 47 offline tests.
