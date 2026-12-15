# Changelog

## v1.2.0 (2026-12-15)
* **Domain recon from many passive sources:** 14 keyless sources run concurrently with per-source timeouts: crt.sh, CertSpotter, HackerTarget, AlienVault OTX, urlscan.io, Wayback Machine, Common Crawl, RapidDNS, AnubisDB, ThreatMiner, CertificateDetails, Ubuntu PGP keyserver, Mnemonic passive DNS and the site's own public pages. Results are merged and deduplicated, and every hostname remembers which sources saw it.
* **Email and URL discovery per domain:** addresses from the PGP keyserver, public pages (contact, about, privacy, security.txt, robots.txt, sitemap), archived URLs, DNS (DMARC `rua`, SOA) and RDAP/WHOIS contacts. Archived and indexed URLs are collected too.
* **Email-format inference** from the addresses found, plus candidate addresses when RDAP names a registrant.
* **Per-source status** (ok / blocked / timed out, counts, time) in the HTML report, CLI and web UI.
* **Optional API keys** for Shodan, Hunter, VirusTotal and SecurityTrails, off by default.
* **`pivotscope web`:** a local web UI (standard library, 127.0.0.1) with one input that detects the target type, a photo upload, a pivot-depth slider, live progress per module, tabs (overview, entities, findings, links, sources, details, graph), a filter, HTML/JSON/CSV/GraphML export and an English/فارسی switch.
* **`pivotscope <target>`** works as a shortcut for `pivotscope scan <target>`.
* External contact addresses (for example DMARC report mailboxes of third parties) are shown but no longer pivoted on.
* Competitor notes in `docs/COMPETITORS.md`.

## v1.1.0 (2026-12-14)
* Username coverage grows from 198 to **1,870 sites**. Each one passed two live self-tests (known user found, random user not found).
* New curated rules: **Telegram** (t.me profile detection via <code>tgme_page_title</code>), **X/Twitter**, **YouTube** (consent-safe), **Lichess**, **Roblox**, **Dribbble**, and a new <code>iran</code> category: **Aparat, Eitaa, Bale, Soroush+, Virgool, Quera, Ponisha**.
* High-value sites that block datacenter IPs are kept but flagged <code>reliability: limited</code> (Instagram, Reddit, Medium, Behance, Last.fm, X (via FxTwitter), and the geo-restricted Virgool). Their hits carry a "confirm manually" note.
* New sources: WhatsMyName (CC BY-SA 4.0) and Maigret (MIT), with attribution in NOTICE. Breach, leak and people-search sites are filtered out.
* Detection engine: <code>present</code> strings, expected-status (<code>found_code</code>) and final-URL matching. Fewer false "blocked" results on normal Cloudflare-served pages.
* <code>--json</code> now always prints plain, uncoloured JSON.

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
