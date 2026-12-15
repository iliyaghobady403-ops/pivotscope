<div align="center">

<img src="assets/logo.svg" width="96" alt="PivotScope logo">

# PivotScope

**Passive, keyless OSINT recon that _pivots_.**<br>
Give it a username, email, domain, IP, phone number or photo. It runs the right modules, follows what it finds, and draws the connections as an interactive graph in a single-file HTML report.

[![CI](https://github.com/iliyaghobady403-ops/pivotscope/actions/workflows/ci.yml/badge.svg)](https://github.com/iliyaghobady403-ops/pivotscope/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/iliyaghobady403-ops/pivotscope?color=5ee7ff)](https://github.com/iliyaghobady403-ops/pivotscope/releases)
[![Python](https://img.shields.io/badge/python-3.10%E2%80%933.14-3776ab)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-a78bfa)](LICENSE)
[![Sites](https://img.shields.io/badge/username%20sites-1%2C870%20self--tested-3ddc97)](src/pivotscope/data/sites.json)
[![API keys](https://img.shields.io/badge/API%20keys-none%20needed-ffcb6b)](#data-sources)
[![Telegram](https://img.shields.io/badge/creator-%40qyyur-26A5E4?logo=telegram)](https://t.me/qyyur)

**Created by [@qyyur](https://t.me/qyyur)** · [Live demo report](https://iliyaghobady403-ops.github.io/pivotscope/demo/report.html) · [Website](https://iliyaghobady403-ops.github.io/pivotscope/) · [فارسی](#-راهنمای-فارسی)

<img src="assets/web-ui.png" width="860" alt="PivotScope web UI showing results for python.org">

</div>

---

## Why PivotScope?

Great single-purpose tools already exist. PivotScope's job is to connect them:

| | Sherlock / Maigret | theHarvester | SpiderFoot | **PivotScope** |
|---|:-:|:-:|:-:|:-:|
| Username search | ✅ | – | ✅ | ✅ 1,870 sites (each passed two live self-tests when added; `pivotscope sites check` re-tests them) |
| False-positive calibration per run | – | – | – | ✅ 3 random controls of different shapes + high/medium/low confidence |
| Domain, DNS, RDAP, CT subdomains | – | ✅ | ✅ | ✅ |
| Keyless passive subdomain sources, queried together | – | several (more with API keys) | several | ✅ 16 keyless sources, per-source status |
| Domain emails from public sources (PGP keyserver, site pages, archives, DNS, RDAP) | – | ✅ | ✅ | ✅ |
| Archived / indexed URLs (urlscan, Wayback, Common Crawl, OTX) | – | ✅ | ✅ | ✅ |
| Email-format inference | – | – | – | ✅ |
| Local web UI | – | – | ✅ | ✅ `pivotscope web`, English / فارسی |
| SPF / DMARC / DKIM / MTA-STS grade | – | – | partial | ✅ A–F grade |
| Email, IP, phone, EXIF in one CLI | – | partial | ✅ | ✅ |
| **Auto-pivot across entity types** | – | – | ✅ (heavy web UI) | ✅ one command, `--depth`, `--max-pivots` |
| Offline single-file HTML graph report | – | – | – | ✅ |
| Evidence-scored links (shared email, same avatar hash, same display name, profile links) | – | – | ✅ (basic rules) | ✅ score + evidence on every link |
| GraphML export (Gephi, yEd) | – | – | – | ✅ |
| Works with **zero** API keys | ✅ | partial | partial | ✅ |
| Telegram bot front-end | – | – | – | ✅ optional |
| Leak-free proxy mode (DNS over HTTPS) | – | – | – | ✅ |

## Demo

<p align="center"><img src="assets/demo-username.png" width="49%" alt="username scan"> <img src="assets/demo-domain.png" width="49%" alt="domain scan"></p>

Open the **[interactive demo report](https://iliyaghobady403-ops.github.io/pivotscope/demo/report.html)**. It was made with `pivotscope scan python.org security@python.org github --depth 1`. Drag nodes, zoom, filter by type, click a node to inspect it, and export PNG or JSON.

## Install

```bash
pip install "git+https://github.com/iliyaghobady403-ops/pivotscope"            # CLI
pip install "pivotscope[telegram] @ git+https://github.com/iliyaghobady403-ops/pivotscope"   # + Telegram bot
```

Or download the wheel from the [latest release](https://github.com/iliyaghobady403-ops/pivotscope/releases/latest) and `pip install pivotscope-1.3.0-py3-none-any.whl`.

**Docker**

```bash
docker build -t pivotscope https://github.com/iliyaghobady403-ops/pivotscope.git
docker run --rm -v "$PWD:/work" pivotscope scan example.com -o report.html
```

Requires Python 3.10+. Runs on Linux, macOS and Windows.

## Usage

```bash
# Simple local web UI: one search box that detects the target type
pivotscope web

# Or just type the target; PivotScope detects it and pivots
pivotscope example.com -o report.html

# Let it figure out what each seed is, then follow the trail one hop
pivotscope scan example.com someone@example.com johndoe --depth 1 -o report.html -o report.json

# Individual modules
pivotscope username johndoe jane_doe --all            # every site, including not-found
pivotscope username johndoe --site dev --site iran    # by category or site name
pivotscope domain example.com -o example.html         # DNS, RDAP, CT logs, tech, mail security
pivotscope email someone@example.com
pivotscope ip 1.1.1.1 2606:4700:4700::1111
pivotscope phone "+44 20 7946 0958"  "0912 123 4567" --region IR
pivotscope exif photo1.jpg photo2.jpg

# Outputs: .html .json .csv .graphml (repeat -o). Or print JSON:
pivotscope domain example.com --json | jq .results.domain

# Re-render a saved investigation
pivotscope report case.json -o case.html -o case.graphml

# Through Tor or any proxy (DNS goes over DoH through the proxy, so nothing leaks)
pivotscope --proxy socks5://127.0.0.1:9050 scan example.com

pivotscope sites list            # supported sites
pivotscope sites check           # live self-test of every site rule
pivotscope init-config           # write pivotscope.toml
pivotscope cache clear
pivotscope --version             # PivotScope v1.3.0, created by @qyyur (https://t.me/qyyur)
```

### How pivoting works

`scan` detects each seed's type and runs its module. Everything discovered becomes an **entity**: accounts, subdomains, IPs, ASNs, organisations, mail servers, technologies, locations and more. Every relationship becomes an **edge**. With `--depth N`, newly discovered emails, domains and IPs (and usernames if you add `--pivot username`) are scanned next, up to `--max-pivots` per hop. The result is one correlated graph rather than a pile of separate outputs.

### What changed in v1.3.0, and what is measured

* **Username confidence.** Each site is probed with 3 random controls of different shapes (short alphanumeric, dotted, long mixed). If any control looks "found", the site is marked unreliable for that run. Each hit carries a confidence of **high**, **medium** or **low**, shown in the CLI, the HTML report, the web UI and the Telegram bot.
* **Weekly rule check.** The `site-rules` workflow re-tests every site rule every Monday, compares with the previous run and fails if too many rules are broken.
* **Pivot limits.** `--max-pivots` (1–500, default 25 for `scan` and the web UI) and `--depth` are configurable from the CLI and the web UI. Leads are followed best-first (emails, then usernames, then domains and IPs, preferring well-connected ones). Leads skipped because of the limit are listed in the report and the web UI.
* **Correlation.** Links between profiles get a score from evidence: a shared email, the same avatar (SHA-256), the same display name, and links between profiles (reciprocal links score higher than one-way links). The score and the evidence are shown on each link in the report, web UI, CSV and GraphML. These are simple evidence rules, not identity verification.
* **SPF / DMARC.** SPF `include` and `redirect` chains are followed, and DNS lookups are counted across the whole chain against the RFC 7208 limit of 10. Void lookups, loops, `+all` / `?all`, missing `all` and multiple SPF records are reported. DMARC checks cover `p`, `sp`, `pct`, `rua` syntax and whether an external report destination authorises the domain.
* **Benchmark.** [`docs/BENCHMARK.md`](docs/BENCHMARK.md) has a small measured run. On 39 username pairs (17 sites), 35 were answered, with precision 1.00, recall 1.00 and 0 false positives; the other 4 were blocked. On subdomains, theHarvester 5.0.0 found **more** than PivotScope on all three test domains (python.org 228 vs 156, owasp.org 162 vs 102, debian.org 1694 vs 1399). PivotScope is not claimed to beat theHarvester on subdomain count.
* **Reproducible installs.** Dependencies have upper bounds, and `requirements.lock` / `requirements-runtime.lock` pin versions with hashes. CI and the Docker image install from them with `--require-hashes`.

## Modules

| Module | What it collects | Sources (all keyless) |
|---|---|---|
| `username` | Public profiles on **1,870 sites** in 10 categories, including Telegram, Instagram, X, YouTube, Reddit, TikTok, GitHub and an <code>iran</code> category (Aparat, Eitaa, Bale, Soroush+, Virgool, Quera, Ponisha). Every rule passed two live self-tests. A few high-value sites that block datacenter IPs or answer inconsistently (Instagram, Reddit, Medium, Behance, Last.fm, X, and the geo-restricted Virgool) are kept but flagged <code>limited</code>. Each hit is checked against a random control username, so soft-404s and WAF pages show as *unreliable* or *blocked*, not as false matches. | the sites themselves |
| `domain` | A/AAAA/MX/NS/TXT/CNAME/SOA/CAA; registrar, dates, DNSSEC; CT-log subdomains (resolved into the graph); HTTP status, title, 6 security headers, **66 tech fingerprints**; SPF/DMARC/DKIM (30 common selectors), MTA-STS, TLS-RPT, BIMI, with an A–F spoofing grade | DoH, rdap.org (+ WHOIS :43), crt.sh → Cert Spotter |
| `email` | syntax, canonical form (plus tags, Gmail dots), MX/deliverability, **11k disposable domains**, role and free-provider flags, public Gravatar profile and its linked accounts | DoH, Gravatar |
| `ip` | public or private check, RDAP network, owner, CIDR, abuse contact, ASN, ISP, PTR, approximate city | rdap.org, ipwho.is → ip-api.com |
| `phone` | validity, type, region, original carrier, time zones, E.164 and national formats. **Offline only, no lookups.** | libphonenumber |
| `exif` | camera, lens, software, timestamps, **GPS → map link**, serial numbers and owner tags | local file |

### Optional API keys

Everything works without keys. To add Shodan, Hunter, VirusTotal or SecurityTrails, create `~/.config/pivotscope/api-keys.toml` (keep it private, `chmod 600`):

```toml
[keys]
shodan = "..."
hunter = "..."
virustotal = "..."
securitytrails = "..."
```

Or set `PIVOTSCOPE_KEY_SHODAN` etc. A keyed source only runs when its key is present.

## Configuration

Settings are applied in this order (later wins): defaults → `pivotscope.toml` (or `~/.config/pivotscope/config.toml`, or `--config`) → `PIVOTSCOPE_*` environment variables → CLI flags.

```toml
[pivotscope]
timeout = 15          # seconds
concurrency = 32      # parallel requests
per_host_rps = 2.0    # politeness limit per host
retries = 2           # with exponential backoff, honours Retry-After
proxy = "socks5://127.0.0.1:9050"
cache = true          # SQLite cache in ~/.cache/pivotscope
cache_ttl = 21600
calibrate = true

[telegram]
allowed_users = [123456789]
rate_per_minute = 6
```

## Telegram bot

PivotScope ships an optional bot that uses the same engine and the same public-data modules.

| Command | Does |
|---|---|
| `/username <name>` | profile search, with the found links inline |
| `/domain <domain>` | DNS, registrar, mail-security grade, tech, CT subdomains |
| `/email <address>` | MX, disposable/role flags, public Gravatar |
| `/ip <address>` | owner, ASN, PTR, approximate location |
| `/phone <number> [REGION]` | offline parsing only |
| send an image **as a file** | EXIF / GPS metadata |
| `/start`, `/help`, `/about` | help and credits (@qyyur) |

Every answer comes with the full **HTML report attached**.

**Setup**

1. In Telegram, open [@BotFather](https://t.me/BotFather), send `/newbot`, pick a name and username, and copy the token.
2. Optionally, send BotFather `/setcommands` and paste:
   ```
   username - Find public profiles for a username
   domain - Domain recon and email-security grade
   email - Email checks and public Gravatar
   ip - IP owner, ASN and approximate location
   phone - Offline phone number parsing
   about - Credits and responsible use
   ```
3. Get your numeric user ID (for example from [@userinfobot](https://t.me/userinfobot)) so you can make the bot private.
4. Run it:

```bash
pip install "pivotscope[telegram] @ git+https://github.com/iliyaghobady403-ops/pivotscope"
export TELEGRAM_BOT_TOKEN=123456:ABC...
export TELEGRAM_ALLOWED_USERS=123456789          # optional whitelist (comma-separated)
pivotscope bot --rate 6                          # max 6 commands per user per minute
```

**Docker**

```bash
docker build -t pivotscope https://github.com/iliyaghobady403-ops/pivotscope.git
docker run -d --name pivotscope-bot --restart unless-stopped \
  -e TELEGRAM_BOT_TOKEN=123456:ABC... -e TELEGRAM_ALLOWED_USERS=123456789 \
  pivotscope bot
```

The bot uses long polling, so it needs no open ports or webhook. Leave the whitelist empty only if you really want a public bot. The per-user rate limit and a global concurrency cap stay on either way.

## Responsible use

PivotScope is for **passive reconnaissance of public information**: your own attack surface, authorised security assessments, journalism, research, fraud and abuse investigations, and digital-hygiene checks.

- ✅ It only reads data that is publicly reachable without logging in.
- ❌ No credential stuffing, password spraying, logins, or scraping behind authentication.
- ❌ No exploitation, vulnerability scanning, or brute-forcing of anything.
- ❌ No bypassing of CAPTCHAs, WAFs or bot protection. Protected pages are reported as **blocked**.
- ❌ **No leaked or breach databases** and no infostealer-log lookups.
- ❌ **No Telegram-ID or Telegram-username → phone number** (or any other private personal data) resolution. The phone module only parses numbering-plan metadata offline.
- 🐢 Polite by default: per-host rate limits, caching, and an honest User-Agent.

You are responsible for complying with the laws of your jurisdiction (for example GDPR) and with the terms of the services queried. Don't stalk, harass, or dox people. Get authorisation before you assess anything that isn't yours.

## Data sources

Cloudflare DNS-over-HTTPS · rdap.org (IANA RDAP bootstrap) and WHOIS port 43 fallback · crt.sh and Cert Spotter (certificate transparency) · HackerTarget · AlienVault OTX · urlscan.io · Wayback Machine · Common Crawl · RapidDNS · AnubisDB · ThreatMiner · CertificateDetails · Ubuntu PGP keyserver · Mnemonic passive DNS · public site pages · Gravatar public profiles · ipwho.is and ip-api.com · libphonenumber · Pillow. Username rules combine PivotScope's own curated rules with data from [WhatsMyName](https://github.com/WebBreacher/WhatsMyName) (CC BY-SA 4.0), [Maigret](https://github.com/soxoj/maigret) (MIT) and the [Sherlock Project](https://github.com/sherlock-project/sherlock) (MIT), and every rule is re-validated by PivotScope. See [NOTICE](NOTICE).

## Development

```bash
pip install -e ".[dev]"
ruff check . && pytest            # 83 tests, fully offline (respx mocks)
pip install --require-hashes -r requirements.lock   # pinned, hashed dependencies (CI and Docker use this)
python scripts/build_sites.py     # rebuild and re-validate the site database
```

---

## 🇮🇷 راهنمای فارسی

<div dir="rtl">

**PivotScope** یک ابزار متن‌باز OSINT (جمع‌آوری اطلاعات از منابع عمومی) است که **[@qyyur](https://t.me/qyyur)** آن را ساخته است.
یک نام کاربری، ایمیل، دامنه، IP، شماره تلفن یا عکس به آن می‌دهید. ماژول مناسب را خودش تشخیص می‌دهد و اجرا می‌کند، سرنخ‌های تازه را دنبال می‌کند (pivot) و همه‌ی ارتباط‌ها را در یک **گراف تعاملی** داخل یک فایل HTML تیره و شیک نشان می‌دهد.

**ویژگی‌ها**
- جست‌وجوی نام کاربری در **بیش از ۱۸۰۰ سایت تست‌شده**، از جمله تلگرام، اینستاگرام، ایکس، یوتیوب و سایت‌های ایرانی مثل آپارات، ایتا، بله، سروش‌پلاس، ویرگول، کوئرا و پونیشا، با «کالیبراسیون» برای حذف نتیجه‌های اشتباه
- بررسی دامنه: DNS، WHOIS/RDAP، زیردامنه‌ها از لاگ‌های گواهی (crt.sh)، تکنولوژی‌های سایت، هدرهای امنیتی، و نمره‌ی امنیت ایمیل (SPF، DMARC، DKIM)
- ایمیل: MX، تشخیص ایمیل موقت، پروفایل عمومی Gravatar
- IP: مالک، ASN، reverse DNS، موقعیت تقریبی
- شماره تلفن: فقط تحلیل آفلاین (کشور، نوع خط، منطقه‌ی زمانی)، **بدون هیچ جست‌وجوی آنلاین**
- عکس: خواندن EXIF و **مختصات GPS**
- خروجی HTML، JSON، CSV و GraphML. کش، پروکسی (حتی Tor بدون نشت DNS)، محدودیت سرعت، و **بدون نیاز به هیچ API key**
- **ربات تلگرام** اختیاری با لیست کاربران مجاز و محدودیت تعداد درخواست برای هر کاربر

**نصب و اجرا**

</div>

```bash
pip install "git+https://github.com/iliyaghobady403-ops/pivotscope"
pivotscope scan example.com --depth 1 -o report.html
pivotscope username johndoe
```

<div dir="rtl">

**راه‌اندازی ربات تلگرام:** در [@BotFather](https://t.me/BotFather) دستور ‎/newbot‎ را بفرستید و توکن را بگیرید. بعد این‌ها را اجرا کنید:

</div>

```bash
pip install "pivotscope[telegram] @ git+https://github.com/iliyaghobady403-ops/pivotscope"
export TELEGRAM_BOT_TOKEN=توکن_شما
export TELEGRAM_ALLOWED_USERS=آیدی_عددی_شما
pivotscope bot
```

<div dir="rtl">

**استفاده‌ی مسئولانه:** این ابزار فقط اطلاعاتی را می‌خواند که بدون لاگین در دسترس عموم است. از دیتابیس‌های لو رفته استفاده نمی‌کند، شماره تلفن یا اطلاعات خصوصی را از روی آیدی تلگرام پیدا نمی‌کند، و هیچ کپچا یا محافظتی را دور نمی‌زند. مسئولیت استفاده‌ی قانونی و احترام به حریم خصوصی دیگران با شماست.

سازنده: **[@qyyur](https://t.me/qyyur)**. اگر ابزار به کارتان آمد، به پروژه ⭐ بدهید.

</div>

---

<div align="center">

**PivotScope** is created by **[@qyyur](https://t.me/qyyur)** · MIT License · If it helped you, please ⭐ the repo.

</div>
