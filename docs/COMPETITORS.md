# PivotScope vs. other OSINT tools

Short gap scan for v1.2 (Dec 2026). Goal: find the keyless, passive gaps worth closing.

| Tool | What it is good at | What PivotScope lacked before v1.2 |
|---|---|---|
| theHarvester | Domain subdomains, emails, IPs and URLs from many public sources (crt.sh, CertSpotter, HackerTarget, OTX, urlscan, RapidDNS, ThreatMiner, Wayback, Baidu/Bing, PGP keyservers) plus optional keyed sources (Shodan, Hunter, SecurityTrails, VirusTotal) | Only crt.sh with CertSpotter as a fallback; no email or URL harvesting per domain |
| SpiderFoot | 200+ modules, automation, web UI, correlation rules | No web UI; fewer domain sources |
| Maigret | Username search on ~3,000 sites, profile parsing, report | PivotScope has 1,870 self-tested sites and pivots; close parity |
| Sherlock | Username search, simple and fast | Covered (PivotScope uses the Sherlock/WhatsMyName/Maigret datasets) |
| Recon-ng | Modular framework with workspaces and a database | No workspace/database; PivotScope has JSON exports instead |
| Amass | Deep subdomain enumeration, active brute force, graph DB | Fewer passive sources; active brute force is intentionally out of scope |
| Subfinder | Fast passive subdomain enumeration (many keyed sources) | Fewer passive sources without keys |
| holehe | Which sites an email is registered on | Not implemented (many checks are rate limited or intrusive) |
| GHunt | Google account profile from an email | Not implemented (needs Google cookies) |
| Photon | Crawler that pulls emails, URLs, files from a site | No page crawl for emails |

## Highest-value keyless gaps picked for v1.2
1. Multi-source passive subdomain discovery: crt.sh, CertSpotter, HackerTarget, AlienVault OTX, urlscan.io, RapidDNS, AnubisDB, ThreatMiner, CertificateDetails, Mnemonic passive DNS, plus hosts seen in Wayback and Common Crawl URLs.
2. Email discovery from public sources: PGP keyserver, public site pages (contact, about, privacy, security.txt), archived URLs, DNS (DMARC rua, SOA), RDAP/WHOIS contacts.
3. URL harvesting from Wayback, Common Crawl, urlscan and OTX.
4. Email-format inference from the addresses found.
5. Optional API keys (off by default): Shodan, Hunter, VirusTotal, SecurityTrails.
6. A simple local web UI (`pivotscope web`) with auto-detect, progress and exports.

Out of scope by design: breach/leak databases, brute forcing, active scanning.
