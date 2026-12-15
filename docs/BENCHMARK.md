# PivotScope benchmark

Created by [@qyyur](https://t.me/qyyur). Numbers below are from a real run on the development box on 2026-12-15 (Asia/Tehran). They are small-sample results from one network, not a general accuracy claim. Public sources change and some block datacenter IPs, so reruns will differ.

Reproduce:

```bash
pip install -e .
# optional comparison: install theHarvester from its repo (https://github.com/laramies/theHarvester)
python scripts/benchmark.py --out docs/benchmark-results.json
```

Raw output: [`benchmark-results.json`](benchmark-results.json).

## Username detection

Ground truth: [`tests/benchmark/usernames.json`](../tests/benchmark/usernames.json), 39 (site, username) pairs on 17 sites, mixing well-known public accounts and one random handle per site that is almost certainly unregistered. One label was corrected during the run: GitLab `torvalds` is marked as not existing because the GitLab API `/users?username=torvalds` returns `[]`.

Each pair is checked with the 3-control calibration. Pairs where the site blocked or failed are counted as unanswered, not as mistakes.

| Measure | Result |
|---|---|
| Pairs | 39 |
| Answered (coverage) | 35 (89.7%) |
| Blocked | 4 (both Reddit pairs and both Hacker News pairs) |
| True positives | 17 |
| False positives | 0 |
| False negatives | 0 |
| Precision | 1.00 |
| Recall | 1.00 |
| False-positive rate | 0.00 |

An earlier run of the same set found one false positive: Twitch reported a random handle as found with high confidence, because Twitch serves its meta tags with two different quote styles and the old rule only matched one. The Twitch rule was rewritten (an existing channel's page title ends in `- Twitch`) and the rerun shows 0 false positives.

## Subdomains compared with theHarvester

theHarvester 5.0.0 (commit 9013218), keyless sources: crtsh, certspotter, hackertarget, otx, rapiddns, urlscan, commoncrawl, waybackarchive, dnsdumpster, robtex, subdomaincenter, crt-name, thc. PivotScope used its 16 keyless sources. Counts are unique hostnames under the domain, excluding the domain itself.

| Domain | PivotScope | theHarvester | In both | Only PivotScope | Only theHarvester | PivotScope emails | PivotScope time | theHarvester time |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| python.org | 156 | 228 | 155 | 1 | 73 | 0 | 48.9 s | 20.6 s |
| owasp.org | 102 | 162 | 102 | 0 | 60 | 31 | 49.1 s | 20.8 s |
| debian.org | 1399 | 1694 | 1399 | 0 | 295 | 15 | 49.1 s | 121.1 s |

Honest reading: on these three domains theHarvester found more subdomains, and almost every PivotScope hostname was also in theHarvester's result. Before this run PivotScope had 71 / 60 / 213 for the same domains. Adding crt.name and ip.thc.org and raising the per-source timeout from 30 s to 75 s (crt.sh often needs more than 30 s) closed part of the gap. From this network AlienVault OTX, AnubisDB and CertificateDetails return HTTP 403, the Ubuntu keyserver returns 500, and Wayback, Common Crawl, HackerTarget and ThreatMiner were unreachable or timed out during the run, which lowers PivotScope's counts.

On emails the result is mixed: PivotScope found 0 / 31 / 15 addresses on the target domains, theHarvester found 0 on all three in this run.

There is no complete ground-truth list of subdomains for these domains, so this compares coverage between tools, not precision or recall.
