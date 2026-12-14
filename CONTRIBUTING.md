# Contributing to PivotScope

Thanks for helping! PivotScope is created and maintained by [@qyyur](https://t.me/qyyur).

```bash
git clone https://github.com/iliyaghobady403-ops/pivotscope && cd pivotscope
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check . && pytest
```

## Adding a username site
Add an entry to `src/pivotscope/data/sites.json`:

```json
"Example": {"url": "https://example.com/u/{}", "main": "https://example.com", "check": "status",
            "category": "social", "claimed": "a-username-that-exists"}
```

`check` is `status` (2xx = exists), `message` (needs `"absent": ["text shown for missing users"]`) or `redirect` (2xx without redirect = exists).
Then run `pivotscope sites check` — your rule must report the claimed user as **found** and a random user as **not found**.

## Ground rules
* Passive, public data only. No logins, no API keys required, no breach data, no bypassing protections.
* Every network call goes through `pivotscope.net.Net` (rate limits, proxy, cache).
* Tests must not touch the network — mock with `respx`.
