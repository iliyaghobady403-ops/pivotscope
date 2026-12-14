## PivotScope v1.1.0: 1,870 username sites

Created by **[@qyyur](https://t.me/qyyur)**.

### What's new
- 👤 **Username coverage goes from 198 to 1,870 sites.** Every rule passed two live self-tests: a known account must be found, and a random username must not be.
- ✈️ **Telegram**: real t.me profiles are told apart from empty "Contact @user" pages.
- 🇮🇷 New `iran` category: **Aparat, Eitaa, Bale, Soroush+, Virgool, Quera, Ponisha**. Try `pivotscope username NAME --site iran`.
- ✅ **X/Twitter, YouTube, TikTok, Twitch, GitHub, Steam, Roblox, Dribbble, SoundCloud, Pinterest, Bluesky, Threads, VK, Lichess** and many more.
- ⚠️ Instagram, Reddit, Medium, Behance, Last.fm, X (checked via FxTwitter) and the geo-restricted Virgool block datacenter IPs or answer inconsistently. They are kept but flagged `limited`, and their hits come with a "confirm manually" note. Nothing is ever bypassed.
- 📚 Rule sources: PivotScope curated rules, [WhatsMyName](https://github.com/WebBreacher/WhatsMyName) (CC BY-SA 4.0), [Maigret](https://github.com/soxoj/maigret) (MIT) and [Sherlock](https://github.com/sherlock-project/sherlock) (MIT). Attribution is in NOTICE. Breach, leak and people-search sites are excluded.
- 🔧 The detection engine gains present-string, expected-status and final-URL matching. There are fewer false "blocked" results on normal Cloudflare pages, and `--json` output is now always plain.

### Install
```bash
pip install pivotscope-1.1.0-py3-none-any.whl
# or
pip install "git+https://github.com/iliyaghobady403-ops/pivotscope@v1.1.0"
```

PivotScope does passive, public-data reconnaissance only. Please use it responsibly.
