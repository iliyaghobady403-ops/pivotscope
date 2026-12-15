# Security policy

Report vulnerabilities privately via Telegram **[@qyyur](https://t.me/qyyur)** or a GitHub security advisory on this repository. Please do not open public issues for security bugs.

PivotScope is passive by design. Pull requests that add credential use, logins, breach/leak databases, exploitation, CAPTCHA/WAF bypassing, or lookups of private personal data (e.g. Telegram ID → phone number) will be rejected.

## Security notes (v1.3.0)

These are the protections that exist in the code and are covered by tests where noted. This is not a full audit.

### Network (`net.py`)
- Redirects are followed manually (at most `max_redirects`, default 10) so every hop goes through the per-host rate limiter.
- A redirect to a non-http(s) scheme, or to a loopback, private, link-local, `.local` or `.internal` host, is refused unless the request started on a private host. The reason is reported in the `x-pivotscope-redirect-blocked` header.
- Response bodies are streamed and reading stops at `max_bytes`. An oversized `Content-Length` is rejected before the body is read.

### Image / EXIF input
- The web upload accepts at most 20 MB and checks the file's magic bytes (JPEG, PNG, TIFF, WebP, HEIC), not just the extension. The stored file gets a random name, so the uploaded file name cannot choose a path.
- EXIF parsing refuses non-files, files over 50 MB, files whose magic bytes are not a supported image, and images over 120 megapixels.

### Web UI server (`pivotscope web`)
- Binds to `127.0.0.1` by default.
- Rejects requests whose `Host` header is not loopback (or the configured bind address), which blocks DNS-rebinding, and rejects browser requests whose `Origin` is another site.
- Request bodies are limited to 30 MB, targets to 512 characters, and a scan body that is not a JSON object gets a 400.
- Sends `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and a Content-Security-Policy on HTML pages.
- Result values are HTML-escaped in the web UI and the HTML report, and links are only rendered when they start with `http://` or `https://`.

### Telegram bot
- Command arguments longer than 512 characters are rejected.
- Document uploads must look like images and are limited to 20 MB.
- The document file name is reduced to letters, digits, `-`, `_` and `.`, leading dots are removed, and the result is checked to stay inside the temporary directory.

### Supply chain
- Dependencies have upper bounds in `pyproject.toml`. `requirements.lock` and `requirements-runtime.lock` pin exact versions with hashes.
- CI installs with `--require-hashes`, and so does the Docker image.
- Release assets are listed in `SHA256SUMS`.
