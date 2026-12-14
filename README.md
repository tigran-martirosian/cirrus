<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="brand/hero-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="brand/hero-light.png">
    <img alt="Cirrus — Offline web security auditor and MCP server" src="brand/hero-light.png" width="540">
  </picture>
</p>

<p align="center"><b>English</b> | <a href="README.ru.md">Русский</a></p>

<p align="center">
  <a href="https://github.com/tigran-martirosian/cirrus/releases/latest"><img src="brand/badge-release.png" alt="release: v0.1.0" height="20"></a>
  <a href="https://github.com/tigran-martirosian/cirrus/actions/workflows/ci.yml"><img src="https://github.com/tigran-martirosian/cirrus/actions/workflows/ci.yml/badge.svg" alt="CI" height="20"></a>
  <a href="LICENSE"><img src="brand/badge-license.png" alt="license: MIT" height="20"></a>
  <img src="brand/badge-python.png" alt="python: 3.11+ stdlib only" height="20">
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> ·
  <a href="#commands">Commands</a> ·
  <a href="#safety-boundaries">Safety</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="SECURITY.md">Security</a>
</p>

`cirrus` is a zero-dependency Python CLI and MCP server for defensive web security audits. It inspects saved web pages, response headers, JavaScript, and HAR archives offline to expose client-side risks, and includes a safe staging verifier that blocks payment routes and real card numbers in code.

## What it catches

- **Untrusted scripts on sensitive forms:** Inventories every third-party script sharing the page with payment or login inputs, flagging missing integrity hashes, unpinned CDN versions, and public cloud-bucket scripts touching card fields.
- **Hidden code inside tag managers and A/B bundles:** Parses compiled Google Tag Manager containers and CRO scripts offline from HAR captures to spot raw input listeners, incomplete field blocklists, and cross-origin data relays.
- **Broken browser protections:** Catches missing or report-only Content-Security-Policy headers, permissive `unsafe-inline` or `unsafe-eval` rules, session cookies missing security flags, exposed source maps, and unmasked session replay on payment inputs.
- **Checkout price bugs without charging a card:** Tests explicitly allowlisted staging endpoints with exact `Decimal` math while blocking payment submission routes, destructive endpoints, and valid credit card numbers in code.

## Quickstart

Requires Python 3.11+ with zero external dependencies.

```bash
pip install .
cirrus audit \
  --capture-dir examples/synthetic-checkout \
  --target-host shop.example.test \
  --sarif report.sarif \
  --html report.html
```

Output on the included synthetic `shop.example.test` capture:

```text
cirrus 0.1.0 · offline audit
  pages:    1 total (1 live, 0 waf/blocked)
  findings: 9 (3 error, 6 warning)
  - checkout: mode=raw-pan-to-origin 3p_scripts=4 missing_sri=4 replay=yes
  wrote sarif: report.sarif
  wrote html: report.html
```

<img src="docs/report-preview.png" alt="Cirrus self-contained HTML security report generated from synthetic shop.example.test capture" width="880">

## Commands

- **`cirrus audit`** — Runs completely offline over saved HTML, response headers, JavaScript, and HAR files. Outputs JSON, SARIF 2.1.0 (for GitHub Code Scanning), Markdown, or a single-file HTML report.
- **`cirrus verify`** — Runs controlled staging checks against explicitly allowlisted endpoints before payment submission (`--emit-template` writes a reviewable spec offline before sending any request).
- **`cirrus mcp`** — Exposes four deterministic audit tools to AI agents over stdio MCP with a hard `4 KB` JSON response cap so raw HTML cannot flood an agent's context window.
- **`cirrus report`** — Builds Markdown and self-contained HTML reports from existing surface JSON and optional active findings.

## Safety boundaries

Every guardrail is enforced in code:

- **Offline by default:** `cirrus audit` and `cirrus report` make zero network requests.
- **No payments or live charges:** Payment submission and destructive routes (`process.php`, `/charge`, `/pay`, `refund`, `void`, `delete`, unscoped `ajax.php`) are blocked in code, redirects are refused, request counts are capped, and valid credit card numbers are rejected before any connection opens.
- **No WAF bypass:** Blocked or challenged pages are logged separately as unreached.
- **Proof separated from leads:** Confirmed client-side findings (backed by DOM, header, or HAR evidence) stay separate from server-side checks that require source or staging review.

## Tests

```bash
python -I -m unittest discover -s tests -t .
```

All tests use synthetic `*.example.test` files and a local `127.0.0.1` mock server.

## License

MIT — see [LICENSE](LICENSE).
