# Changelog

All notable changes to Cirrus are documented in this file.

## [0.1.0] - Unreleased

- Initial public MIT release of the zero-dependency Python CLI (`cirrus audit`, `cirrus verify`, `cirrus mcp`, `cirrus report`).
- Offline HTML, response-header, first-party JS, and HAR supply-chain auditing (PCI DSS 4.0.1 script inventory, shadow GTM/CRO bundle checks, CSP enforcement checks, cookie hygiene, unmasked session-replay detection, library inventory, and multi-page version diffs).
- SARIF 2.1.0, JSON, Markdown, and self-contained HTML report output.
- Code-enforced `$0`-moved pre-commit differential verifier (Luhn PAN rejection, payment-commit and destructive route denylist, no-redirect transport, exact `Decimal` currency deltas, and soft-404 control).
- Bounded-JSON (`<= 4 KB`) stdio MCP server for defensive agents.
