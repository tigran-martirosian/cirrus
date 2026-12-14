# Changelog

All notable changes to Cirrus are documented in this file.

## v0.1.0

- Initial public MIT release of the zero-dependency Python CLI (`cirrus audit`, `cirrus verify`, `cirrus mcp`, `cirrus report`).
- Offline HTML, response-header, JavaScript, and HAR auditing (PCI DSS 4.0.1 third-party script inventory, compiled tag-manager and A/B bundle checks, Content-Security-Policy checks, cookie flags, unmasked session replay on payment inputs, library inventory, and multi-page version diffs).
- SARIF 2.1.0, JSON, Markdown, and self-contained HTML report output.
- Safe staging verifier with code-enforced payment protection (blocks payment submission and destructive routes, rejects valid card numbers before opening a connection, refuses redirects, uses exact `Decimal` math, and detects soft-404 responses).
- Bounded-JSON (`<= 4 KB`) stdio MCP server for defensive AI coding and security agents.
