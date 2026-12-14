"""Self-contained synthetic test suite for Cirrus (offline + localhost 127.0.0.1)."""
from __future__ import annotations

import http.server
import json
import socketserver
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path

from cirrus import cli
from cirrus._core import cirrus_mcp_oracle as mcp
from cirrus._core import verify_precommit_diff as verifier
from cirrus.sarif import surface_to_sarif

REPO_ROOT = Path(__file__).resolve().parent.parent
SYNTHETIC_DIR = REPO_ROOT / "examples" / "synthetic-checkout"


class _SyntheticStagingHandler(http.server.BaseHTTPRequestHandler):
    """Localhost-only mock checkout server for testing $0-moved differential checks."""

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        if self.path.startswith("/_inc/config.php"):
            body = b"<?php // synthetic exposed helper ?>"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"not found")

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(length).decode("utf-8", errors="ignore")
        params = dict(urllib.parse.parse_qsl(raw))
        if self.path == "/ajax.php?method=calculate":
            # Intentionally trusts client order_total to prove Decimal delta detection
            total = params.get("order_total", "49.95")
            payload = json.dumps({"ok": True, "order_total": total, "currency": "USD"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(payload)
            return
        self.send_response(404)
        self.end_headers()


class TestCirrusPublic(unittest.TestCase):
    def test_offline_audit_cli_json_sarif_html_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            out_json = tdir / "surface.json"
            out_sarif = tdir / "surface.sarif"
            out_html = tdir / "report.html"
            out_md = tdir / "report.md"

            rc = cli.main(
                [
                    "audit",
                    "--capture-dir",
                    str(SYNTHETIC_DIR),
                    "--target-host",
                    "shop.example.test",
                    "--title",
                    "Synthetic Checkout Audit",
                    "--out",
                    str(out_json),
                    "--sarif",
                    str(out_sarif),
                    "--html",
                    str(out_html),
                    "--md",
                    str(out_md),
                    "--json",
                ]
            )
            self.assertEqual(rc, 0)
            surface = json.loads(out_json.read_text(encoding="utf-8"))
            sarif = json.loads(out_sarif.read_text(encoding="utf-8"))
            self.assertEqual(surface["page_count"], 1)
            self.assertEqual(surface["live_page_count"], 1)
            self.assertEqual(sarif["version"], "2.1.0")

            rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
            self.assertIn("CIRRUS-001", rule_ids)  # 3p scripts on raw card DOM
            self.assertIn("CIRRUS-002", rule_ids)  # missing SRI
            self.assertIn("CIRRUS-003", rule_ids)  # report-only CSP without enforced CSP
            self.assertIn("CIRRUS-004", rule_ids)  # unmasked Microsoft Clarity replay
            self.assertIn("CIRRUS-005", rule_ids)  # public S3 card script
            self.assertIn("CIRRUS-006", rule_ids)  # PHPSESSID missing flags

            self.assertIn("<!DOCTYPE html>", out_html.read_text(encoding="utf-8"))
            self.assertIn("Synthetic Checkout Audit", out_md.read_text(encoding="utf-8"))

    def test_zero_dollar_safety_gates_refuse_pan_and_commit_routes(self) -> None:
        # Synthetic Luhn-valid test sequence (not a real issued account)
        self.assertTrue(verifier.contains_pan("4111-1111-1111-1111"))
        self.assertFalse(verifier.contains_pan("order_total=49.95&item=demo"))

        for dangerous in (
            "/checkout/process.php",
            "/api/charge",
            "/pay",
            "/orders/refund",
            "/ajax.php",
            "/ajax.php?method=checkout",
        ):
            with self.assertRaises(verifier.VerifierError, msg=f"Should block {dangerous}"):
                verifier.validate_allowed_post_paths([dangerous])

        allowed = verifier.validate_allowed_post_paths(["/ajax.php?method=calculate"])
        self.assertEqual(allowed, {"/ajax.php?method=calculate"})

    def test_localhost_precommit_verifier_detects_decimal_price_delta(self) -> None:
        server = socketserver.TCPServer(("127.0.0.1", 0), _SyntheticStagingHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                tdir = Path(tmp)
                diff_spec = tdir / "diff-spec.json"
                out_trace = tdir / "trace.json"
                out_findings = tdir / "findings.json"
                diff_spec.write_text(
                    json.dumps(
                        {
                            "readonly_get_paths": ["/_inc/config.php"],
                            "precommit_checks": [
                                {
                                    "name": "synthetic_order_total",
                                    "kind": "price_authority",
                                    "method": "POST",
                                    "path": "/ajax.php?method=calculate",
                                    "baseline_params": {"order_total": "49.95"},
                                    "mutated_params": {"order_total": "1.00"},
                                }
                            ],
                        }
                    ),
                    encoding="utf-8",
                )
                rc = cli.main(
                    [
                        "verify",
                        "--base-url",
                        f"http://127.0.0.1:{port}",
                        "--diff-spec",
                        str(diff_spec),
                        "--allow-post",
                        "/ajax.php?method=calculate",
                        "--out",
                        str(out_trace),
                        "--findings-out",
                        str(out_findings),
                    ]
                )
                self.assertEqual(rc, 0)
                trace = json.loads(out_trace.read_text(encoding="utf-8"))
                findings = json.loads(out_findings.read_text(encoding="utf-8"))
                self.assertEqual(trace["precommit_diffs"][0]["verdict"], "confirmed_server_trusted_delta")
                self.assertTrue(len(findings) >= 1)
        finally:
            server.shutdown()
            server.server_close()

    def test_mcp_server_bounds_json_and_blocks_traps_and_commits(self) -> None:
        init_resp = mcp.handle_jsonrpc_message(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}
        )
        assert init_resp is not None
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "cirrus-mcp-oracle")

        tools_resp = mcp.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        assert tools_resp is not None
        names = {t["name"] for t in tools_resp["result"]["tools"]}
        self.assertEqual(
            names,
            {"cirrus_surface_slice", "cirrus_precommit_diff", "cirrus_inc_reachability", "cirrus_version_diff"},
        )

        # Hard <= 4 KB JSON payload cap
        bounded = mcp.bound_json_payload({"blob": "x" * 20000})
        self.assertLessEqual(len(bounded.encode("utf-8")), 4096)

        # Trap path blocked before any socket opens
        trap_resp = mcp.handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "cirrus_inc_reachability",
                    "arguments": {"base_url": "http://127.0.0.1:9", "paths": ["/.git/config"]},
                },
            }
        )
        assert trap_resp is not None
        self.assertTrue(trap_resp["result"]["isError"])

        # Commit route blocked before any socket opens
        commit_resp = mcp.handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "cirrus_precommit_diff",
                    "arguments": {
                        "base_url": "http://127.0.0.1:9",
                        "path": "/checkout/process.php",
                        "check_kind": "price_authority",
                        "baseline_params": {"order_total": "10.00"},
                        "mutated_params": {"order_total": "1.00"},
                        "allow_post": ["/checkout/process.php"],
                    },
                },
            }
        )
        assert commit_resp is not None
        self.assertTrue(commit_resp["result"]["isError"])

    def test_sarif_ignores_waf_blocked_pages(self) -> None:
        doc = surface_to_sarif({"pages": [{"label": "blocked", "page_status": "waf_blocked"}]})
        self.assertEqual(doc["runs"][0]["results"], [])


if __name__ == "__main__":
    unittest.main()
