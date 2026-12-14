"""Unified command-line interface for Cirrus (Python stdlib only)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from ._core import build_attack_surface as _surface
from ._core import cirrus_mcp_oracle as _mcp
from ._core import render_tiered_report as _report
from ._core import verify_precommit_diff as _verifier
from .sarif import surface_to_sarif


def _print_audit_summary(surface: dict[str, Any], sarif_doc: dict[str, Any], out_paths: dict[str, str]) -> None:
    pages = surface.get("pages") or []
    live = sum(1 for p in pages if p.get("page_status") == "live")
    waf = len(pages) - live
    results = (sarif_doc.get("runs") or [{}])[0].get("results") or []
    errors = sum(1 for r in results if r.get("level") == "error")
    warnings = sum(1 for r in results if r.get("level") == "warning")

    print(f"cirrus {__version__} · offline audit")
    print(f"  pages:    {len(pages)} total ({live} live, {waf} waf/blocked)")
    print(f"  findings: {len(results)} ({errors} error, {warnings} warning)")
    for p in pages:
        ch = p.get("card_handling") or {}
        sr = p.get("session_replay") or {}
        print(
            f"  - {p.get('label', 'page')}: mode={ch.get('mode', 'unknown')} "
            f"3p_scripts={ch.get('third_party_scripts_on_dom_count', 0)} "
            f"missing_sri={ch.get('missing_sri_count', 0)} "
            f"replay={'yes' if (sr.get('vendor_count') or 0) > 0 else 'no'}"
        )
    for key, val in out_paths.items():
        print(f"  wrote {key}: {val}")


def _cmd_audit(args: argparse.Namespace) -> int:
    try:
        if args.merge_surfaces:
            loaded = [json.loads(Path(p).read_text(encoding="utf-8")) for p in args.merge_surfaces]
            surface = _surface.merge_surfaces(loaded)
        elif args.capture_parent:
            parent = Path(args.capture_parent)
            if not parent.is_dir():
                raise _surface.SurfaceError(f"Capture parent directory not found: {parent}")
            built = [
                _surface.build_surface_from_dir(sub)
                for sub in sorted(parent.iterdir())
                if sub.is_dir() and (any(sub.glob("*.body.html")) or any(sub.glob("*.html")))
            ]
            if not built:
                raise _surface.SurfaceError(f"No HTML captures found under {parent}")
            surface = _surface.merge_surfaces(built)
        elif args.capture_dir:
            surface = _surface.build_surface_from_dir(Path(args.capture_dir), target_host=args.target_host)
        else:
            raise _surface.SurfaceError("Provide --capture-dir, --capture-parent, or --merge-surfaces")
    except _surface.SurfaceError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    sarif_doc = surface_to_sarif(surface)
    written: dict[str, str] = {}

    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(surface, indent=2) + "\n", encoding="utf-8")
        written["json"] = str(out_p)

    if args.sarif:
        sarif_p = Path(args.sarif)
        sarif_p.parent.mkdir(parents=True, exist_ok=True)
        sarif_p.write_text(json.dumps(sarif_doc, indent=2) + "\n", encoding="utf-8")
        written["sarif"] = str(sarif_p)

    if args.md or args.html:
        title = args.title or "Cirrus Client-Side Security Audit"
        if args.md:
            md_p = Path(args.md)
            md_p.parent.mkdir(parents=True, exist_ok=True)
            md_p.write_text(_report.render_markdown(title, surface), encoding="utf-8")
            written["markdown"] = str(md_p)
        if args.html:
            html_p = Path(args.html)
            html_p.parent.mkdir(parents=True, exist_ok=True)
            html_p.write_text(_report.render_html(title, surface), encoding="utf-8")
            written["html"] = str(html_p)

    if args.json:
        print(
            json.dumps(
                {
                    "ok": True,
                    "pages": surface.get("page_count", 0),
                    "live_pages": surface.get("live_page_count", 0),
                    "sarif_results": len((sarif_doc.get("runs") or [{}])[0].get("results") or []),
                    "written": written,
                }
            )
        )
    else:
        _print_audit_summary(surface, sarif_doc, written)
    return 0


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    if not raw or raw[0] in ("-h", "--help"):
        ap = argparse.ArgumentParser(
            prog="cirrus",
            description="Offline web supply-chain auditor and fail-closed zero-dollar MCP verification guard.",
        )
        ap.add_argument("--version", action="version", version=f"cirrus {__version__}")
        sub = ap.add_subparsers(dest="command")
        sub.add_parser("audit", help="Audit locally captured HTML, headers, JS, and HAR files offline")
        sub.add_parser("verify", help="Run $0-moved pre-commit differential checks against an authorized target")
        sub.add_parser("mcp", help="Start the <= 4 KB bounded-JSON stdio MCP server")
        sub.add_parser("report", help="Compile Markdown and self-contained HTML reports from surface JSON")
        ap.print_help()
        return 0

    if raw[0] == "--version":
        print(f"cirrus {__version__}")
        return 0

    cmd, rest = raw[0], raw[1:]
    if cmd == "audit":
        ap = argparse.ArgumentParser(
            prog="cirrus audit",
            description="Offline audit of captured HTML, response headers, JS, and HAR archives.",
        )
        ap.add_argument("--capture-dir", default=None, help="Directory holding *.body.html, *.headers.txt, *.js, funnel.har")
        ap.add_argument("--capture-parent", default=None, help="Parent directory containing one subdirectory per captured page")
        ap.add_argument("--merge-surfaces", nargs="+", default=None, help="Merge multiple surface JSON files")
        ap.add_argument("--target-host", default=None, help="Optional target hostname for first-party script tagging")
        ap.add_argument("--title", default=None, help="Optional report title when emitting --md or --html")
        ap.add_argument("--out", default=None, help="Write structured surface JSON")
        ap.add_argument("--sarif", default=None, help="Write SARIF 2.1.0 report")
        ap.add_argument("--md", default=None, help="Write Markdown brief")
        ap.add_argument("--html", default=None, help="Write self-contained HTML report")
        ap.add_argument("--json", action="store_true", help="Print compact JSON summary to stdout")
        return _cmd_audit(ap.parse_args(rest))

    if cmd == "verify":
        return _verifier.main(rest)

    if cmd == "mcp":
        return _mcp.main()

    if cmd == "report":
        return _report.main(rest)

    print(f"ERROR: Unknown command '{cmd}'. Run 'cirrus --help' for usage.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
