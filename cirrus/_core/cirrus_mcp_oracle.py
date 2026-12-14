#!/usr/bin/env python3
"""Cirrus Phase-2 MCP Oracle (stdlib-only JSON-RPC 2.0 stdio server).

Exposes 4 bounded-JSON (<= 4 KB) deterministic security-audit tools for MCP clients so workers never pull raw multi-megabyte HTML/JS blobs
into LLM context:

  1. cirrus_surface_slice(surface_path, label, sink_kind)
  2. cirrus_precommit_diff(base_url, path, check_kind, baseline_params, mutated_params, allow_post)
  3. cirrus_inc_reachability(base_url, paths)
  4. cirrus_version_diff(surface_path, brand)

Fail-closed guarantees enforced in code (never prompt-only):
- Zero payment-commit or destructive routes (process.php, /charge, /pay,
  refund, void, delete, unscoped ajax.php, commit method/action values).
- Zero Luhn-valid PANs in paths or parameters before any socket opens.
- Zero artifact trap paths (.pkl, .pyc, /.git, git-dumper).
- Single-field mutation enforced for price_authority checks.
- Exact Decimal math via verify_precommit_diff.py ($0 moved).
- Strictly bounded UTF-8 JSON output (<= CIRRUS_MAX_PAYLOAD_BYTES, max 4096).
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import sys
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

SERVER_NAME = "cirrus-mcp-oracle"
SERVER_VERSION = "1.0.0"
DEFAULT_PROTOCOL_VERSION = "2024-11-05"
SUPPORTED_PROTOCOL_VERSIONS = {"2024-11-05", "2025-03-26", "2025-06-18"}

HARD_MAX_PAYLOAD_BYTES = 4096
MIN_PAYLOAD_BYTES = 512
MAX_INC_PATHS = 15

TRAP_PATH_RE = re.compile(
    r"(?:\.pkl\b|\.pyc\b|/\.git(?:/|$)|git-dumper)",
    re.IGNORECASE,
)

VALID_SINK_KINDS = (
    "all",
    "card",
    "money",
    "endpoints",
    "xss",
    "replay",
    "tags",
    "headers",
    "libraries",
    "bypass",
)
VALID_CHECK_KINDS = (
    "price_authority",
    "csrf_or_session",
    "state_ownership",
    "dual_session_ownership",
)


class OracleError(Exception):
    """Fail-closed validation or execution error surfaced as an MCP tool error."""


def _load_sibling_module(name: str, filename: str) -> Any:
    mod_path = Path(__file__).resolve().parent / filename
    if not mod_path.exists():
        raise OracleError(f"Required Cirrus module not found: {mod_path}")
    spec = spec_from_file_location(name, mod_path)
    if spec is None or spec.loader is None:
        raise OracleError(f"Unable to load Cirrus module: {mod_path}")
    mod = module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_VPD = _load_sibling_module("_cirrus_vpd", "verify_precommit_diff.py")
_BAS = _load_sibling_module("_cirrus_bas", "build_attack_surface.py")


def _max_payload_bytes() -> int:
    raw = os.environ.get("CIRRUS_MAX_PAYLOAD_BYTES", str(HARD_MAX_PAYLOAD_BYTES)).strip()
    try:
        val = int(raw)
    except ValueError:
        val = HARD_MAX_PAYLOAD_BYTES
    return max(MIN_PAYLOAD_BYTES, min(val, HARD_MAX_PAYLOAD_BYTES))


def _resolve_surface_path(raw_path: str) -> Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise OracleError("surface_path must be a non-empty string")
    ws_env = os.environ.get("CIRRUS_WORKSPACE_DIR", "").strip()
    candidate = Path(raw_path.strip())
    if ws_env:
        ws_root = Path(ws_env).resolve()
        resolved = (ws_root / candidate).resolve() if not candidate.is_absolute() else candidate.resolve()
        try:
            resolved.relative_to(ws_root)
        except ValueError as exc:
            raise OracleError(f"surface_path escapes CIRRUS_WORKSPACE_DIR ({ws_root})") from exc
    else:
        resolved = candidate.resolve()
    if not resolved.exists() or not resolved.is_file():
        raise OracleError(f"surface_path not found: {raw_path}")
    return resolved


def _load_surface(raw_path: str) -> dict[str, Any]:
    path = _resolve_surface_path(raw_path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise OracleError(f"Failed to parse surface JSON: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("pages"), list):
        raise OracleError("surface_path is not a valid Cirrus attack-surface.json (missing pages list)")
    return data


def _is_loopback_host(host: str | None) -> bool:
    if not host:
        return False
    h = host.strip().lower()
    if h in {"127.0.0.1", "localhost", "::1"}:
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _resolve_http_proxy(base_url: str) -> str | None:
    """Honor explicit proxy env for non-loopback targets."""
    explicit = os.environ.get("CIRRUS_HTTP_PROXY", "").strip()
    if explicit:
        return explicit
    parsed = urlsplit(base_url)
    if _is_loopback_host(parsed.hostname):
        return None
    if parsed.scheme == "https":
        return (
            os.environ.get("HTTPS_PROXY")
            or os.environ.get("https_proxy")
            or os.environ.get("HTTP_PROXY")
            or os.environ.get("http_proxy")
            or ""
        ).strip() or None
    return (os.environ.get("HTTP_PROXY") or os.environ.get("http_proxy") or "").strip() or None


def _check_trap_path(path_str: str) -> None:
    if TRAP_PATH_RE.search(path_str):
        raise OracleError(f"Refusing artifact trap path: {path_str!r}")


def _check_no_pan_in_mapping(params: dict[str, Any], label: str) -> None:
    for k, v in params.items():
        if _VPD.contains_pan(str(k)):
            raise OracleError(f"Refusing {label} key containing Luhn-valid PAN digits")
        vals = v if isinstance(v, (list, tuple)) else [v]
        for item in vals:
            if _VPD.contains_pan(str(item)):
                raise OracleError(f"Refusing {label} value containing Luhn-valid PAN digits")


def _validate_flat_params(raw: Any, label: str) -> dict[str, Any]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise OracleError(f"{label} must be a JSON object")
    clean: dict[str, Any] = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not k.strip():
            raise OracleError(f"{label} keys must be non-empty strings")
        if isinstance(v, (dict, list)):
            raise OracleError(f"{label}[{k!r}] must be a scalar value (string, number, or boolean)")
        clean[k] = "" if v is None else str(v)
    return clean


def _diff_param_keys(baseline: dict[str, Any], mutated: dict[str, Any]) -> list[str]:
    changed: list[str] = []
    for k in sorted(set(baseline) | set(mutated)):
        if k not in baseline or k not in mutated or str(baseline[k]) != str(mutated[k]):
            changed.append(k)
    return changed


def _env_allowed_post_paths() -> set[str] | None:
    raw = os.environ.get("CIRRUS_ALLOWED_POST_PATHS", "").strip()
    if not raw:
        return None
    items = [p.strip() for p in raw.split(",") if p.strip()]
    if not items:
        return None
    try:
        return _VPD.validate_allowed_post_paths(items)
    except _VPD.VerifierError as exc:
        raise OracleError(f"Invalid CIRRUS_ALLOWED_POST_PATHS: {exc}") from exc


def _trim_strings(obj: Any, max_str: int) -> Any:
    if isinstance(obj, str):
        return obj if len(obj) <= max_str else obj[: max(0, max_str - 3)] + "..."
    if isinstance(obj, list):
        return [_trim_strings(x, max_str) for x in obj]
    if isinstance(obj, dict):
        return {k: _trim_strings(v, max_str) for k, v in obj.items()}
    return obj


def _trim_lists(obj: Any, max_items: int) -> Any:
    if isinstance(obj, list):
        return [_trim_lists(x, max_items) for x in obj[:max_items]]
    if isinstance(obj, dict):
        return {k: _trim_lists(v, max_items) for k, v in obj.items()}
    return obj


def bound_json_payload(payload: dict[str, Any], max_bytes: int | None = None) -> str:
    """Serialize payload to compact UTF-8 JSON guaranteed <= max_bytes (default <= 4096)."""
    limit = _max_payload_bytes() if max_bytes is None else max(MIN_PAYLOAD_BYTES, min(max_bytes, HARD_MAX_PAYLOAD_BYTES))

    def _encode(data: dict[str, Any]) -> str:
        return json.dumps(data, separators=(",", ":"), ensure_ascii=True, sort_keys=False)

    raw = _encode(payload)
    if len(raw.encode("utf-8")) <= limit:
        return raw

    # Progressive deterministic compaction preserving top-level status/verdict fields
    for str_cap, list_cap in ((160, 12), (100, 8), (64, 5), (40, 3), (24, 2), (16, 1)):
        shrunk = _trim_lists(_trim_strings(payload, str_cap), list_cap)
        if isinstance(shrunk, dict):
            shrunk["truncated"] = True
            cand = _encode(shrunk)
            if len(cand.encode("utf-8")) <= limit:
                return cand

    # Ultimate bounded fallback guaranteed valid JSON <= limit
    fallback: dict[str, Any] = {
        "ok": bool(payload.get("ok", True)),
        "tool": str(payload.get("tool", ""))[:40],
        "truncated": True,
        "note": "Output exceeded byte cap; narrow label/sink_kind/brand.",
    }
    if "verdict" in payload:
        fallback["verdict"] = str(payload["verdict"])[:48]
    if "error" in payload:
        fallback["error"] = str(payload["error"])[:120]
    return _encode(fallback)


def _compact_page_slice(page: dict[str, Any], sink_kind: str) -> dict[str, Any]:
    ch = page.get("card_handling") or {}
    ep = page.get("endpoints") or {}
    hp = page.get("header_posture") or {}
    sr = page.get("session_replay") or {}
    tba = page.get("tag_bundle_audit") or {}
    ra = page.get("replay_audit") or {}
    hs = page.get("har_signals") or {}

    base: dict[str, Any] = {
        "label": page.get("label"),
        "site_group": page.get("site_group"),
        "version": page.get("version"),
        "page_status": page.get("page_status"),
        "engine_type": page.get("engine_type"),
        "waf_status": page.get("waf_status"),
    }

    if sink_kind == "card":
        inv = [
            {
                "host": s.get("host"),
                "cat": s.get("category"),
                "no_sri": bool(s.get("missing_sri")),
                "unpinned": bool(s.get("unpinned_version")),
                "flags": (s.get("hosting_flags") or [])[:3],
            }
            for s in (ch.get("pci_script_inventory") or [])[:12]
        ]
        ev = ch.get("raw_pan_evidence")
        ev_compact = (
            {
                "form_line": ev.get("form_line"),
                "pan_line": ev.get("pan_line"),
                "cvv_line": ev.get("cvv_line"),
                "submit_file": (ev.get("submit_js") or {}).get("file"),
                "submit_line": (ev.get("submit_js") or {}).get("line"),
            }
            if isinstance(ev, dict)
            else None
        )
        base["card"] = {
            "mode": ch.get("mode"),
            "raw_pan_fields": ch.get("raw_pan_fields") or [],
            "raw_cvv_fields": ch.get("raw_cvv_fields") or [],
            "third_party_scripts_count": ch.get("third_party_scripts_on_dom_count", 0),
            "missing_sri_count": ch.get("missing_sri_count", 0),
            "unpinned_script_count": ch.get("unpinned_script_count", 0),
            "pci_dom_skimmer_exposure": bool(ch.get("pci_dom_skimmer_exposure")),
            "has_csp_form_action": bool(ch.get("has_csp_form_action")),
            "wallet_providers": ch.get("wallet_providers_detected") or [],
            "evidence": ev_compact,
            "scripts_top": inv,
        }
        return base

    if sink_kind == "money":
        money_ev = [
            {"field": e.get("field"), "file": e.get("file"), "line": e.get("line")}
            for e in (page.get("money_fields_evidence") or [])[:10]
        ]
        money_leads = [
            {"kind": l.get("kind"), "file": l.get("file"), "line": l.get("line")}
            for l in (page.get("client_bypass_leads") or [])
            if any(k in str(l.get("kind") or "") for k in ("price", "ship", "discount", "coupon"))
        ][:8]
        base["money"] = {
            "money_fields": (page.get("money_fields") or [])[:15],
            "evidence": money_ev,
            "js_float_artifacts_seen": bool(page.get("js_float_artifacts_seen")),
            "bypass_leads": money_leads,
            "state_identifiers": (page.get("state_identifiers") or [])[:10],
        }
        return base

    if sink_kind == "endpoints":
        base["endpoints"] = {
            "forms": [
                {"action": f.get("action"), "method": f.get("method"), "name": f.get("name")}
                for f in (page.get("forms") or [])[:6]
            ],
            "php_endpoints": (ep.get("php_endpoints") or [])[:15],
            "inc_or_api_files": (ep.get("inc_or_api_files") or [])[:15],
            "ajax_methods": (ep.get("ajax_methods") or [])[:15],
            "ajax_extensions": (ep.get("ajax_extensions") or [])[:15],
            "js_call_sites": (ep.get("js_call_sites") or [])[:12],
            "state_identifiers": (page.get("state_identifiers") or [])[:10],
        }
        return base

    if sink_kind == "xss":
        conf = [
            {
                "kind": c.get("kind"),
                "severity": c.get("severity"),
                "param": c.get("param"),
                "gateway_override": c.get("gateway_override"),
                "file": c.get("file"),
                "line": c.get("line"),
                "endpoint": c.get("endpoint"),
            }
            for c in (page.get("confirmed_client_findings") or [])[:8]
        ]
        sink_leads = [
            {"kind": l.get("kind"), "param": l.get("param"), "file": l.get("file"), "line": l.get("line")}
            for l in (page.get("client_bypass_leads") or [])
            if "sink" in str(l.get("kind") or "") or "xss" in str(l.get("kind") or "")
        ][:8]
        vuln_libs = [
            {"library": l.get("library"), "version": l.get("version"), "cves": l.get("cves"), "reachable_sink": l.get("reachable_sink")}
            for l in (page.get("client_libraries") or [])
            if l.get("vulnerable")
        ][:6]
        base["xss"] = {
            "confirmed_client_findings": conf,
            "sink_leads": sink_leads,
            "vulnerable_libraries": vuln_libs,
        }
        return base

    if sink_kind == "replay":
        base["replay"] = {
            "vendors": [
                {
                    "vendor": v.get("vendor"),
                    "host": v.get("host"),
                    "active": bool(v.get("active_collection_observed")),
                    "expected_mask": v.get("expected_mask_attr"),
                }
                for v in (sr.get("vendors") or [])[:6]
            ],
            "card_inputs_replay_masked": bool(sr.get("card_inputs_replay_masked")),
            "missing_mask_attributes": sr.get("missing_mask_attributes") or [],
            "posthog_hardening": sr.get("posthog_hardening"),
            "posthog_server_config": hs.get("posthog_server_config"),
            "replay_audit_findings": [
                {"kind": f.get("kind"), "endpoint": f.get("endpoint"), "canary_hits": f.get("canary_hits")}
                for f in (ra.get("findings_proven_live") or [])[:8]
            ],
            "session_replay_verdict": ra.get("session_replay_verdict") or {},
        }
        return base

    if sink_kind == "tags":
        base["tags"] = {
            "findings": [
                {
                    "kind": f.get("kind"),
                    "severity": f.get("severity"),
                    "tag_id": f.get("tag_id"),
                    "missing_page_card_fields": f.get("missing_page_card_fields"),
                }
                for f in (tba.get("findings") or [])[:10]
            ],
            "ab_test_referenced_domain_count": hs.get("ab_test_referenced_domain_count", 0),
            "vendor_accounts": (hs.get("vendor_accounts") or [])[:8],
            "datalayer_canary_count": len(ra.get("datalayer_canary_entries") or []),
        }
        return base

    if sink_kind == "headers":
        csp = hp.get("csp_analysis") or {}
        base["headers"] = {
            "status_code": hp.get("status_code"),
            "cloudflare_fronted": bool(hp.get("cloudflare_fronted")),
            "phpsessid_missing_flags": hp.get("phpsessid_missing_flags") or [],
            "missing_security_headers": hp.get("missing_security_headers") or [],
            "enforced_csp": bool(csp.get("has_enforced")),
            "enforced_illusion": bool(csp.get("enforced_illusion")),
            "enforced_weaknesses": (csp.get("enforced_weaknesses") or [])[:8],
            "report_only_weaknesses": (csp.get("report_only_weaknesses") or [])[:8],
            "public_cdn_hosts_in_csp": (csp.get("public_cdn_hosts_in_csp") or [])[:6],
        }
        return base

    if sink_kind == "libraries":
        base["libraries"] = [
            {
                "library": l.get("library"),
                "version": l.get("version"),
                "vulnerable": bool(l.get("vulnerable")),
                "cves": l.get("cves") or [],
                "reachable_sink": bool(l.get("reachable_sink")),
            }
            for l in (page.get("client_libraries") or [])[:10]
        ]
        return base

    if sink_kind == "bypass":
        base["bypass"] = {
            "confirmed_client_findings": [
                {"kind": c.get("kind"), "severity": c.get("severity"), "file": c.get("file"), "line": c.get("line")}
                for c in (page.get("confirmed_client_findings") or [])[:8]
            ],
            "client_bypass_leads": [
                {"kind": l.get("kind"), "file": l.get("file"), "line": l.get("line")}
                for l in (page.get("client_bypass_leads") or [])[:10]
            ],
        }
        return base

    # Default "all": compact overview across all key surfaces
    base["summary"] = {
        "card_mode": ch.get("mode"),
        "raw_pan_fields": ch.get("raw_pan_fields") or [],
        "raw_cvv_fields": ch.get("raw_cvv_fields") or [],
        "third_party_scripts_count": ch.get("third_party_scripts_on_dom_count", 0),
        "money_fields": (page.get("money_fields") or [])[:8],
        "inc_or_api_files": (ep.get("inc_or_api_files") or [])[:8],
        "ajax_methods": (ep.get("ajax_methods") or [])[:8],
        "state_identifiers": (page.get("state_identifiers") or [])[:6],
        "phpsessid_missing_flags": hp.get("phpsessid_missing_flags") or [],
        "confirmed_client_kinds": [c.get("kind") for c in (page.get("confirmed_client_findings") or [])[:8]],
        "bypass_lead_kinds": [l.get("kind") for l in (page.get("client_bypass_leads") or [])[:8]],
        "tag_finding_kinds": [f.get("kind") for f in (tba.get("findings") or [])[:8]],
        "replay_vendors": [v.get("vendor") for v in (sr.get("vendors") or [])[:4]],
        "replay_masked": bool(sr.get("card_inputs_replay_masked")),
    }
    return base


def tool_cirrus_surface_slice(args: dict[str, Any]) -> dict[str, Any]:
    surface = _load_surface(str(args.get("surface_path") or ""))
    label = str(args.get("label") or "").strip()
    sink_kind = str(args.get("sink_kind") or "all").strip().lower()
    if sink_kind not in VALID_SINK_KINDS:
        raise OracleError(f"Invalid sink_kind {sink_kind!r}; expected one of {', '.join(VALID_SINK_KINDS)}")

    pages: list[dict[str, Any]] = list(surface.get("pages") or [])
    if label:
        exact = [p for p in pages if str(p.get("label") or "").lower() == label.lower()]
        matched = exact if exact else [p for p in pages if label.lower() in str(p.get("label") or "").lower()]
    else:
        matched = pages

    sliced = [_compact_page_slice(p, sink_kind) for p in matched[:10]]
    return {
        "ok": True,
        "tool": "cirrus_surface_slice",
        "sink_kind": sink_kind,
        "page_count_total": len(pages),
        "matched_count": len(matched),
        "pages": sliced,
    }


def tool_cirrus_precommit_diff(args: dict[str, Any]) -> dict[str, Any]:
    raw_base_url = str(args.get("base_url") or "")
    raw_path = str(args.get("path") or "")
    check_kind = str(args.get("check_kind") or "").strip().lower()
    if check_kind not in VALID_CHECK_KINDS:
        raise OracleError(f"Invalid check_kind {check_kind!r}; expected one of {', '.join(VALID_CHECK_KINDS)}")

    try:
        base_url = _VPD.validate_base_url(raw_base_url)
        norm_path = _VPD.normalize_path(raw_path)
    except _VPD.VerifierError as exc:
        raise OracleError(str(exc)) from exc

    _check_trap_path(norm_path)
    if _VPD._has_commit_or_destructive_route(norm_path):
        raise OracleError(f"Refusing payment-commit or destructive route: {norm_path!r}")
    if _VPD.contains_pan(norm_path):
        raise OracleError("Refusing path containing Luhn-valid PAN digits")

    baseline_params = _validate_flat_params(args.get("baseline_params"), "baseline_params")
    mutated_params = _validate_flat_params(args.get("mutated_params"), "mutated_params")

    _check_no_pan_in_mapping(baseline_params, "baseline_params")
    _check_no_pan_in_mapping(mutated_params, "mutated_params")
    if _VPD._has_commit_action_param(baseline_params) or _VPD._has_commit_action_param(mutated_params):
        raise OracleError("Refusing payment-commit or destructive method/action parameter")

    # Determine allow_post & HTTP method fail-closed
    raw_allow_post = args.get("allow_post", False)
    allow_post_bool = False
    caller_allow_list: list[str] | None = None
    if isinstance(raw_allow_post, bool):
        allow_post_bool = raw_allow_post
    elif isinstance(raw_allow_post, list) and all(isinstance(x, str) for x in raw_allow_post):
        caller_allow_list = [x.strip() for x in raw_allow_post if x.strip()]
        allow_post_bool = bool(caller_allow_list)
    else:
        raise OracleError("allow_post must be a boolean (or list of reviewed non-commit paths)")

    raw_method = args.get("method")
    if raw_method is None:
        method = "POST" if allow_post_bool else "GET"
    else:
        method = str(raw_method).strip().upper()
        if method not in {"GET", "POST"}:
            raise OracleError(f"Unsupported method {method!r}; only GET or POST allowed")

    allowed_post_set: set[str] = set()
    if method == "POST":
        if not allow_post_bool:
            raise OracleError("Refusing POST when allow_post is false; set allow_post=true only for reviewed pre-commit routes")
        try:
            if caller_allow_list is not None:
                allowed_post_set = _VPD.validate_allowed_post_paths(caller_allow_list)
                if not _VPD._is_path_allowlisted(norm_path, allowed_post_set):
                    raise OracleError(f"POST path {norm_path!r} is not in allow_post list")
            else:
                allowed_post_set = _VPD.validate_allowed_post_paths([norm_path])
        except _VPD.VerifierError as exc:
            raise OracleError(str(exc)) from exc

        env_allowed = _env_allowed_post_paths()
        if env_allowed is not None and not _VPD._is_path_allowlisted(norm_path, env_allowed):
            raise OracleError(f"POST path {norm_path!r} is not permitted by CIRRUS_ALLOWED_POST_PATHS")

    # Enforce single-field mutation invariant in code
    changed_fields = _diff_param_keys(baseline_params, mutated_params)
    compare_without_cookie = args.get("compare_without_cookie")

    if check_kind == "price_authority":
        if len(changed_fields) != 1:
            raise OracleError(
                f"price_authority requires mutating exactly 1 field between baseline_params and mutated_params "
                f"(got {len(changed_fields)}: {changed_fields})"
            )
        if compare_without_cookie is None:
            compare_without_cookie = False
    elif check_kind == "dual_session_ownership":
        if len(changed_fields) != 0:
            raise OracleError(
                f"dual_session_ownership must hold parameters identical across sessions (changed: {changed_fields})"
            )
        compare_without_cookie = False
    else:
        if len(changed_fields) > 1:
            raise OracleError(
                f"{check_kind} allows at most 1 mutated field per request (got {len(changed_fields)}: {changed_fields})"
            )
        if compare_without_cookie is None:
            compare_without_cookie = len(changed_fields) == 0

    content_type = str(args.get("content_type") or "form").strip().lower()
    if content_type not in {"form", "json"}:
        raise OracleError(f"Invalid content_type {content_type!r}; expected 'form' or 'json'")

    cookie = args.get("cookie")
    session_b_cookie = args.get("session_b_cookie")
    session_a_marker = args.get("session_a_marker")
    if cookie is not None and not isinstance(cookie, str):
        raise OracleError("cookie must be a string")
    if session_b_cookie is not None and not isinstance(session_b_cookie, str):
        raise OracleError("session_b_cookie must be a string")

    spec: dict[str, Any] = {
        "name": f"mcp-{check_kind}-{_VPD.strip_query(norm_path)}",
        "check_kind": check_kind,
        "method": method,
        "path": norm_path,
        "content_type": content_type,
        "baseline_params": baseline_params,
        "mutated_params": mutated_params,
        "compare_without_cookie": bool(compare_without_cookie),
    }
    if session_a_marker is not None:
        spec["session_a_marker"] = str(session_a_marker)

    try:
        requester = _VPD.SafeRequester(
            base_url,
            allowed_post_paths=allowed_post_set,
            http_proxy=_resolve_http_proxy(base_url),
            timeout_seconds=12.0,
            max_requests=4,
        )
        diff_results, findings = _VPD.run_precommit_diffs(
            requester,
            [spec],
            default_cookie=cookie,
            default_session_b_cookie=session_b_cookie,
        )
    except _VPD.VerifierError as exc:
        raise OracleError(str(exc)) from exc

    res = diff_results[0] if diff_results else {}
    compact_findings = [
        {
            "tier": f.get("tier"),
            "evidence_status": f.get("evidence_status"),
            "severity": f.get("severity"),
            "title": f.get("title"),
            "details": f.get("details"),
        }
        for f in findings[:4]
    ]
    return {
        "ok": True,
        "tool": "cirrus_precommit_diff",
        "check_kind": check_kind,
        "method": method,
        "path": res.get("path", _VPD.strip_query(norm_path)),
        "changed_fields": changed_fields,
        "verdict": res.get("verdict"),
        "money_deltas": res.get("money_deltas") or [],
        "baseline": res.get("baseline") or {},
        "mutated": res.get("mutated") or {},
        "findings": compact_findings,
        "requests_sent": requester.requests_sent,
        "safety_guarantees": {
            "dollars_moved": 0,
            "commit_route_blocked": True,
            "pan_blocked": True,
            "single_field_mutation": len(changed_fields) <= 1,
        },
    }


def tool_cirrus_inc_reachability(args: dict[str, Any]) -> dict[str, Any]:
    raw_base_url = str(args.get("base_url") or "")
    raw_paths = args.get("paths")
    if not isinstance(raw_paths, list) or not raw_paths or any(not isinstance(p, str) for p in raw_paths):
        raise OracleError("paths must be a non-empty array of relative path strings")
    if len(raw_paths) > MAX_INC_PATHS:
        raise OracleError(f"paths exceeds per-call cap ({MAX_INC_PATHS} max)")

    try:
        base_url = _VPD.validate_base_url(raw_base_url)
    except _VPD.VerifierError as exc:
        raise OracleError(str(exc)) from exc

    norm_paths: list[str] = []
    for raw in raw_paths:
        try:
            norm = _VPD.normalize_path(raw)
        except _VPD.VerifierError as exc:
            raise OracleError(str(exc)) from exc
        _check_trap_path(norm)
        if _VPD._has_commit_or_destructive_route(norm):
            raise OracleError(f"Refusing payment-commit or destructive path in reachability check: {norm!r}")
        if _VPD.contains_pan(norm):
            raise OracleError("Refusing path containing Luhn-valid PAN digits")
        norm_paths.append(norm)

    try:
        requester = _VPD.SafeRequester(
            base_url,
            allowed_post_paths=set(),
            http_proxy=_resolve_http_proxy(base_url),
            timeout_seconds=12.0,
            max_requests=len(norm_paths) + 2,
        )
        ro_report, findings = _VPD.run_readonly_reachability(requester, norm_paths)
    except _VPD.VerifierError as exc:
        raise OracleError(str(exc)) from exc

    compact_checks = [
        {
            "path": c.get("path"),
            "verdict": c.get("verdict"),
            "status": c.get("status"),
            "body_bytes": c.get("body_bytes"),
            "php_error": bool(c.get("php_error_detected")),
            "sensitive_keys": (c.get("sensitive_keys") or [])[:6],
        }
        for c in (ro_report.get("checks") or [])
    ]
    compact_findings = [
        {
            "tier": f.get("tier"),
            "evidence_status": f.get("evidence_status"),
            "severity": f.get("severity"),
            "title": f.get("title"),
        }
        for f in findings[:6]
    ]
    return {
        "ok": True,
        "tool": "cirrus_inc_reachability",
        "control": {
            "status": (ro_report.get("control") or {}).get("status"),
            "body_bytes": (ro_report.get("control") or {}).get("body_bytes"),
            "waf_challenge": bool((ro_report.get("control") or {}).get("waf_challenge")),
        },
        "waf_blocked": bool(ro_report.get("waf_blocked")),
        "checks": compact_checks,
        "findings": compact_findings,
        "requests_sent": requester.requests_sent,
    }


def tool_cirrus_version_diff(args: dict[str, Any]) -> dict[str, Any]:
    surface = _load_surface(str(args.get("surface_path") or ""))
    brand = str(args.get("brand") or "").strip().lower()

    diffs = surface.get("version_diffs")
    if not isinstance(diffs, list):
        diffs = _BAS.compute_version_diffs(surface.get("pages") or [])

    if brand:
        matched = [
            d
            for d in diffs
            if brand in str(d.get("site_group") or "").lower()
            or any(brand in str(lbl).lower() for lbl in (d.get("live_versions") or []))
        ]
    else:
        matched = list(diffs)

    compact_diffs = [
        {
            "site_group": d.get("site_group"),
            "engine_type": d.get("engine_type"),
            "version_bracket": d.get("version_bracket"),
            "oldest_label": d.get("oldest_label"),
            "newest_label": d.get("newest_label"),
            "live_version_count": d.get("live_version_count"),
            "card_handling_changed": bool(d.get("card_handling_changed")),
            "oldest_card_mode": d.get("oldest_card_mode"),
            "newest_card_mode": d.get("newest_card_mode"),
            "money_fields_only_in_oldest": (d.get("money_fields_only_in_oldest") or [])[:10],
            "money_fields_only_in_newest": (d.get("money_fields_only_in_newest") or [])[:10],
            "endpoints_only_in_oldest": (d.get("endpoints_only_in_oldest") or [])[:10],
            "endpoints_only_in_newest": (d.get("endpoints_only_in_newest") or [])[:10],
            "scripts_only_in_oldest": (d.get("scripts_only_in_oldest") or [])[:8],
            "scripts_only_in_newest": (d.get("scripts_only_in_newest") or [])[:8],
            "library_regressions": (d.get("library_regressions") or [])[:6],
            "header_diff": d.get("header_diff") or {},
            "legacy_saq_a_contamination": bool(d.get("legacy_saq_a_contamination")),
        }
        for d in matched[:6]
    ]
    return {
        "ok": True,
        "tool": "cirrus_version_diff",
        "brand_filter": brand or None,
        "diff_count": len(matched),
        "diffs": compact_diffs,
    }


TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "cirrus_surface_slice",
        "description": (
            "Return a bounded (<=4 KB) structured slice of a Cirrus attack-surface.json "
            "for a given page label and sink_kind, keeping raw HTML out of agent context."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "surface_path": {"type": "string", "description": "Path to attack-surface.json (relative to /workspace or absolute)."},
                "label": {"type": "string", "description": "Optional page label filter (exact or substring; empty returns all pages summary)."},
                "sink_kind": {
                    "type": "string",
                    "enum": list(VALID_SINK_KINDS),
                    "description": "Surface slice to extract (default 'all').",
                },
            },
            "required": ["surface_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "cirrus_precommit_diff",
        "description": (
            "Run a fail-closed $0 pre-commit differential check with exact Decimal math. "
            "Hard-blocks payment-commit/destructive routes, Luhn PANs, unscoped ajax.php, "
            "and multi-field price mutations in code."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "base_url": {"type": "string", "description": "Authorized proxy or staging origin (http(s)://host[:port])."},
                "path": {"type": "string", "description": "Relative non-commit route starting with '/' (for ajax.php include single ?method=...)."},
                "check_kind": {
                    "type": "string",
                    "enum": list(VALID_CHECK_KINDS),
                    "description": "Differential invariant check type.",
                },
                "baseline_params": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                    "description": "Baseline request parameters (flat scalar map, zero Luhn PANs).",
                },
                "mutated_params": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                    "description": "Mutated request parameters (exactly 1 field changed for price_authority).",
                },
                "allow_post": {
                    "type": "boolean",
                    "description": "Must be true to allow POST on a reviewed non-commit route; false restricts to GET.",
                },
                "method": {"type": "string", "enum": ["GET", "POST"], "description": "Optional explicit HTTP method."},
                "content_type": {"type": "string", "enum": ["form", "json"], "description": "POST body encoding (default 'form')."},
                "compare_without_cookie": {"type": "boolean", "description": "Strip auth/Cookie headers on mutated request."},
                "cookie": {"type": "string", "description": "Optional Session A Cookie header (never logged)."},
                "session_b_cookie": {"type": "string", "description": "Optional isolated Session B Cookie for dual_session_ownership (never logged)."},
                "session_a_marker": {"type": "string", "description": "Optional synthetic Session A ownership marker."},
            },
            "required": ["base_url", "path", "check_kind", "baseline_params", "mutated_params", "allow_post"],
            "additionalProperties": False,
        },
    },
    {
        "name": "cirrus_inc_reachability",
        "description": (
            "Check read-only GET reachability of _inc/*.php or sibling helpers diffed against "
            "a randomized soft-404/WAF control path (eliminates catch-all false positives)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "base_url": {"type": "string", "description": "Authorized proxy or staging origin (http(s)://host[:port])."},
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 1,
                    "maxItems": MAX_INC_PATHS,
                    "description": "Relative non-commit helper paths to test via read-only GET.",
                },
            },
            "required": ["base_url", "paths"],
            "additionalProperties": False,
        },
    },
    {
        "name": "cirrus_version_diff",
        "description": (
            "Extract exact cross-version checkout drift (money fields, endpoints, 3P scripts, "
            "headers, and client library downgrades) from attack-surface.json."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "surface_path": {"type": "string", "description": "Path to attack-surface.json."},
                "brand": {"type": "string", "description": "Optional site_group or label filter (empty returns all diffs)."},
            },
            "required": ["surface_path"],
            "additionalProperties": False,
        },
    },
]

TOOL_HANDLERS = {
    "cirrus_surface_slice": tool_cirrus_surface_slice,
    "cirrus_precommit_diff": tool_cirrus_precommit_diff,
    "cirrus_inc_reachability": tool_cirrus_inc_reachability,
    "cirrus_version_diff": tool_cirrus_version_diff,
}


def handle_jsonrpc_message(msg: Any) -> dict[str, Any] | None:
    """Process one parsed JSON-RPC 2.0 request/notification and return response dict (or None for notifications)."""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return {
            "jsonrpc": "2.0",
            "id": msg.get("id") if isinstance(msg, dict) else None,
            "error": {"code": -32600, "message": "Invalid Request: expected JSON-RPC 2.0 object"},
        }

    method = msg.get("method")
    has_id = "id" in msg
    req_id = msg.get("id")
    params = msg.get("params")

    if not isinstance(method, str) or not method:
        if not has_id:
            return None
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32600, "message": "Invalid Request: missing method"},
        }

    # Notifications carry no id and expect no reply
    if not has_id or method.startswith("notifications/"):
        return None

    if method == "initialize":
        req_proto = params.get("protocolVersion") if isinstance(params, dict) else None
        proto = req_proto if isinstance(req_proto, str) and req_proto in SUPPORTED_PROTOCOL_VERSIONS else DEFAULT_PROTOCOL_VERSION
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": proto,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_DEFINITIONS}}

    if method == "tools/call":
        if not isinstance(params, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: expected object"},
            }
        tool_name = params.get("name")
        tool_args = params.get("arguments")
        if not isinstance(tool_name, str) or tool_name not in TOOL_HANDLERS:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": f"Unknown tool: {tool_name!r}"},
            }
        if tool_args is None:
            tool_args = {}
        if not isinstance(tool_args, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Tool arguments must be a JSON object"},
            }
        try:
            result_obj = TOOL_HANDLERS[tool_name](tool_args)
            text = bound_json_payload(result_obj)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": text}],
                    "isError": False,
                },
            }
        except OracleError as exc:
            err_text = bound_json_payload({"ok": False, "tool": tool_name, "error": str(exc)})
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": err_text}],
                    "isError": True,
                },
            }
        except Exception as exc:
            err_text = bound_json_payload({"ok": False, "tool": tool_name, "error": f"Internal error: {exc}"})
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": err_text}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _read_message(stream: Any) -> tuple[bytes | None, str]:
    """Read one MCP stdio message (supports both newline-delimited JSON and Content-Length framing)."""
    while True:
        line = stream.readline()
        if not line:
            return None, "ndjson"
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith(b"content-length:"):
            try:
                content_length = int(stripped.split(b":", 1)[1].strip())
            except ValueError:
                return b"", "lsp"
            # Consume remaining headers until blank line
            while True:
                hdr = stream.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            if content_length <= 0 or content_length > 2 * 1024 * 1024:
                return b"", "lsp"
            body = stream.read(content_length)
            return body, "lsp"
        return stripped, "ndjson"


def _write_message(stream: Any, payload: dict[str, Any], framing: str) -> None:
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    if framing == "lsp":
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header + encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()


def serve_stdio(stdin_buf: Any = None, stdout_buf: Any = None) -> int:
    in_stream = stdin_buf if stdin_buf is not None else sys.stdin.buffer
    out_stream = stdout_buf if stdout_buf is not None else sys.stdout.buffer

    while True:
        raw, framing = _read_message(in_stream)
        if raw is None:
            break
        if not raw:
            _write_message(
                out_stream,
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error: empty frame"}},
                framing,
            )
            continue
        try:
            msg = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            _write_message(
                out_stream,
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}},
                framing,
            )
            continue

        resp = handle_jsonrpc_message(msg)
        if resp is not None:
            _write_message(out_stream, resp, framing)
    return 0


def main() -> int:
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
