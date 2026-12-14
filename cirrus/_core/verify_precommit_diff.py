#!/usr/bin/env python3
"""Deterministic Pre-Commit Differential Verifier for Cirrus.

Python stdlib only, zero LLM calls. Designed to run strictly against an
authorized staging target (or a local mock server for QA)
while maintaining $0 moved, zero real PANs, zero payment commits, and a strict
request budget.

Capabilities:
1. Read-only `_inc/*.php` & sibling reachability check diffed against a
   randomized 404/WAF control path (eliminates catch-all / Cloudflare false
   positives).
2. Baseline vs. mutated pre-commit differential check on explicitly allowlisted
   non-commit routes (`price_authority`, `csrf_or_session`, `state_ownership`),
   using exact Decimal math for money deltas.
3. Optional `--emit-template` generator that turns `attack-surface.json` leads
   into a reviewable `diff-spec.json` before sending any network traffic.
4. Outputs both a redacted trace JSON (`--out`) and an `active-findings.json`
   list (`--findings-out`) compatible with `render_tiered_report.py --extra-findings`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

DEFAULT_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)

COMMIT_OR_DESTRUCTIVE_RE = re.compile(
    r"(?:process\.php|checkout[-_]?submit|submit[-_]?order|place[-_]?order|"
    r"complete[-_]?order|confirm[-_]?order|new[-_]?order|import[-_]?order|"
    r"/charge\b|/capture\b|/pay\b|wallet[-_]?gateway|"
    r"(?:[?&]|^)(?:method|action)=(?:checkout|new[-_]?order|place[-_]?order|"
    r"submit[-_]?order|complete[-_]?order|confirm[-_]?order|import[-_]?order|"
    r"process|charge|capture|pay|purchase|refund|void)(?:[&#]|$)|"
    r"refund|void|cancel[-_]?all|delete|destroy|payout|"
    r"webhook|chargeback)",
    re.IGNORECASE,
)
COMMIT_ACTION_VALUE_RE = re.compile(
    r"^(?:checkout|new[-_]?order|place[-_]?order|submit[-_]?order|"
    r"complete[-_]?order|confirm[-_]?order|import[-_]?order|"
    r"process|charge|capture|pay|purchase|refund|void)$",
    re.IGNORECASE,
)
UNSCOPED_AJAX_ROUTER_RE = re.compile(r"(?:^|/)ajax\.php$", re.IGNORECASE)

PAN_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
WAF_BODY_RE = re.compile(
    r"(?:just a moment\.\.\.|cf-browser-verification|challenge-platform|"
    r"attention required!\s*\|\s*cloudflare|__cf_chl_)",
    re.IGNORECASE,
)
PHP_ERROR_RE = re.compile(
    r"(?:Fatal error:|Parse error:|Warning:\s+[^\n]{1,120}\s+in\s+/|"
    r"Stack trace:|Uncaught\s+\w*Error|SQLSTATE\[|PDOException|mysqli_)",
    re.IGNORECASE,
)
MONEY_KEY_RE = re.compile(
    r"(?:total|subtotal|shipping|discount|price|amount|tax|fee|grand_total|order_total)",
    re.IGNORECASE,
)
SENSITIVE_STATE_KEY_RE = re.compile(
    r"(?:email|phone|address|street|city|zip|postal|first_?name|last_?name|"
    r"full_?name|customer|billing|shipping_address|transaction_id|prospect_?id)",
    re.IGNORECASE,
)
CURRENCY_RE = re.compile(r"\$\s*([0-9]{1,6}(?:\.[0-9]{1,2})?)")
EMAIL_REDACT_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
LONG_DIGITS_REDACT_RE = re.compile(r"\b\d{10,19}\b")
ERROR_JSON_KEY_RE = re.compile(r"(?:error|errors|denied|forbidden|invalid|unauthorized|csrf)", re.IGNORECASE)


class VerifierError(Exception):
    """Raised on unsafe configuration, invalid routes, PAN detection, or budget breach."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def luhn_valid(digits: str) -> bool:
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def contains_pan(text: str) -> bool:
    if not text:
        return False
    for m in PAN_CANDIDATE_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and luhn_valid(digits):
            return True
    return False


def validate_base_url(base_url: str) -> str:
    raw = base_url.strip().rstrip("/")
    u = urllib.parse.urlsplit(raw)
    if u.scheme not in {"http", "https"} or not u.hostname or u.username or u.password:
        raise VerifierError(f"Invalid --base-url (must be http(s)://host[:port] with no credentials): {base_url!r}")
    if u.query or u.fragment:
        raise VerifierError(f"--base-url must not include query or fragment: {base_url!r}")
    return raw


def normalize_path(path_str: str) -> str:
    p = path_str.strip()
    if not p:
        raise VerifierError("Empty request path")
    if "://" in p or p.startswith("//"):
        raise VerifierError(f"Path must be relative to --base-url, not an absolute URL: {p!r}")
    if not p.startswith("/"):
        p = "/" + p
    return p


def strip_query(path_str: str) -> str:
    return urllib.parse.urlsplit(path_str).path or "/"


def _has_commit_or_destructive_route(path_str: str) -> bool:
    decoded = urllib.parse.unquote(path_str)
    return bool(COMMIT_OR_DESTRUCTIVE_RE.search(path_str) or COMMIT_OR_DESTRUCTIVE_RE.search(decoded))


def _has_commit_action_param(params: dict[str, Any] | None) -> bool:
    if not params:
        return False
    for k, v in params.items():
        if str(k).strip().lower() not in {"method", "action"}:
            continue
        vals = v if isinstance(v, (list, tuple)) else [v]
        for item in vals:
            if COMMIT_ACTION_VALUE_RE.match(str(item).strip()):
                return True
    return False


def _validate_router_scope(norm_path: str) -> None:
    parsed = urllib.parse.urlsplit(norm_path)
    if UNSCOPED_AJAX_ROUTER_RE.search(urllib.parse.unquote(parsed.path)):
        methods = [m.strip() for m in urllib.parse.parse_qs(parsed.query, keep_blank_values=False).get("method", []) if m.strip()]
        if len(methods) != 1:
            raise VerifierError(
                f"Refusing unscoped router POST path {norm_path!r}; specify one explicit method "
                f"(e.g. '{parsed.path}?method=calculate')"
            )


def validate_allowed_post_paths(paths: list[str]) -> set[str]:
    allowed: set[str] = set()
    for raw in paths:
        norm = normalize_path(raw)
        if _has_commit_or_destructive_route(norm):
            raise VerifierError(f"Refusing to allowlist payment-commit or destructive POST path: {norm!r}")
        _validate_router_scope(norm)
        allowed.add(norm)
    return allowed


def _is_path_allowlisted(req_path: str, allowed_posts: set[str]) -> bool:
    """Match reviewed --allow-post entries; multiplexed ajax.php requires exact single-method match."""
    req_u = urllib.parse.urlsplit(req_path)
    req_base = req_u.path or "/"
    req_qs = urllib.parse.parse_qs(req_u.query, keep_blank_values=False)
    is_ajax_router = bool(UNSCOPED_AJAX_ROUTER_RE.search(urllib.parse.unquote(req_base)))
    if is_ajax_router:
        req_methods = [m.strip().lower() for m in req_qs.get("method", []) if m.strip()]
        if len(req_methods) != 1:
            return False

    for entry in allowed_posts:
        ent_u = urllib.parse.urlsplit(entry)
        ent_base = ent_u.path or "/"
        if ent_base != req_base:
            continue
        ent_qs = urllib.parse.parse_qs(ent_u.query, keep_blank_values=False)
        if is_ajax_router:
            ent_methods = [m.strip().lower() for m in ent_qs.get("method", []) if m.strip()]
            if len(ent_methods) != 1:
                continue
        if not ent_qs:
            return True
        if all(
            [v.strip().lower() for v in req_qs.get(k, [])] == [v.strip().lower() for v in vals]
            for k, vals in ent_qs.items()
        ):
            return True
    return False


def _redact_location(loc: str) -> str:
    if not loc:
        return ""
    u = urllib.parse.urlsplit(loc.strip())
    if u.scheme and u.netloc:
        return f"{u.scheme}://{u.netloc}{u.path or '/'}"
    return u.path or "/"


def _extract_money_values(body: str) -> dict[str, str]:
    """Extract numeric money-related fields from JSON (preferred) or currency tokens using Decimal."""
    extracted: dict[str, str] = {}
    try:
        parsed = json.loads(body)
    except Exception:
        parsed = None

    if isinstance(parsed, (dict, list)):
        def _walk(obj: Any, prefix: str = "") -> None:
            if isinstance(obj, dict):
                for k, v in obj.items():
                    key_path = f"{prefix}.{k}" if prefix else str(k)
                    if isinstance(v, (int, float)) and not isinstance(v, bool):
                        if MONEY_KEY_RE.search(str(k)):
                            extracted[key_path] = str(Decimal(str(v)).quantize(Decimal("0.01")))
                    elif isinstance(v, str) and MONEY_KEY_RE.search(str(k)):
                        cleaned = v.strip().lstrip("$").replace(",", "")
                        try:
                            extracted[key_path] = str(Decimal(cleaned).quantize(Decimal("0.01")))
                        except InvalidOperation:
                            pass
                    elif isinstance(v, (dict, list)):
                        _walk(v, key_path)
            elif isinstance(obj, list):
                for idx, item in enumerate(obj[:20]):
                    _walk(item, f"{prefix}[{idx}]")
        _walk(parsed)
        if extracted:
            return extracted

    # Fallback: first distinct currency tokens in HTML/text
    matches = CURRENCY_RE.findall(body)
    for idx, val in enumerate(matches[:6]):
        try:
            extracted[f"currency[{idx}]"] = str(Decimal(val).quantize(Decimal("0.01")))
        except InvalidOperation:
            continue
    return extracted


def _extract_json_keys(body: str) -> tuple[list[str], dict[str, Any] | None]:
    try:
        parsed = json.loads(body)
    except Exception:
        return [], None
    if not isinstance(parsed, dict):
        return [], None
    keys: list[str] = []

    def _collect(obj: Any, prefix: str = "") -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                kp = f"{prefix}.{k}" if prefix else str(k)
                keys.append(kp)
                if isinstance(v, dict):
                    _collect(v, kp)

    _collect(parsed)
    return sorted(set(keys)), parsed


def _extract_sensitive_value_hashes(parsed: dict[str, Any] | None) -> dict[str, str]:
    """Return short SHA-256 hashes of non-empty sensitive JSON scalar values (zero raw PII stored)."""
    hashes: dict[str, str] = {}
    if not isinstance(parsed, dict):
        return hashes

    def _walk(obj: Any, prefix: str = "") -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                kp = f"{prefix}.{k}" if prefix else str(k)
                if isinstance(v, dict):
                    _walk(v, kp)
                elif v is not None and not isinstance(v, (list, bool)):
                    val_str = str(v).strip()
                    if val_str and SENSITIVE_STATE_KEY_RE.search(kp):
                        hashes[kp] = hashlib.sha256(val_str.encode("utf-8")).hexdigest()[:12]

    _walk(parsed)
    return hashes


def _looks_like_json_error(parsed: dict[str, Any] | None) -> bool:
    if not parsed:
        return False
    if parsed.get("success") is False or parsed.get("ok") is False:
        return True
    status_val = str(parsed.get("status", "")).lower()
    if status_val in {"error", "fail", "failed", "denied", "unauthorized", "forbidden"}:
        return True
    for k, v in parsed.items():
        if ERROR_JSON_KEY_RE.search(str(k)) and v not in (None, False, "", [], {}):
            return True
    return False


class SafeRequester:
    """Fail-closed HTTP requester with strict budget, PAN block, and commit-route block."""

    def __init__(
        self,
        base_url: str,
        *,
        allowed_post_paths: set[str],
        http_proxy: str | None = None,
        extra_headers: dict[str, str] | None = None,
        timeout_seconds: float = 15.0,
        max_requests: int = 25,
    ) -> None:
        self.base_url = validate_base_url(base_url)
        self.allowed_post_paths = allowed_post_paths
        self.extra_headers = dict(extra_headers or {})
        self.timeout_seconds = timeout_seconds
        self.max_requests = min(max(1, max_requests), 50)
        self.requests_sent = 0

        handlers: list[Any] = [_NoRedirect()]
        if http_proxy:
            pu = urllib.parse.urlsplit(http_proxy.strip())
            if pu.scheme not in {"http", "https"} or not pu.hostname:
                raise VerifierError(f"Invalid --http-proxy URL: {http_proxy!r}")
            handlers.append(urllib.request.ProxyHandler({"http": http_proxy.strip(), "https": http_proxy.strip()}))
        else:
            handlers.append(urllib.request.ProxyHandler({}))
        self._opener = urllib.request.build_opener(*handlers)

    def send(
        self,
        method: str,
        path_str: str,
        *,
        params: dict[str, Any] | None = None,
        content_type: str = "form",
        cookie: str | None = None,
        strip_auth_headers: bool = False,
        expect_marker: str | None = None,
    ) -> dict[str, Any]:
        m = method.upper().strip()
        if m not in {"GET", "HEAD", "POST"}:
            raise VerifierError(f"Unsupported HTTP method {m!r}; only GET, HEAD, POST allowed")
        norm_path = normalize_path(path_str)

        if self.requests_sent >= self.max_requests:
            raise VerifierError(f"Request budget exhausted ({self.max_requests} requests max)")

        if _has_commit_or_destructive_route(norm_path) or _has_commit_action_param(params):
            raise VerifierError(f"Refusing to touch payment-commit or destructive path: {norm_path!r}")

        if m == "POST" and not _is_path_allowlisted(norm_path, self.allowed_post_paths):
            hint_path = norm_path if UNSCOPED_AJAX_ROUTER_RE.search(strip_query(norm_path)) else strip_query(norm_path)
            raise VerifierError(
                f"Refusing POST to non-allowlisted path {norm_path!r}; pass --allow-post {hint_path}"
            )

        if m == "POST" and UNSCOPED_AJAX_ROUTER_RE.search(urllib.parse.unquote(strip_query(norm_path))) and params:
            qs_methods = [x.strip().lower() for x in urllib.parse.parse_qs(urllib.parse.urlsplit(norm_path).query).get("method", []) if x.strip()]
            for k, v in params.items():
                if str(k).strip().lower() == "method":
                    body_vals = [str(x).strip().lower() for x in (v if isinstance(v, (list, tuple)) else [v]) if str(x).strip()]
                    if not body_vals or set(body_vals) != set(qs_methods):
                        raise VerifierError(
                            f"Refusing POST body 'method' override on ajax.php router ({body_vals!r} != {qs_methods!r})"
                        )

        body_bytes: bytes | None = None
        headers: dict[str, str] = {"User-Agent": DEFAULT_UA, "Accept": "application/json, text/html;q=0.9, */*;q=0.8"}
        for hk, hv in self.extra_headers.items():
            if strip_auth_headers and hk.lower() in {"cookie", "authorization", "x-csrf-token", "x-xsrf-token"}:
                continue
            headers[hk] = hv
        if cookie and not strip_auth_headers:
            # Remove any case-variant Cookie header before setting explicit cookie
            for existing in [k for k in headers if k.lower() == "cookie"]:
                del headers[existing]
            headers["Cookie"] = cookie

        full_url = f"{self.base_url}{norm_path}"
        if m == "POST":
            payload = params or {}
            if content_type == "json":
                encoded = json.dumps(payload, sort_keys=True)
                headers["Content-Type"] = "application/json"
            else:
                encoded = urllib.parse.urlencode(payload, doseq=True)
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            if contains_pan(encoded) or contains_pan(norm_path):
                raise VerifierError("Refusing outgoing request containing Luhn-valid PAN digits")
            body_bytes = encoded.encode("utf-8")
        else:
            if params:
                qs = urllib.parse.urlencode(params, doseq=True)
                sep = "&" if "?" in full_url else "?"
                full_url = f"{full_url}{sep}{qs}"
            if contains_pan(full_url):
                raise VerifierError("Refusing outgoing GET containing Luhn-valid PAN digits")

        self.requests_sent += 1
        req = urllib.request.Request(full_url, data=body_bytes, headers=headers, method=m)
        try:
            with self._opener.open(req, timeout=self.timeout_seconds) as resp:
                status = int(resp.status)
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                raw = resp.read(2 * 1024 * 1024)
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
            resp_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            raw = exc.read(2 * 1024 * 1024) if exc.fp else b""
        except urllib.error.URLError as exc:
            raise VerifierError(f"Network error contacting {self.base_url}{strip_query(norm_path)}: {exc.reason}") from exc

        text = raw.decode("utf-8", errors="replace")
        waf = (
            "challenge" in resp_headers.get("cf-mitigated", "").lower()
            or bool(WAF_BODY_RE.search(text))
        )
        json_keys, parsed_json = _extract_json_keys(text)
        sensitive_hashes = _extract_sensitive_value_hashes(parsed_json)
        marker_matched = bool(expect_marker and expect_marker in text)
        return {
            "method": m,
            "path": strip_query(norm_path),
            "status": status,
            "content_type": resp_headers.get("content-type", ""),
            "location": _redact_location(resp_headers.get("location", "")),
            "body_bytes": len(raw),
            "body_sha256": hashlib.sha256(raw).hexdigest()[:16],
            "waf_challenge": waf,
            "php_error_detected": bool(PHP_ERROR_RE.search(text)),
            "money_values": _extract_money_values(text),
            "json_keys": json_keys,
            "json_is_error": _looks_like_json_error(parsed_json),
            "sensitive_keys": [k for k in json_keys if SENSITIVE_STATE_KEY_RE.search(k)],
            "sensitive_value_hashes": sensitive_hashes,
            "marker_matched": marker_matched,
        }


def run_readonly_reachability(
    requester: SafeRequester,
    candidate_paths: list[str],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Check read-only reachability of `_inc/*.php` / sibling helpers against a randomized 404/WAF control."""
    ctrl_path = f"/__cirrus_ctrl_{secrets.token_hex(6)}.php"
    ctrl = requester.send("GET", ctrl_path)

    result: dict[str, Any] = {
        "control": {
            "path": ctrl_path,
            "status": ctrl["status"],
            "body_bytes": ctrl["body_bytes"],
            "body_sha256": ctrl["body_sha256"],
            "waf_challenge": ctrl["waf_challenge"],
        },
        "waf_blocked": ctrl["waf_challenge"],
        "checks": [],
    }
    findings: list[dict[str, Any]] = []
    if ctrl["waf_challenge"]:
        return result, findings

    ctrl_ct = ctrl["content_type"].split(";")[0].strip().lower()
    seen: set[str] = set()
    for raw_path in candidate_paths:
        norm = normalize_path(raw_path)
        if norm in seen or _has_commit_or_destructive_route(norm):
            continue
        seen.add(norm)
        resp = requester.send("GET", norm)
        resp_ct = resp["content_type"].split(";")[0].strip().lower()

        same_as_control = (
            resp["status"] == ctrl["status"]
            and resp_ct == ctrl_ct
            and not resp["php_error_detected"]
            and not (resp["sensitive_keys"] and not resp["json_is_error"])
            and (
                resp["body_sha256"] == ctrl["body_sha256"]
                or abs(resp["body_bytes"] - ctrl["body_bytes"]) <= 32
            )
        )

        if resp["waf_challenge"]:
            verdict = "waf_blocked"
        elif resp["status"] in (403, 404, 410):
            verdict = "not_exposed"
        elif same_as_control:
            verdict = "matches_404_control"
        elif resp["php_error_detected"]:
            verdict = "confirmed_php_error_disclosure"
        elif 200 <= resp["status"] < 300 and resp["sensitive_keys"] and not resp["json_is_error"]:
            verdict = "confirmed_sensitive_json_reachable"
        elif 200 <= resp["status"] < 300:
            verdict = "confirmed_directly_reachable"
        else:
            verdict = "distinct_non_200"

        entry = {
            "path": strip_query(norm),
            "verdict": verdict,
            "status": resp["status"],
            "body_bytes": resp["body_bytes"],
            "body_sha256": resp["body_sha256"],
            "php_error_detected": resp["php_error_detected"],
            "sensitive_keys": resp["sensitive_keys"],
            "location": resp["location"],
        }
        result["checks"].append(entry)

        if verdict == "confirmed_sensitive_json_reachable":
            findings.append(
                {
                    "tier": "tier1",
                    "title": f"Unauthenticated helper endpoint returns structured state keys ({strip_query(norm)})",
                    "evidence_status": "confirmed",
                    "severity": "high",
                    "reach": "unauthenticated GET",
                    "details": (
                        f"GET {strip_query(norm)} returned HTTP {resp['status']} ({resp['body_bytes']}B, sha256={resp['body_sha256']}) "
                        f"distinct from randomized control ({ctrl['status']}/{ctrl['body_bytes']}B), exposing JSON keys: "
                        f"{', '.join(resp['sensitive_keys'])}."
                    ),
                    "caveat": "Values are redacted in trace; verify whether returned records reflect synthetic/empty defaults or live buyer state.",
                }
            )
        elif verdict == "confirmed_php_error_disclosure":
            findings.append(
                {
                    "tier": "tier2",
                    "title": f"Direct helper request discloses PHP error/stack details ({strip_query(norm)})",
                    "evidence_status": "confirmed",
                    "severity": "medium",
                    "reach": "unauthenticated GET",
                    "details": (
                        f"GET {strip_query(norm)} returned HTTP {resp['status']} ({resp['body_bytes']}B) with PHP runtime error markers, "
                        f"distinct from randomized control ({ctrl['status']}/{ctrl['body_bytes']}B)."
                    ),
                    "caveat": "Confirm whether internal file paths or database details are exposed in production.",
                }
            )
        elif verdict == "confirmed_directly_reachable":
            findings.append(
                {
                    "tier": "tier2",
                    "title": f"Internal helper endpoint directly reachable via GET ({strip_query(norm)})",
                    "evidence_status": "confirmed",
                    "severity": "low-medium (inspect function)",
                    "reach": "unauthenticated GET",
                    "details": (
                        f"GET {norm} returned HTTP {resp['status']} ({resp['body_bytes']}B, sha256={resp['body_sha256']}), "
                        f"distinct from randomized control ({ctrl['status']}/{ctrl['body_bytes']}B)."
                    ),
                    "caveat": "Direct reachability alone is low severity unless the endpoint mutates state or leaks cross-session data.",
                }
            )

    return result, findings


def _find_money_deltas(
    base_vals: dict[str, str],
    mut_vals: dict[str, str],
) -> list[dict[str, str]]:
    deltas: list[dict[str, str]] = []
    for k in sorted(set(base_vals) & set(mut_vals)):
        try:
            b = Decimal(base_vals[k])
            m = Decimal(mut_vals[k])
        except InvalidOperation:
            continue
        if b != m:
            deltas.append({"field": k, "baseline": str(b), "mutated": str(m), "delta": str(m - b)})
    return deltas


CRM_PATH_RE = re.compile(
    r"(?:new_prospect|incomplete\.php|downsell|upsell|lead[-_]?capture|abandoned)",
    re.IGNORECASE,
)


def run_precommit_diffs(
    requester: SafeRequester,
    specs: list[dict[str, Any]],
    *,
    default_cookie: str | None = None,
    default_session_b_cookie: str | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Run deterministic baseline vs. mutated pre-commit checks and emit structured findings."""
    results: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    for idx, spec in enumerate(specs, 1):
        name = str(spec.get("name") or f"diff-check-{idx}")
        method = str(spec.get("method", "POST")).upper()
        path_str = normalize_path(str(spec["path"]))
        content_type = str(spec.get("content_type", "form")).lower()
        check_kind = str(spec.get("check_kind", "price_authority")).lower()
        baseline_params = dict(spec.get("baseline_params") or {})
        mutated_params = dict(spec.get("mutated_params") or {})
        cookie = spec.get("cookie") if spec.get("cookie") is not None else default_cookie
        session_b_cookie = (
            spec.get("session_b_cookie")
            if spec.get("session_b_cookie") is not None
            else default_session_b_cookie
        )
        compare_no_cookie = bool(spec.get("compare_without_cookie", False))
        effective_mutated = mutated_params if mutated_params else baseline_params

        session_a_marker = str(spec.get("session_a_marker") or "").strip() or None

        if check_kind == "dual_session_ownership":
            if not cookie or not session_b_cookie:
                raise VerifierError(
                    f"dual_session_ownership spec {name!r} requires both Session A cookie (--cookie) and Session B cookie (--session-b-cookie)"
                )
            if cookie.strip() == session_b_cookie.strip():
                raise VerifierError(
                    f"dual_session_ownership spec {name!r} requires two distinct session cookies (Session A != Session B)"
                )
            if mutated_params and mutated_params != baseline_params:
                raise VerifierError(
                    f"dual_session_ownership spec {name!r} must hold request parameters fixed between Session A and Session B"
                )
            base_resp = requester.send(
                method,
                path_str,
                params=baseline_params,
                content_type=content_type,
                cookie=cookie,
                expect_marker=session_a_marker,
            )
            mut_resp = requester.send(
                method,
                path_str,
                params=baseline_params,
                content_type=content_type,
                cookie=session_b_cookie,
                strip_auth_headers=False,
                expect_marker=session_a_marker,
            )
        else:
            has_diff_axis = compare_no_cookie or (effective_mutated != baseline_params)
            if not has_diff_axis:
                raise VerifierError(
                    f"Diff spec {name!r} has identical baseline and mutated inputs with compare_without_cookie=False"
                )
            base_resp = requester.send(
                method,
                path_str,
                params=baseline_params,
                content_type=content_type,
                cookie=cookie,
            )
            mut_cookie = None if compare_no_cookie else cookie
            mut_resp = requester.send(
                method,
                path_str,
                params=effective_mutated,
                content_type=content_type,
                cookie=mut_cookie,
                strip_auth_headers=compare_no_cookie,
            )

        base_ok = 200 <= base_resp["status"] < 300 and not base_resp["json_is_error"]
        mut_ok = 200 <= mut_resp["status"] < 300 and not mut_resp["json_is_error"]

        if base_resp["waf_challenge"] or mut_resp["waf_challenge"]:
            verdict = "waf_blocked"
            deltas: list[dict[str, str]] = []
        elif check_kind == "price_authority":
            deltas = _find_money_deltas(base_resp["money_values"], mut_resp["money_values"])
            decreased = any(Decimal(d["delta"]) < 0 for d in deltas)
            if not base_ok:
                verdict = "baseline_failed"
            elif mut_ok and decreased:
                verdict = "confirmed_server_trusted_delta"
                delta_str = "; ".join(f"{d['field']}: {d['baseline']} -> {d['mutated']}" for d in deltas)
                findings.append(
                    {
                        "tier": "tier1",
                        "title": f"Server accepted mutated client pricing/shipping field ({name})",
                        "evidence_status": "confirmed",
                        "severity": "critical",
                        "reach": "unauthenticated pre-commit checkout route",
                        "details": (
                            f"{method} {strip_query(path_str)} baseline HTTP {base_resp['status']} (sha256={base_resp['body_sha256']}) "
                            f"vs mutated HTTP {mut_resp['status']} (sha256={mut_resp['body_sha256']}). "
                            f"Authoritative response delta: {delta_str}."
                        ),
                        "caveat": "Verified strictly on pre-commit calculation/quote route ($0 charged). Confirm payment gateway handoff uses the same server state.",
                    }
                )
            elif mut_resp["status"] >= 400 or mut_resp["json_is_error"]:
                verdict = "server_recomputed_or_rejected"
            elif base_resp["money_values"] and (set(base_resp["money_values"]) & set(mut_resp["money_values"])) and not deltas:
                verdict = "server_recomputed_or_rejected"
            elif base_resp["body_sha256"] != mut_resp["body_sha256"]:
                verdict = "inconclusive_body_delta"
                findings.append(
                    {
                        "tier": "tier2",
                        "title": f"Pre-commit response changed on mutated pricing input ({name})",
                        "evidence_status": "lead",
                        "severity": "high (if total trusted)",
                        "reach": "pre-commit checkout route",
                        "details": (
                            f"{method} {strip_query(path_str)} changed body hash ({base_resp['body_sha256']} -> {mut_resp['body_sha256']}, "
                            f"HTTP {base_resp['status']} -> {mut_resp['status']}) without a comparable currency field."
                        ),
                        "caveat": "Inspect response delta manually to confirm whether server accepted or rejected the mutated amount.",
                    }
                )
            else:
                verdict = "server_recomputed_or_rejected"
        elif check_kind == "csrf_or_session":
            deltas = []
            mut_ct = mut_resp["content_type"].split(";")[0].strip().lower()
            is_html_2xx = mut_ct in {"text/html", "application/xhtml+xml"}
            has_structured_ok = bool(mut_resp["json_keys"]) and not is_html_2xx
            if not base_ok:
                verdict = "baseline_failed"
            elif mut_ok and has_structured_ok:
                verdict = "confirmed_missing_csrf_or_session_guard"
                findings.append(
                    {
                        "tier": "tier2",
                        "title": f"Pre-commit state route accepted request without CSRF/session binding ({name})",
                        "evidence_status": "confirmed",
                        "severity": "medium-high",
                        "reach": "cross-site or unbound session",
                        "details": (
                            f"{method} {strip_query(path_str)} returned structured JSON both with baseline context "
                            f"(HTTP {base_resp['status']}, sha256={base_resp['body_sha256']}) and with mutated/unauthenticated "
                            f"context (HTTP {mut_resp['status']}, sha256={mut_resp['body_sha256']}, keys={', '.join(mut_resp['json_keys'][:6])})."
                        ),
                        "caveat": "Verified on reviewed pre-commit route with synthetic markers; confirm whether final card-on-file charge enforces additional server-side binding.",
                    }
                )
            elif mut_ok:
                verdict = "inconclusive_non_json_2xx"
                findings.append(
                    {
                        "tier": "tier2",
                        "title": f"Pre-commit route returned generic 2xx without structured state confirmation ({name})",
                        "evidence_status": "lead",
                        "severity": "medium (verify state change)",
                        "reach": "cross-site or unbound session",
                        "details": (
                            f"{method} {strip_query(path_str)} returned HTTP {mut_resp['status']} ({mut_ct or 'unknown'}, "
                            f"sha256={mut_resp['body_sha256']}) without structured JSON confirmation keys."
                        ),
                        "caveat": "Generic 2xx HTML or text does not prove a state transition occurred; inspect server trace or response body before confirming.",
                    }
                )
            else:
                verdict = "protected"
        elif check_kind == "state_ownership":
            deltas = []
            if not base_ok:
                verdict = "baseline_failed"
            elif mut_ok and mut_resp["sensitive_keys"]:
                verdict = "confirmed_unauthenticated_state_read"
                findings.append(
                    {
                        "tier": "tier1",
                        "title": f"State/prefill route returned structured buyer fields without session match ({name})",
                        "evidence_status": "confirmed",
                        "severity": "high",
                        "reach": "depends on identifier entropy",
                        "details": (
                            f"{method} {strip_query(path_str)} returned HTTP {mut_resp['status']} (sha256={mut_resp['body_sha256']}) "
                            f"without matching session cookie, returning keys: {', '.join(mut_resp['sensitive_keys'])}."
                        ),
                        "caveat": "Tested with synthetic marker only (values redacted); assess identifier predictability for real-world impact.",
                    }
                )
            else:
                verdict = "protected"
        elif check_kind == "dual_session_ownership":
            deltas = []
            base_hashes = base_resp.get("sensitive_value_hashes") or {}
            mut_hashes = mut_resp.get("sensitive_value_hashes") or {}
            shared_sensitive_keys = sorted(
                k for k, h in base_hashes.items() if k in mut_hashes and mut_hashes[k] == h
            )
            if not base_ok:
                verdict = "baseline_failed"
            elif session_a_marker and not base_resp.get("marker_matched"):
                verdict = "inconclusive"
            elif mut_ok and (
                (session_a_marker and mut_resp.get("marker_matched"))
                or (not session_a_marker and bool(shared_sensitive_keys))
            ):
                verdict = "confirmed_cross_session_exposure"
                evidence_note = (
                    " Session B received Session A's synthetic ownership marker."
                    if session_a_marker and mut_resp.get("marker_matched")
                    else f" Session B received identical hashed values for Session A keys: {', '.join(shared_sensitive_keys)}."
                )
                findings.append(
                    {
                        "tier": "tier1",
                        "title": f"Cross-session state exposure between isolated sessions ({name})",
                        "evidence_status": "confirmed",
                        "severity": "high",
                        "reach": "any authenticated or active checkout session",
                        "details": (
                            f"{method} {strip_query(path_str)} verified with two isolated operator sessions: "
                            f"Session A HTTP {base_resp['status']} (sha256={base_resp['body_sha256']}) vs "
                            f"Session B HTTP {mut_resp['status']} (sha256={mut_resp['body_sha256']}).{evidence_note}"
                        ),
                        "caveat": "Verified strictly between two synthetic operator-owned sessions (zero third-party customer records accessed).",
                    }
                )
            elif not mut_ok or (base_hashes and mut_hashes and not shared_sensitive_keys) or (session_a_marker and not mut_resp.get("marker_matched")):
                verdict = "protected"
            else:
                verdict = "inconclusive"
        else:
            raise VerifierError(f"Unknown check_kind {check_kind!r} in diff spec {name!r}")

        results.append(
            {
                "name": name,
                "check_kind": check_kind,
                "method": method,
                "path": strip_query(path_str),
                "verdict": verdict,
                "money_deltas": deltas,
                "baseline": {
                    "status": base_resp["status"],
                    "body_bytes": base_resp["body_bytes"],
                    "body_sha256": base_resp["body_sha256"],
                    "money_values": base_resp["money_values"],
                    "json_keys": base_resp["json_keys"],
                    "json_is_error": base_resp["json_is_error"],
                },
                "mutated": {
                    "status": mut_resp["status"],
                    "body_bytes": mut_resp["body_bytes"],
                    "body_sha256": mut_resp["body_sha256"],
                    "money_values": mut_resp["money_values"],
                    "json_keys": mut_resp["json_keys"],
                    "json_is_error": mut_resp["json_is_error"],
                    "sensitive_keys": mut_resp["sensitive_keys"],
                },
            }
        )

    return results, findings


def emit_template_from_surface(
    surface: dict[str, Any],
    *,
    include_crm_checks: bool = False,
    xhr_flows: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Generate a reviewable diff-spec template from `attack-surface.json` and optional `xhr-flows.json`.

    By default keeps checks strictly zero-CRM-footprint (read-only `_inc/`
    reachability, non-CRM pricing math, and read-only prefill lookups). Pass
    `include_crm_checks=True` only when intentionally testing prospect /
    abandoned-cart capture paths.
    """
    pages = [
        p for p in (surface.get("pages") or [])
        if p.get("waf_status") == "none" and p.get("page_status", "live") == "live"
    ]
    readonly_paths: list[str] = []
    checks: list[dict[str, Any]] = []
    optional_crm_checks: list[dict[str, Any]] = []
    seen_checks: set[tuple[str, str]] = set()

    # 1. Observed real XHR/fetch pre-commit flows take precedence (zero guessing!)
    for flow in xhr_flows or []:
        if not isinstance(flow, dict):
            continue
        f_method = str(flow.get("method", "GET")).upper()
        f_path_raw = str(flow.get("url_path") or "").strip()
        if not f_path_raw or f_method not in {"GET", "POST"}:
            continue
        try:
            f_path = normalize_path(f_path_raw)
        except VerifierError:
            continue
        if _has_commit_or_destructive_route(f_path):
            continue
        sample = dict(flow.get("sample_non_sensitive_params") or {})
        money_keys = [k for k in sample if MONEY_KEY_RE.search(str(k))]
        if money_keys:
            target_field = money_keys[0]
            mutated = dict(sample)
            mutated[target_field] = "0.01"
            base_p = strip_query(f_path)
            if UNSCOPED_AJAX_ROUTER_RE.search(urllib.parse.unquote(base_p)):
                f_methods = [m.strip() for m in urllib.parse.parse_qs(urllib.parse.urlsplit(f_path).query).get("method", []) if m.strip()]
                emit_path = f"{base_p}?method={f_methods[0]}" if len(f_methods) == 1 else base_p
            else:
                emit_path = base_p
            key = ("price_authority", emit_path)
            if key not in seen_checks:
                seen_checks.add(key)
                entry = {
                    "name": f"Observed XHR pricing/shipping check ({emit_path})",
                    "check_kind": "price_authority",
                    "method": f_method,
                    "path": emit_path,
                    "content_type": "json" if "json" in str(flow.get("content_type", "")).lower() else "form",
                    "baseline_params": sample,
                    "mutated_params": mutated,
                }
                if CRM_PATH_RE.search(f_path) and not include_crm_checks:
                    optional_crm_checks.append(entry)
                else:
                    checks.append(entry)

    for p in pages:
        endpoints = p.get("endpoints") or {}
        for inc in endpoints.get("inc_or_api_files") or []:
            norm = normalize_path(inc)
            if not _has_commit_or_destructive_route(norm) and norm not in readonly_paths:
                readonly_paths.append(norm)

        engine = p.get("engine_type", "unknown")
        money = p.get("money_fields") or []
        ajax_methods = endpoints.get("ajax_methods") or []

        if engine == "konnektive-php-shell" and any("downsell" in m.lower() for m in ajax_methods):
            key = ("csrf_or_session", "/ajax.php?method=downsell1")
            if key not in seen_checks:
                seen_checks.add(key)
                crm_check = {
                    "name": "Engine B downsell1 session/CSRF binding check (touches CRM prospect path)",
                    "check_kind": "csrf_or_session",
                    "method": "POST",
                    "path": "/ajax.php?method=downsell1",
                    "content_type": "form",
                    "baseline_params": {"prospectId": "qa_test_01"},
                    "mutated_params": {"prospectId": "qa_test_01"},
                    "compare_without_cookie": True,
                }
                if include_crm_checks:
                    checks.append(crm_check)
                else:
                    optional_crm_checks.append(crm_check)
        if engine == "konnektive-php-shell" and money:
            key = ("price_authority", "/ajax.php?method=calculate")
            if key not in seen_checks:
                seen_checks.add(key)
                checks.append(
                    {
                        "name": "Engine B client price/shipping override lead (replace path with observed pre-commit route)",
                        "check_kind": "price_authority",
                        "method": "POST",
                        "path": "/ajax.php?method=calculate",
                        "content_type": "form",
                        "baseline_params": {money[0]: "19.99"},
                        "mutated_params": {money[0]: "0.01"},
                    }
                )
        for inc in endpoints.get("inc_or_api_files") or []:
            if "prefill" in inc.lower():
                norm = normalize_path(inc)
                key = ("state_ownership", norm)
                if key not in seen_checks:
                    seen_checks.add(key)
                    checks.append(
                        {
                            "name": f"Engine A prefill session ownership check ({norm})",
                            "check_kind": "state_ownership",
                            "method": "GET",
                            "path": norm,
                            "baseline_params": {"transaction_id": "qa_txn_01"},
                            "mutated_params": {"transaction_id": "qa_txn_01"},
                            "compare_without_cookie": True,
                        }
                    )

    return {
        "schema_version": "cirrus-diff-spec/v1",
        "note": (
            "Default template keeps zero CRM footprint (read-only + calculator checks only). "
            "Review every path before running; pass --allow-post for any POST path you explicitly authorize."
        ),
        "readonly_get_paths": sorted(readonly_paths),
        "precommit_checks": checks,
        "optional_crm_checks_disabled_by_default": optional_crm_checks,
    }


def _parse_headers(items: list[str]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for item in items:
        if ":" not in item:
            raise VerifierError(f"Invalid --header format (expected 'Name: Value'): {item!r}")
        name, value = item.split(":", 1)
        parsed[name.strip()] = value.strip()
    return parsed


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Deterministic pre-commit differential verifier for Cirrus.")
    ap.add_argument("--surface", default=None, help="Optional attack-surface.json (feeds read-only paths or --emit-template)")
    ap.add_argument("--xhr-flows", default=None, help="Optional xhr-flows.json recorded from a browser session (auto-seeds real endpoints in --emit-template)")
    ap.add_argument("--emit-template", default=None, help="Write a reviewable diff-spec.json from --surface and exit (zero network calls)")
    ap.add_argument("--include-crm-checks", action="store_true", help="Include opt-in CRM/prospect checks (e.g. downsell1 with qa_test_01) in --emit-template")
    ap.add_argument("--base-url", default=None, help="Authorized staging origin (e.g. http://127.0.0.1:8080)")
    ap.add_argument("--http-proxy", default=None, help="Optional explicit HTTP forward proxy URL")
    ap.add_argument("--diff-spec", default=None, help="JSON spec with readonly_get_paths and/or precommit_checks")
    ap.add_argument("--check-get", action="append", default=[], help="Extra read-only GET path(s) to check against 404 control")
    ap.add_argument("--allow-post", action="append", default=[], help="Explicitly reviewed non-commit POST path(s)")
    ap.add_argument("--header", action="append", default=[], help="Optional extra request header ('Name: Value'); never written to output")
    ap.add_argument("--cookie", default=None, help="Optional baseline Session A Cookie header value; never written to output")
    ap.add_argument("--session-b-cookie", default=None, help="Optional isolated Session B Cookie header value for dual_session_ownership checks; never written to output")
    ap.add_argument("--max-requests", type=int, default=25, help="Hard cap on total HTTP requests (default 25, max 50)")
    ap.add_argument("--timeout", type=float, default=15.0, help="Per-request timeout in seconds")
    ap.add_argument("--out", default=None, help="Output path for redacted verification trace JSON")
    ap.add_argument("--findings-out", default=None, help="Output path for active-findings.json (plugs into render_tiered_report.py --extra-findings)")
    args = ap.parse_args(argv)

    try:
        surface_data: dict[str, Any] | None = None
        if args.surface:
            sp = Path(args.surface)
            if not sp.exists():
                raise VerifierError(f"Missing --surface file: {sp}")
            surface_data = json.loads(sp.read_text(encoding="utf-8"))

        if args.emit_template:
            if not surface_data:
                raise VerifierError("--emit-template requires --surface")
            xhr_data: list[dict[str, Any]] | None = None
            if args.xhr_flows:
                xp = Path(args.xhr_flows)
                if not xp.exists():
                    raise VerifierError(f"Missing --xhr-flows file: {xp}")
                raw_xhr = json.loads(xp.read_text(encoding="utf-8"))
                xhr_data = raw_xhr.get("flows", raw_xhr) if isinstance(raw_xhr, dict) else raw_xhr
            tpl = emit_template_from_surface(
                surface_data,
                include_crm_checks=args.include_crm_checks,
                xhr_flows=xhr_data,
            )
            tp = Path(args.emit_template)
            tp.parent.mkdir(parents=True, exist_ok=True)
            tp.write_text(json.dumps(tpl, indent=2) + "\n", encoding="utf-8")
            print(json.dumps({"ok": True, "template_out": str(tp), "readonly_paths": len(tpl["readonly_get_paths"]), "checks": len(tpl["precommit_checks"])}))
            return 0

        if not args.base_url:
            raise VerifierError("--base-url is required unless using --emit-template")

        spec_data: dict[str, Any] = {}
        if args.diff_spec:
            dp = Path(args.diff_spec)
            if not dp.exists():
                raise VerifierError(f"Missing --diff-spec file: {dp}")
            spec_data = json.loads(dp.read_text(encoding="utf-8"))

        readonly_paths: list[str] = list(args.check_get or [])
        readonly_paths.extend(spec_data.get("readonly_get_paths") or [])
        if surface_data and not args.diff_spec and not args.check_get:
            for p in surface_data.get("pages") or []:
                if p.get("waf_status") == "none" and p.get("page_status", "live") == "live":
                    readonly_paths.extend((p.get("endpoints") or {}).get("inc_or_api_files") or [])

        allowed_posts = validate_allowed_post_paths(args.allow_post or [])
        extra_headers = _parse_headers(args.header or [])
        requester = SafeRequester(
            args.base_url,
            allowed_post_paths=allowed_posts,
            http_proxy=args.http_proxy,
            extra_headers=extra_headers,
            timeout_seconds=args.timeout,
            max_requests=args.max_requests,
        )

        all_findings: list[dict[str, Any]] = []
        readonly_report: dict[str, Any] | None = None
        if readonly_paths:
            readonly_report, ro_findings = run_readonly_reachability(requester, readonly_paths)
            all_findings.extend(ro_findings)

        diff_results: list[dict[str, Any]] = []
        precommit_specs = spec_data.get("precommit_checks") or []
        if precommit_specs:
            diff_results, pc_findings = run_precommit_diffs(
                requester,
                precommit_specs,
                default_cookie=args.cookie,
                default_session_b_cookie=args.session_b_cookie,
            )
            all_findings.extend(pc_findings)

        report = {
            "schema_version": "cirrus-precommit-diff/v1",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "requests_sent": requester.requests_sent,
            "max_requests": requester.max_requests,
            "readonly_reachability": readonly_report,
            "precommit_diffs": diff_results,
            "findings_count": len(all_findings),
        }

        if args.out:
            op = Path(args.out)
            op.parent.mkdir(parents=True, exist_ok=True)
            op.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

        if args.findings_out:
            fp = Path(args.findings_out)
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text(json.dumps(all_findings, indent=2) + "\n", encoding="utf-8")

        print(
            json.dumps(
                {
                    "ok": True,
                    "requests_sent": requester.requests_sent,
                    "findings_count": len(all_findings),
                    "readonly_waf_blocked": bool(readonly_report and readonly_report.get("waf_blocked")),
                    "verdicts": [d["verdict"] for d in diff_results],
                }
            )
        )
        return 0
    except VerifierError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
