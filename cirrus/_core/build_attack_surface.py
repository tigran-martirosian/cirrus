#!/usr/bin/env python3
"""Offline Cirrus attack-surface extractor, deep JS/CSP/replay auditor, and version differ.

Zero outbound network calls, zero LLM calls, Python stdlib only (`python -I` safe).

Reads locally captured files (headers, HTML, first-party JS, optional
dom-telemetry.json, funnel.har, jsluice-urls.json) from a capture directory and
builds a structured `attack-surface.json` with verbatim file:line evidence that
feeds directly into Cirrus HTML/SARIF reports, pre-commit verifiers, and MCP tools.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


def _load_tag_bundle_auditor():
    mod_path = Path(__file__).resolve().parent / "audit_tag_bundles.py"
    if not mod_path.exists():
        return None
    spec = spec_from_file_location("_cirrus_audit_tag_bundles", mod_path)
    if spec is None or spec.loader is None:
        return None
    mod = module_from_spec(spec)
    spec.loader.exec_module(mod)
    return getattr(mod, "audit_tag_bundles_from_har", None)


_AUDIT_TAG_BUNDLES = _load_tag_bundle_auditor()

# Known third-party vendor hosts filtered out of first-party endpoint maps.
THIRD_PARTY_VENDORS = (
    "js.stripe.com",
    "m.stripe.network",
    "maps.googleapis.com",
    "www.googletagmanager.com",
    "www.google-analytics.com",
    "connect.facebook.net",
    "analytics.tiktok.com",
    "cdn.segment.com",
    "static.hotjar.com",
    "hcaptcha.com",
    "js.hcaptcha.com",
    "www.gstatic.com",
    "pay.google.com",
    "www.paypal.com",
    "www.paypalobjects.com",
    "static.klaviyo.com",
)

# Stripe / wallet iframe subresources (isolated from top-level raw-card DOM).
WALLET_SUBRESOURCE_HOSTS = (
    "applepay.cdn-apple.com",
    "b.stripecdn.com",
    "m.stripe.network",
    "client.px-cloud.net",
    "hcaptcha.com",
    "js.hcaptcha.com",
    "newassets.hcaptcha.com",
    "pay.google.com",
    "www.gstatic.com",
    "hooks.stripe.com",
    "checkout.stripe.com",
)

PUBLIC_CDN_HOSTS = (
    "unpkg.com",
    "cdn.jsdelivr.net",
    "cdnjs.cloudflare.com",
    "ajax.googleapis.com",
    "code.jquery.com",
)

RAW_PAN_FIELD_RE = re.compile(
    r"^(?:card[_-]?number|creditcardnumber|cc[_-]?number|ccnum|pan)$",
    re.IGNORECASE,
)
RAW_CVV_FIELD_RE = re.compile(
    r"^(?:cvv|cvv2|cvc|cardsecuritycode|security[_-]?code|cc[_-]?cvv)$",
    re.IGNORECASE,
)
# Matches actual submitted form/API money field names (excludes hyphenated CSS classes).
MONEY_INPUT_RE = re.compile(
    r"^(?:campaigns\[[^\]]+\]\[price\]|custom\[shippingPrice\]|package_shipping_price\[[^\]]+\]|"
    r"custom\[couponPercentage\]|ShippingPrice|shipping_price|shippingId|dynamic_shipping_profile_id|"
    r"paytotal|custom_product_price|taxamounthide|taxratehide|"
    r"unit_price|unitPrice|grand_total|grandTotal|order_total|orderTotal|"
    r"discount_amount|coupon_percentage|couponPercentage)$",
    re.IGNORECASE,
)
JS_MONEY_KEY_RE = re.compile(
    r"""["'](campaigns\[[0-9]+\]\[price\]|custom\[shippingPrice\]|package_shipping_price\[[0-9]+\]|"""
    r"""custom\[couponPercentage\]|ShippingPrice|dynamic_shipping_profile_id|paytotal|"""
    r"""custom_product_price|taxamounthide|taxratehide)["']""",
    re.IGNORECASE,
)
STATE_ID_INPUT_RE = re.compile(
    r"^(?:transaction_id|prospectId|prospect_id|order_id|csrf[_-]?token|_token)$",
    re.IGNORECASE,
)
STATE_ID_JS_RE = re.compile(
    r"""\b(transaction_id|prospectId|prospect_id|csrf_token)\b""",
)
FLOAT_ARTIFACT_RE = re.compile(r"\b\d+\.\d{2}(?:00000\d+|99999\d+)\b")
WAF_HTML_RE = re.compile(
    r"(?:cf-browser-verification|challenges\.cloudflare\.com|attention required!\s*\|\s*cloudflare|"
    r"<title>\s*just a moment\.\.\.\s*</title>|_cf_chl_opt|aws waf captcha)",
    re.IGNORECASE,
)

PHP_ENDPOINT_RE = re.compile(r"""(?:["'`(=]|^)(/[A-Za-z0-9_./-]*\.php(?:\?[^"'`\s<>)]*)?)""")
AJAX_METHOD_RE = re.compile(r"""ajax\.php\?method=([A-Za-z0-9_.-]+)""", re.IGNORECASE)
AJAX_EXT_RE = re.compile(r"""ajax\.php/extensions/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)""", re.IGNORECASE)
AJAX_SUBPATH_RE = re.compile(r"""ajax\.php/(validate-coupon|downsell\d*|checkout|prospect|upsell\d*|new_order|refresh-csrf-token|get-refresh-token|set-ga-client-id)""", re.IGNORECASE)
INC_PATH_RE = re.compile(r"""(?:_inc/|/1/api/)([A-Za-z0-9_.-]+\.php)""", re.IGNORECASE)
SCRIPT_TAG_RE = re.compile(r"""<script\b[^>]*>""", re.IGNORECASE)
SCRIPT_SRC_RE = re.compile(r"""<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
JS_CALL_SITE_RE = re.compile(
    r"""(?:fetch|\$\.(?:ajax|post|get)|axios\.(?:get|post))\s*\(\s*(?:\{\s*url\s*:\s*)?["'`]([^"'`\s)]{2,180})["'`]""",
    re.IGNORECASE,
)
UNPINNED_SCRIPT_RE = re.compile(
    r"(?:@latest|/latest/|gtm\.js|fbevents\.js|klaviyo\.js|analytics\.js|gtag/js|pixel\.js|snaptr|tiktok|hotjar|clarity\.ms|convertexperiments|heatmap|omnisnippet|DMCABadgeHelper|everflow|/static/array\.js)",
    re.IGNORECASE,
)
VERSIONED_URL_RE = re.compile(
    r"(?:/v?\d+\.\d+(?:\.\d+)?/|@\d+\.\d+|[.-]\d+\.\d+\.\d+\.(?:min\.)?js|[?&]v=[0-9a-f.]{3,})",
    re.IGNORECASE,
)
FORM_TAG_RE = re.compile(r"""<form\b[^>]*>""", re.IGNORECASE)
INPUT_TAG_RE = re.compile(r"""<(?:input|select)\b[^>]*>""", re.IGNORECASE)
ATTR_RE = re.compile(r"""\b([A-Za-z0-9_-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""")
VERSION_LABEL_RE = re.compile(r"""^(.*?)[-_]v(\d+)(?:$|[-_.].*$)""", re.IGNORECASE)

REPLAY_MASK_ATTRS = (
    "data-clarity-mask",
    "ph-no-capture",
    "heatmap-ignore",
    "data-hj-suppress",
    "fs-exclude",
    "data-private",
    "data-sentry-mask",
)

# Client library version patterns (stdlib offline equivalent of retire.js heuristics)
JQUERY_VERSION_RES = (
    re.compile(r"jQuery\s+(?:JavaScript\s+Library\s+)?v(\d+\.\d+\.\d+(?:-[A-Za-z0-9.]+)?)", re.IGNORECASE),
    re.compile(r"""jquery\s*[:=]\s*["'](\d+\.\d+\.\d+)["']""", re.IGNORECASE),
)
SELECT2_VERSION_RES = (
    re.compile(r"Select2\s+(\d+\.\d+\.\d+(?:-[A-Za-z0-9.]+)?)", re.IGNORECASE),
    re.compile(r"select2@(\d+\.\d+\.\d+(?:-[A-Za-z0-9.]+)?)", re.IGNORECASE),
)
INPUTMASK_VERSION_RE = re.compile(r"jquery\.inputmask(?:\.bundle)?\.js[\s\S]{0,80}?Version:\s*(\d+\.\d+\.\d+(?:-[A-Za-z0-9.]+)?)", re.IGNORECASE)
JQUERY_MASK_VERSION_RE = re.compile(r"jQuery\s+Mask\s+Plugin\s+v(\d+\.\d+\.\d+)", re.IGNORECASE)
SWIPER_VERSION_RE = re.compile(r"Swiper\s+(\d+\.\d+\.\d+)", re.IGNORECASE)
MATHJS_VERSION_RE = re.compile(r"mathjs\b[\s\S]{0,60}?(\d+\.\d+\.\d+)", re.IGNORECASE)
LODASH_VERSION_RE = re.compile(r"Lo-Dash\s+(\d+\.\d+\.\d+)|lodash\s+v?(\d+\.\d+\.\d+)", re.IGNORECASE)
BOOTSTRAP_VERSION_RE = re.compile(r"Bootstrap\s+v(\d+\.\d+\.\d+)", re.IGNORECASE)


class SurfaceError(Exception):
    """Raised when required capture inputs are missing or unreadable."""


def _parse_attrs(tag: str) -> dict[str, str]:
    attrs: dict[str, str] = {}
    for m in ATTR_RE.finditer(tag):
        key = m.group(1).lower()
        val = m.group(2) if m.group(2) is not None else (m.group(3) if m.group(3) is not None else (m.group(4) or ""))
        attrs[key] = val
    return attrs


def _line_number_at(text: str, pos: int) -> int:
    return text.count("\n", 0, max(0, pos)) + 1


def _snippet_around_line(text: str, line_no: int, before: int = 1, after: int = 2, max_chars: int = 420) -> str:
    lines = text.splitlines()
    if not lines:
        return ""
    start = max(0, line_no - 1 - before)
    end = min(len(lines), line_no + after)
    chunk = "\n".join(lines[start:end]).strip()
    if len(chunk) > max_chars:
        chunk = chunk[: max_chars - 3].rstrip() + "..."
    return chunk


def _redact_set_cookie(cookie: str) -> str:
    """Keep cookie name and flags intact while redacting any raw session token value."""
    parts = [p.strip() for p in cookie.split(";") if p.strip()]
    if not parts:
        return ""
    head = parts[0]
    if "=" in head:
        cname, _ = head.split("=", 1)
        head = f"{cname.strip()}=[REDACTED]"
    return "; ".join([head] + parts[1:])


def _parse_csp_directives(raw_csp: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    if not raw_csp or not raw_csp.strip():
        return directives
    for part in raw_csp.split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        name = tokens[0].lower()
        directives[name] = tokens[1:]
    return directives


def _audit_csp_policy(directives: dict[str, list[str]]) -> tuple[list[str], list[str]]:
    """Return `(weaknesses, public_cdn_hosts)` for a parsed CSP directive dictionary."""
    if not directives:
        return [], []
    weaknesses: list[str] = []
    public_cdns: set[str] = set()

    script_tokens = directives.get("script-src") or directives.get("default-src") or []
    connect_tokens = directives.get("connect-src") or directives.get("default-src") or []
    img_tokens = directives.get("img-src") or directives.get("default-src") or []

    if not script_tokens:
        weaknesses.append("missing_script_src_or_default_src")
    else:
        lower_s = [t.lower() for t in script_tokens]
        if "'unsafe-inline'" in lower_s:
            weaknesses.append("unsafe_inline_in_script_src")
        if "'unsafe-eval'" in lower_s:
            weaknesses.append("unsafe_eval_in_script_src")
        for tok in lower_s:
            for cdn in PUBLIC_CDN_HOSTS:
                if cdn in tok:
                    public_cdns.add(cdn)
        if public_cdns:
            weaknesses.append("public_cdn_in_script_src")

    if not connect_tokens:
        weaknesses.append("missing_connect_src_or_default_src")
    if "form-action" not in directives:
        weaknesses.append("missing_form_action")
    if img_tokens:
        lower_img = {t.lower() for t in img_tokens}
        if "https:" in lower_img or "*" in lower_img:
            weaknesses.append("wildcard_https_in_img_src")

    return weaknesses, sorted(public_cdns)


def _semver_tuple(ver: str) -> tuple[int, int, int]:
    m = re.match(r"(\d+)\.(\d+)(?:\.(\d+))?", ver.strip())
    if not m:
        return (0, 0, 0)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def parse_headers_text(raw: str) -> dict[str, Any]:
    """Parse raw `curl -D` response headers (handles redirect chains by taking final block)."""
    blocks = [b.strip() for b in re.split(r"\r?\n\r?\n", raw.strip()) if b.strip()]
    if not blocks:
        return {"status_code": None, "headers": {}, "set_cookies": []}
    final_block = blocks[-1]
    lines = final_block.splitlines()
    status_code: int | None = None
    if lines and lines[0].upper().startswith("HTTP/"):
        parts = lines[0].split()
        if len(parts) >= 2 and parts[1].isdigit():
            status_code = int(parts[1])
        header_lines = lines[1:]
    else:
        header_lines = lines

    headers: dict[str, str] = {}
    set_cookies: list[str] = []
    for line in header_lines:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        kl = k.strip().lower()
        val = v.strip()
        if kl == "set-cookie":
            set_cookies.append(val)
        else:
            headers[kl] = val
    return {"status_code": status_code, "headers": headers, "set_cookies": set_cookies}


def analyze_cookie_headers(parsed_headers: dict[str, Any]) -> dict[str, Any]:
    headers = parsed_headers.get("headers", {})
    set_cookies = parsed_headers.get("set_cookies", [])
    status = parsed_headers.get("status_code")

    cf_mitigated = headers.get("cf-mitigated", "")
    waf_status = "none"
    if "challenge" in cf_mitigated.lower() or (status == 403 and "cloudflare" in headers.get("server", "").lower() and cf_mitigated):
        waf_status = "cloudflare-challenge"

    phpsessid_missing: list[str] = []
    has_phpsessid = False
    redacted_cookies: list[str] = []
    for cookie in set_cookies:
        redacted_cookies.append(_redact_set_cookie(cookie))
        if cookie.lower().startswith("phpsessid="):
            has_phpsessid = True
            lower = cookie.lower()
            for flag in ("secure", "httponly", "samesite"):
                if flag not in lower:
                    phpsessid_missing.append(flag)

    enforced_csp_raw = headers.get("content-security-policy", "")
    ro_csp_raw = headers.get("content-security-policy-report-only", "")
    enforced_dirs = _parse_csp_directives(enforced_csp_raw)
    ro_dirs = _parse_csp_directives(ro_csp_raw)
    enforced_weaknesses, enforced_cdns = _audit_csp_policy(enforced_dirs)
    ro_weaknesses, ro_cdns = _audit_csp_policy(ro_dirs)

    enforced_restricts_scripts = bool("script-src" in enforced_dirs or "default-src" in enforced_dirs)
    enforced_restricts_connect = bool("connect-src" in enforced_dirs or "default-src" in enforced_dirs)
    enforced_restricts_img = bool("img-src" in enforced_dirs or "default-src" in enforced_dirs)
    enforced_has_form_action = "form-action" in enforced_dirs
    enforced_has_frame_ancestors = "frame-ancestors" in enforced_dirs
    enforced_illusion = bool(enforced_csp_raw.strip()) and not enforced_restricts_scripts

    missing_security_headers = [
        h
        for h in ("content-security-policy", "x-frame-options", "x-content-type-options")
        if h not in headers
    ]

    csp_combined_raw = f"{enforced_csp_raw} {ro_csp_raw}".strip()
    csp_hosts = sorted(
        {
            m.group(0).lower()
            for m in re.finditer(r"(?:[a-z0-9*-]+\.)+[a-z]{2,}", csp_combined_raw, re.IGNORECASE)
        }
    )

    sec_header_keys = (
        "content-security-policy",
        "content-security-policy-report-only",
        "strict-transport-security",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
    )
    raw_security_headers = {k: headers[k] for k in sec_header_keys if k in headers}

    return {
        "status_code": status,
        "waf_status": waf_status,
        "cloudflare_fronted": "cloudflare" in headers.get("server", "").lower() or "cf-ray" in headers,
        "has_phpsessid": has_phpsessid,
        "phpsessid_missing_flags": sorted(set(phpsessid_missing)),
        "cookie_lax_post_window": has_phpsessid and ("samesite" in phpsessid_missing),
        "missing_security_headers": missing_security_headers,
        "has_hsts": "strict-transport-security" in headers,
        "has_xfo": "x-frame-options" in headers or enforced_has_frame_ancestors,
        "has_nosniff": "nosniff" in headers.get("x-content-type-options", "").lower(),
        "has_referrer_policy": "referrer-policy" in headers,
        "has_permissions_policy": "permissions-policy" in headers,
        "csp_allowlist_hosts": csp_hosts,
        "raw_set_cookies": redacted_cookies,
        "raw_security_headers": raw_security_headers,
        "csp_analysis": {
            "has_enforced": bool(enforced_csp_raw.strip()),
            "has_report_only": bool(ro_csp_raw.strip()),
            "enforced_directives": enforced_dirs,
            "report_only_directives": ro_dirs,
            "enforced_restricts_scripts": enforced_restricts_scripts,
            "enforced_restricts_connect": enforced_restricts_connect,
            "enforced_restricts_img": enforced_restricts_img,
            "enforced_has_form_action": enforced_has_form_action,
            "enforced_has_frame_ancestors": enforced_has_frame_ancestors,
            "enforced_illusion": enforced_illusion,
            "enforced_weaknesses": enforced_weaknesses,
            "report_only_weaknesses": ro_weaknesses,
            "public_cdn_hosts_in_csp": sorted(set(enforced_cdns) | set(ro_cdns)),
        },
    }


def _is_third_party_src(src: str, target_host: str | None = None) -> bool:
    if not src.startswith(("http://", "https://", "//")):
        return False
    u = urlsplit("https:" + src if src.startswith("//") else src)
    host = (u.hostname or "").lower()
    if not host:
        return False
    if target_host and (host == target_host.lower() or host.endswith("." + target_host.lower())):
        return False
    return True


def _is_wallet_subresource_host(host: str) -> bool:
    h = host.lower()
    return any(h == w or h.endswith("." + w) for w in WALLET_SUBRESOURCE_HOSTS)


def _match_js_for_page(
    label: str,
    html: str,
    js_index: dict[str, tuple[str, str]],
    total_pages: int,
) -> list[tuple[str, str]]:
    """Attach only JS bundles actually referenced by this page (prevents cross-brand/engine bleed)."""
    if total_pages == 1:
        return list(js_index.values())

    script_srcs = SCRIPT_SRC_RE.findall(html)
    referenced_basenames = {
        Path(urlsplit(s).path).name.lower()
        for s in script_srcs
        if Path(urlsplit(s).path).name.lower().endswith(".js")
    }
    matched: list[tuple[str, str]] = []
    prefix_token = re.split(r"[-_.]", label.lower())[0]
    for fname_lower, pair in js_index.items():
        # Strip optional numeric capture prefix `001_` when matching against HTML src basenames
        unprefixed = re.sub(r"^\d{3}_", "", fname_lower)
        if fname_lower in referenced_basenames or unprefixed in referenced_basenames:
            matched.append(pair)
            continue
        if prefix_token and fname_lower.startswith(prefix_token + "_"):
            stripped = fname_lower[len(prefix_token) + 1 :]
            if stripped in referenced_basenames:
                matched.append(pair)
    return matched


def _classify_script_host(host: str, path: str = "") -> str:
    h = host.lower()
    p = path.lower()
    if any(k in h for k in ("stripe", "paypal", "braintree", "adyen", "pay.google")):
        return "payment"
    if any(k in h for k in ("clarity", "heatmap", "hotjar", "fullstory", "logrocket", "mouseflow", "posthog")) or "/static/array.js" in p or "dead-clicks-autocapture" in p:
        return "session-replay"
    if any(k in h for k in ("convertexperiments", "optimizely", "vwo.com", "abtasty")):
        return "ab-testing"
    if any(k in h for k in ("googletagmanager", "google-analytics", "segment", "amplitude", "mixpanel")):
        return "analytics"
    if any(k in h for k in ("facebook", "tiktok", "doubleclick", "googlesyndication", "snapchat", "bing", "taboola", "outbrain", "everflow")) or "everflow" in p or "trk." in h:
        return "ads-affiliate"
    if any(k in h for k in ("klaviyo", "intercom", "zendesk", "hubspot", "attentive", "omnisend", "omnisnippet")):
        return "marketing-crm"
    if any(k in h for k in ("s3.amazonaws.com", ".s3.", "dmca.com")):
        return "promo-badge"
    if any(k in h for k in ("unpkg.com", "jsdelivr.net", "cdnjs.cloudflare.com", "ajax.googleapis.com", "code.jquery.com")):
        return "public-cdn"
    if any(k in h for k in ("hcaptcha", "recaptcha", "cloudflare", "gstatic", "googleapis", "instant.page")):
        return "platform-utility"
    return "third-party"


def _script_hosting_flags(host: str, src: str) -> list[str]:
    h = host.lower()
    s = src.lower()
    flags: list[str] = []
    if "s3.amazonaws.com" in h or ".s3." in h:
        flags.append("public-s3")
    if any(cdn in h for cdn in PUBLIC_CDN_HOSTS):
        flags.append("public-cdn")
    if any(k in h for k in ("convertexperiments", "optimizely", "vwo.com", "abtasty")):
        flags.append("ab-test")
    if any(k in h for k in ("clarity.ms", "heatmap.com", "hotjar.com", "fullstory.com", "posthog", "mouseflow", "luckyorange")) or "/static/array.js" in s or "dead-clicks-autocapture" in s:
        flags.append("session-replay")
    if any(k in h for k in ("googletagmanager", "tiqcdn", "segment.com")):
        flags.append("tag-manager")
    if any(k in h for k in ("dmca.com", "mcafeesecure", "trustedsite")):
        flags.append("trust-badge")
    if any(k in h for k in ("everflow", "hasoffers")) or "everflow" in s or "trk." in h:
        flags.append("affiliate-tracker")
    if any(k in h for k in ("klaviyo", "omnisnippet", "omnisend", "facebook.net", "fbevents")):
        flags.append("marketing-onsite")
    if "select2@4.1.0-rc" in s or "-rc." in s:
        flags.append("prerelease-rc")
    return flags


def _extract_vendor_account(host: str, src: str) -> str | None:
    h = host.lower()
    if "convertexperiments" in h:
        m = re.search(r"/js/(\d+-\d+)\.js", src)
        if m:
            return f"convert:{m.group(1)}"
    if "clarity.ms" in h:
        m = re.search(r"/tag/([A-Za-z0-9_-]{5,})", src)
        if m:
            return f"clarity:{m.group(1)}"
    if "googletagmanager.com" in h:
        m = re.search(r"[?&]id=((?:GTM|G|AW)-[A-Za-z0-9]+)", src)
        if m:
            return f"gtm:{m.group(1)}"
    if "klaviyo.com" in h:
        m = re.search(r"[?&]company_id=([A-Za-z0-9_-]+)", src)
        if m:
            return f"klaviyo:{m.group(1)}"
    return None


def _build_pci_script_inventory(
    html: str,
    target_host: str | None,
    dom_scripts: list[dict[str, Any]] | None = None,
    har_scripts: list[dict[str, str]] | None = None,
) -> tuple[list[dict[str, Any]], int, int]:
    """Build static + runtime (DOM & HAR) top-level 3P script inventory.

    Returns `(inventory, static_3p_count, runtime_dom_3p_count)`.
    """
    by_key: dict[tuple[str, str], dict[str, Any]] = {}
    static_srcs: set[str] = set()

    def _upsert(src: str, integrity: str, source_tag: str, raw_tag: str, unpinned_hint: bool = False) -> None:
        parsed = urlsplit("https:" + src if src.startswith("//") else src)
        host = (parsed.hostname or "").lower()
        if not host or _is_wallet_subresource_host(host):
            return
        path_val = parsed.path or "/"
        unpinned = unpinned_hint or bool(UNPINNED_SCRIPT_RE.search(src) or not VERSIONED_URL_RE.search(src))
        key = (host, path_val)
        if key not in by_key:
            by_key[key] = {
                "host": host,
                "path": path_val,
                "category": _classify_script_host(host, path_val),
                "missing_sri": not bool(integrity),
                "unpinned_version": unpinned,
                "source": source_tag,
                "hosting_flags": _script_hosting_flags(host, src),
                "vendor_account": _extract_vendor_account(host, src),
                "raw_tag_html": raw_tag[:260],
            }
        else:
            if source_tag in ("static-html", "runtime-dom"):
                by_key[key]["missing_sri"] = bool(by_key[key]["missing_sri"]) or (not bool(integrity))
            by_key[key]["unpinned_version"] = bool(by_key[key]["unpinned_version"]) or unpinned
            if not by_key[key].get("vendor_account"):
                by_key[key]["vendor_account"] = _extract_vendor_account(host, src)

    for tag in SCRIPT_TAG_RE.findall(html):
        attrs = _parse_attrs(tag)
        src = attrs.get("src", "").strip()
        if not src or src in static_srcs or not _is_third_party_src(src, target_host):
            continue
        static_srcs.add(src)
        _upsert(src, attrs.get("integrity", "").strip(), "static-html", tag)

    runtime_dom_3p_count = 0
    for s in dom_scripts or []:
        if not isinstance(s, dict):
            continue
        src = str(s.get("src") or "").strip()
        if not src or not _is_third_party_src(src, target_host):
            continue
        parsed = urlsplit("https:" + src if src.startswith("//") else src)
        host = (parsed.hostname or "").lower()
        if not host or _is_wallet_subresource_host(host):
            continue
        runtime_dom_3p_count += 1
        _upsert(
            src,
            str(s.get("integrity") or "").strip(),
            "runtime-dom",
            f'<script src="{src[:220]}"></script>',
            unpinned_hint=bool(s.get("unpinned_version")),
        )

    for hs in har_scripts or []:
        src = str(hs.get("url") or "").strip()
        if not src or not _is_third_party_src(src, target_host):
            continue
        _upsert(src, "", "runtime-har", f'<script src="{src[:220]}"></script>')

    # Catch deferred inline loader URLs (Clarity, GTM, and PostHog custom api_host proxies)
    for m_def in re.finditer(
        r"""https://(?:www\.clarity\.ms/tag/[A-Za-z0-9_-]+|www\.googletagmanager\.com/(?:gtm|gtag)/js[^"'`\s)]*)""",
        html,
        re.IGNORECASE,
    ):
        durl = m_def.group(0)
        if _is_third_party_src(durl, target_host):
            _upsert(durl, "", "inline-deferred-loader", f'/* deferred loader */ "{durl[:200]}"')
    m_ph_host = re.search(r"""posthog\.init\([\s\S]{0,400}?api_host\s*:\s*["'](https://[^"']+)["']""", html, re.IGNORECASE)
    if m_ph_host:
        ph_url = m_ph_host.group(1).rstrip("/") + "/static/array.js"
        if _is_third_party_src(ph_url, target_host):
            _upsert(ph_url, "", "inline-deferred-loader", f'posthog.init(..., api_host: "{m_ph_host.group(1)[:180]}")')
    m_cl_inline = re.search(r"""clarity["']?\s*,\s*["']script["']\s*,\s*["']([A-Za-z0-9_-]{6,})["']""", html)
    if m_cl_inline:
        cid = m_cl_inline.group(1)
        _upsert(f"https://www.clarity.ms/tag/{cid}", "", "inline-deferred-loader", f'clarity("script", "{cid}")')

    inventory = sorted(by_key.values(), key=lambda x: (x["host"], x["path"]))
    return inventory, len(static_srcs), runtime_dom_3p_count


def _extract_har_telemetry(har_path: Path, target_host: str | None) -> dict[str, Any]:
    """Extract session-replay activity, CSP violations, and runtime script hosts from funnel.har."""
    out: dict[str, Any] = {
        "replay_events": [],
        "csp_violations": [],
        "ab_test_referenced_domain_count": 0,
        "runtime_har_3p_js_hosts": [],
        "runtime_har_3p_scripts": [],
        "wallet_subresource_hosts": [],
        "vendor_accounts": [],
        "posthog_server_config": None,
    }
    if not har_path.exists():
        return out
    try:
        data = json.loads(har_path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return out

    entries = (data.get("log") or {}).get("entries") or []
    replay_seen: dict[str, dict[str, Any]] = {}
    csp_viol_seen: set[tuple[str, str]] = set()
    csp_violations: list[dict[str, str]] = []
    js_hosts: set[str] = set()
    har_scripts_seen: dict[tuple[str, str], dict[str, str]] = {}
    wallet_hosts: set[str] = set()
    vendor_accounts: set[str] = set()
    ab_domains_max = 0
    _INFRA_NOISE = (
        "convertexperiments", "googleapis", "google.", "w3.org", "cloudflare",
        "jquery", "stripe", "paypal", "facebook", "klaviyo", "clarity",
        "posthog", "googletagmanager", "gstatic", "apple.", "schema.org",
        "mozilla", "wikipedia", "example.", "localhost", "cloudfront", "amazonaws",
    )

    for ent in entries:
        if not isinstance(ent, dict):
            continue
        req = ent.get("request") or {}
        resp = ent.get("response") or {}
        url = str(req.get("url") or "")
        method = str(req.get("method") or "GET").upper()
        if not url.startswith(("http://", "https://")):
            continue
        parsed = urlsplit(url)
        host = (parsed.hostname or "").lower()
        path_l = (parsed.path or "").lower()

        acct = _extract_vendor_account(host, url)
        if acct:
            vendor_accounts.add(acct)

        # CSP violation reports
        if "csp-report" in path_l and method == "POST":
            post_txt = str((req.get("postData") or {}).get("text") or "")
            if post_txt:
                try:
                    rep = json.loads(post_txt)
                    body = rep.get("csp-report") if isinstance(rep, dict) else None
                    if isinstance(body, dict):
                        directive = str(body.get("violated-directive") or body.get("effective-directive") or "")
                        blocked = str(body.get("blocked-uri") or "")
                        if directive or blocked:
                            k = (directive, blocked)
                            if k not in csp_viol_seen:
                                csp_viol_seen.add(k)
                                csp_violations.append({"directive": directive, "blocked_uri": blocked[:180]})
                except Exception:
                    pass

        # Capture live PostHog server config JSON (`/array/phc_.../config`) if present in HAR
        if "/array/phc_" in path_l and "/config" in path_l:
            cfg_txt = str((resp.get("content") or {}).get("text") or "")
            if cfg_txt and out["posthog_server_config"] is None:
                try:
                    cfg_obj = json.loads(cfg_txt)
                    if isinstance(cfg_obj, dict):
                        out["posthog_server_config"] = {
                            "host": host,
                            "sessionRecording": bool(cfg_obj.get("sessionRecording")),
                            "autocapture_opt_out": bool(cfg_obj.get("autocapture_opt_out")),
                            "heatmaps_capture_mode": (cfg_obj.get("heatmaps") or {}).get("captureMode") if isinstance(cfg_obj.get("heatmaps"), dict) else None,
                        }
                except Exception:
                    pass

        # Active session-replay collection endpoints
        if "clarity.ms" in host and "/collect" in path_l:
            replay_seen.setdefault(
                "clarity",
                {"vendor": "Microsoft Clarity", "host": host, "collection_url": f"https://{host}{parsed.path}", "method": method},
            )
        elif "heatmap.com" in host and ("/record" in path_l or "handshake" in path_l):
            replay_seen.setdefault(
                "heatmap",
                {"vendor": "Heatmap.com", "host": host, "collection_url": f"https://{host}{parsed.path}", "method": method},
            )
        elif "posthog.com" in host or "/static/array.js" in path_l or "dead-clicks-autocapture" in path_l or ("posthog" in url.lower() and ("/s/" in path_l or "/e/" in path_l)):
            replay_seen.setdefault(
                "posthog",
                {"vendor": "PostHog", "host": host, "collection_url": f"https://{host}{parsed.path}", "method": method},
            )
        elif any(v in host for v in ("hotjar.com", "fullstory.com", "logrocket", "mouseflow", "luckyorange")):
            vname = host.split(".")[-2].capitalize() if "." in host else host
            replay_seen.setdefault(
                vname.lower(),
                {"vendor": vname, "host": host, "collection_url": f"https://{host}{parsed.path}", "method": method},
            )

        # Count third-party JS hosts and check A/B bundle multi-domain blast radius
        mime = str((resp.get("content") or {}).get("mimeType") or "").lower()
        is_js = "javascript" in mime or "ecmascript" in mime or path_l.endswith(".js")
        if is_js and _is_third_party_src(url, target_host):
            is_stripe_iframe_chunk = host == "js.stripe.com" and "/fingerprinted/" in path_l
            if _is_wallet_subresource_host(host) or is_stripe_iframe_chunk:
                wallet_hosts.add(host)
            else:
                js_hosts.add(host)
                har_scripts_seen.setdefault((host, parsed.path or "/"), {"host": host, "path": parsed.path or "/", "url": url})
            if any(k in host for k in ("convertexperiments", "optimizely", "vwo.com")):
                body_text = str((resp.get("content") or {}).get("text") or "")
                if body_text:
                    doms = {
                        m.group(1).lower()
                        for m in re.finditer(r"""(?:https?://|["'])([a-z0-9-]+\.(?:com|co|net|io|org|shop|store))\b""", body_text, re.IGNORECASE)
                        if not any(n in m.group(1).lower() for n in _INFRA_NOISE)
                    }
                    if len(doms) > ab_domains_max:
                        ab_domains_max = len(doms)

    out["replay_events"] = list(replay_seen.values())
    out["csp_violations"] = csp_violations
    out["ab_test_referenced_domain_count"] = ab_domains_max
    out["runtime_har_3p_js_hosts"] = sorted(js_hosts)
    out["runtime_har_3p_scripts"] = list(har_scripts_seen.values())
    out["wallet_subresource_hosts"] = sorted(wallet_hosts)
    out["vendor_accounts"] = sorted(vendor_accounts)
    return out


def _detect_client_libraries(
    html: str,
    js_files: list[tuple[str, str]],
    pci_script_inventory: list[dict[str, Any]],
    has_untrusted_dom_sink: bool,
) -> list[dict[str, Any]]:
    """Detect client-side JS library versions and known CVEs offline."""
    found: dict[str, dict[str, Any]] = {}

    def _record(name: str, version: str, source_file: str, line_no: int | None, cves: list[str], note: str, vulnerable: bool) -> None:
        key = f"{name.lower()}:{version}"
        if key not in found:
            found[key] = {
                "library": name,
                "version": version,
                "source_file": source_file,
                "line": line_no,
                "vulnerable": vulnerable,
                "cves": cves,
                "reachable_sink": vulnerable and has_untrusted_dom_sink if name.lower() == "jquery" else False,
                "note": note,
            }

    # Scan captured JS files
    for fname, content in js_files:
        head = content[:6000]
        # jQuery
        for rx in JQUERY_VERSION_RES:
            m = rx.search(content[:120000])
            if m:
                ver = m.group(1)
                sv = _semver_tuple(ver)
                vuln = sv < (3, 5, 0)
                cves = (
                    ["CVE-2020-11022", "CVE-2020-11023", "CVE-2019-11358", "CVE-2015-9251"]
                    if sv < (3, 0, 0)
                    else (["CVE-2020-11022", "CVE-2020-11023"] if sv < (3, 5, 0) else [])
                )
                note = "Legacy jQuery < 3.5.0 with DOM manipulation XSS CVEs" if vuln else ("Patch branch behind 3.7.x/4.x" if sv < (3, 7, 0) else "Current")
                _record("jQuery", ver, fname, _line_number_at(content, m.start()), cves, note, vuln)
                break
        # Select2
        for rx in SELECT2_VERSION_RES:
            m = rx.search(head)
            if m:
                ver = m.group(1)
                note = "Pre-release RC build" if "rc" in ver.lower() else "Self-hosted"
                _record("Select2", ver, fname, _line_number_at(content, m.start()), [], note, False)
                break
        # Inputmask
        m = INPUTMASK_VERSION_RE.search(content[:160000])
        if m:
            ver = m.group(1)
            _record("jquery.inputmask", ver, fname, _line_number_at(content, m.start()), [], "Unmaintained 4.x pre-release", False)
        # jQuery Mask
        m = JQUERY_MASK_VERSION_RE.search(head)
        if m:
            _record("jQuery Mask", m.group(1), fname, _line_number_at(content, m.start()), [], "Older maintenance branch", False)
        # Swiper
        m = SWIPER_VERSION_RE.search(head)
        if m:
            _record("Swiper", m.group(1), fname, _line_number_at(content, m.start()), [], "Current", False)
        # Lodash (< 4.17.21 prototype pollution)
        m = LODASH_VERSION_RE.search(head)
        if m:
            ver = m.group(1) or m.group(2)
            vuln = _semver_tuple(ver) < (4, 17, 21)
            _record("Lodash", ver, fname, _line_number_at(content, m.start()), ["CVE-2021-23337", "CVE-2020-8203"] if vuln else [], "Prototype pollution / template injection" if vuln else "Current", vuln)
        # Bootstrap (< 3.4.1 / < 4.3.1 XSS)
        m = BOOTSTRAP_VERSION_RE.search(head)
        if m:
            ver = m.group(1)
            sv = _semver_tuple(ver)
            vuln = sv < (3, 4, 1) or ((4, 0, 0) <= sv < (4, 3, 1))
            _record("Bootstrap", ver, fname, _line_number_at(content, m.start()), ["CVE-2019-8331"] if vuln else [], "Tooltip/popover XSS" if vuln else "Current", vuln)
        # Oversized mathjs check
        if len(content) > 200_000 and "mathjs" in fname.lower() or (len(content) > 200_000 and "math.evaluate" in content[:40000]):
            m = MATHJS_VERSION_RE.search(content[:8000])
            ver = m.group(1) if m else "unknown"
            _record("mathjs", ver, fname, 1, [], f"Oversized {len(content) // 1024} KB bundle", False)

    # Check third-party CDN script URLs (e.g., select2@4.1.0-rc.0 on jsDelivr)
    for item in pci_script_inventory:
        full = f"{item['host']}{item['path']}"
        m_s2 = re.search(r"select2@(\d+\.\d+\.\d+(?:-[A-Za-z0-9.]+)?)", full, re.IGNORECASE)
        if m_s2:
            _record("Select2", m_s2.group(1), full, None, [], "Public CDN without SRI" if item.get("missing_sri") else "Public CDN", False)
        m_jq = re.search(r"jquery[-/@](\d+\.\d+\.\d+)", full, re.IGNORECASE)
        if m_jq:
            ver = m_jq.group(1)
            sv = _semver_tuple(ver)
            vuln = sv < (3, 5, 0)
            cves = ["CVE-2020-11022", "CVE-2020-11023"] if vuln else []
            _record("jQuery", ver, full, None, cves, "Legacy jQuery via CDN" if vuln else "CDN", vuln)

    return sorted(found.values(), key=lambda x: (not x["vulnerable"], x["library"].lower(), x["version"]))


def _detect_deep_client_findings(
    label: str,
    html: str,
    js_files: list[tuple[str, str]],
    has_raw_card_form: bool,
    forms: list[dict[str, str]],
) -> dict[str, Any]:
    """Run deterministic offline detectors for confirmed client flaws and bypass leads."""
    confirmed: list[dict[str, Any]] = []
    leads: list[dict[str, Any]] = []
    html_name = f"{label}.body.html"
    all_sources: list[tuple[str, str]] = [(html_name, html)] + js_files

    has_prospect_form = any(
        (fm.get("name") or "").lower().startswith("prospect") for fm in forms
    )
    downsell_form_names = [
        fm.get("name") or fm.get("id") or "downsell"
        for fm in forms
        if (fm.get("name") or "").lower().startswith("downsell")
    ]

    # 1. Pre-submit raw PAN + CVV leak via prospect serializer fallback
    prospect_fallback_re = re.compile(
        r"""\$\(\s*["']form\[name\^=['"]prospect['"]\]['"]\s*\)\.serialize\(\)\s*\|\|\s*\$\(\s*["']form\[name\^=['"]downsell['"]\]['"]\s*\)\.serialize\(\)""",
        re.IGNORECASE,
    )
    prospect_endpoint_re = re.compile(
        r"""(?:update-create-prospect|create-prospect|update-prospect)""",
        re.IGNORECASE,
    )
    for fname, text in all_sources:
        m_fb = prospect_fallback_re.search(text)
        if m_fb and has_raw_card_form and not has_prospect_form and downsell_form_names:
            line_no = _line_number_at(text, m_fb.start())
            ep_m = prospect_endpoint_re.search(text[m_fb.start() : m_fb.start() + 900])
            ep_name = ep_m.group(0) if ep_m else "prospect-capture-endpoint"
            # Find caller (e.g., updateOrCreateProspect on input change)
            caller_ref = None
            for cf, ct in all_sources:
                if cf == fname:
                    continue
                mc = re.search(r"updateOrCreateProspect\s*\(", ct)
                if mc:
                    cline = _line_number_at(ct, mc.start())
                    caller_ref = {"file": cf, "line": cline, "snippet": _snippet_around_line(ct, cline, before=2, after=3)}
                    break
            confirmed.append(
                {
                    "kind": "pre_submit_pan_leak",
                    "evidence_status": "confirmed",
                    "severity": "critical",
                    "title": "Pre-submit raw card number and CVV leak to abandoned-cart prospect endpoint",
                    "file": fname,
                    "line": line_no,
                    "endpoint": ep_name,
                    "snippet": _snippet_around_line(text, line_no, before=1, after=8, max_chars=520),
                    "caller": caller_ref,
                    "fallback_form": downsell_form_names[0],
                }
            )
            break

    # 2. Reflected DOM XSS (+ payment gateway override) via URLSearchParams -> unescaped HTML -> .append()/.html()
    url_param_assign_re = re.compile(
        r"""(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*new\s+URLSearchParams\([^)]*location\.search[^)]*\)\.get\(\s*["']([^"']+)["']\s*\)""",
    )
    for fname, text in all_sources:
        for m in url_param_assign_re.finditer(text):
            var_name = m.group(1)
            param_name = m.group(2)
            window = text[m.start() : m.start() + 650]
            interp_re = re.compile(
                rf"""`<[^>]*\$\{{\s*{re.escape(var_name)}\s*\}}[^>]*>`|["']<[^>]*["']\s*\+\s*{re.escape(var_name)}\s*\+""",
            )
            sink_re = re.compile(r"""\.\s*(?:append|html|prepend|after|before)\s*\(|innerHTML\s*[+]?=""")
            m_interp = interp_re.search(window)
            if m_interp and sink_re.search(window[m_interp.start() :]):
                line_no = _line_number_at(text, m.start())
                gw_override = bool(re.search(r"forceGatewayId|gateway_?id", window, re.IGNORECASE))
                confirmed.append(
                    {
                        "kind": "reflected_dom_xss",
                        "evidence_status": "confirmed",
                        "severity": "critical",
                        "param": param_name,
                        "gateway_override": gw_override,
                        "title": (
                            f"Reflected DOM XSS and payment gateway override via ?{param_name}= on raw-card checkout"
                            if gw_override
                            else f"Reflected DOM XSS via ?{param_name}= on checkout page"
                        ),
                        "file": fname,
                        "line": line_no,
                        "snippet": _snippet_around_line(text, line_no, before=1, after=7, max_chars=520),
                    }
                )

    # 3. Unencoded ?error= modal overlay sink (UI spoofing / raw HTML error rendering)
    for fname, text in all_sources:
        m_err = re.search(r"""urlErrorHandler\s*[:=]""", text)
        if m_err and re.search(r"""['"]<li>['"]\s*\+\s*value\s*\+\s*['"]</li>['"]""", text[max(0, m_err.start() - 6000) : m_err.start() + 3000]):
            line_no = _line_number_at(text, m_err.start())
            leads.append(
                {
                    "kind": "unencoded_url_overlay_sink",
                    "param": "error",
                    "file": fname,
                    "line": line_no,
                    "snippet": _snippet_around_line(text, line_no, before=0, after=2, max_chars=320),
                }
            )
            break

    # 4. Client-side security bypass surface (URL overrides, CSRF disabled, setSession, test cards)
    bypass_checks: list[tuple[str, re.Pattern[str], str]] = [
        ("url_jpp_price_override", re.compile(r"""get\(\s*['"]jpp_price['"]\s*\)|jpp_price""", re.IGNORECASE), "?jpp_price= writes URL price into hidden campaign price"),
        ("url_freeship_override", re.compile(r"""freeship['"]?\s*[)=]|['"]freeship['"]""", re.IGNORECASE), "?freeship=y zeros shipping and flips dynamic_shipping_profile_id"),
        ("url_flatdiscount_stack", re.compile(r"""app_query_params\.flatdiscount|get\(\s*['"]flatdiscount['"]\s*\)|[?&]flatdiscount=""", re.IGNORECASE), "?flatdiscount= stacks client-side dollar discount with ?discount="),
        ("url_test_flag", re.compile(r"""location\.search\.match\(\s*['"]test_flag['"]\s*\)""", re.IGNORECASE), "?test_flag appends &test_flag=on to live order submission"),
        ("csrf_disabled_config", re.compile(r"""["']?enable_csrf_token["']?\s*:\s*false\b""", re.IGNORECASE), "app_config.enable_csrf_token is explicitly disabled (false)"),
        ("unauth_set_session", re.compile(r"""setSession\.php""", re.IGNORECASE), "Exposes unauthenticated POST setSession.php arbitrary dot-path writer"),
        ("client_test_cards", re.compile(r"""["']?allowed_tc["']?\s*:|TEST_CARDS\s*=|\bisTestCard\s*=""", re.IGNORECASE), "Client JS embeds or references server-whitelisted test card numbers"),
    ]
    seen_bypass: set[str] = set()
    for kind, rx, summary in bypass_checks:
        for fname, text in all_sources:
            m = rx.search(text)
            if m:
                if kind in seen_bypass:
                    break
                seen_bypass.add(kind)
                line_no = _line_number_at(text, m.start())
                leads.append(
                    {
                        "kind": kind,
                        "summary": summary,
                        "file": fname,
                        "line": line_no,
                        "snippet": _snippet_around_line(text, line_no, before=1, after=3, max_chars=340),
                    }
                )
                break

    # Check if couponPercentage is written client-side without validate-coupon / discount.php
    full_blob = "\n".join(t for _, t in all_sources)
    if re.search(r"couponPercentage", full_blob, re.IGNORECASE) and not re.search(
        r"validate-coupon|discount\.php", full_blob, re.IGNORECASE
    ):
        for fname, text in all_sources:
            mc = re.search(r"couponPercentage", text, re.IGNORECASE)
            if mc:
                line_no = _line_number_at(text, mc.start())
                leads.append(
                    {
                        "kind": "client_only_coupon_no_validate",
                        "summary": "Sets coupon percentage client-side with no validate-coupon endpoint call",
                        "file": fname,
                        "line": line_no,
                        "snippet": _snippet_around_line(text, line_no, before=1, after=2, max_chars=300),
                    }
                )
                break

    has_untrusted_dom_sink = any(c["kind"] == "reflected_dom_xss" for c in confirmed) or any(
        l["kind"] == "unencoded_url_overlay_sink" for l in leads
    )
    return {
        "confirmed_client_findings": confirmed,
        "client_bypass_leads": leads,
        "has_untrusted_dom_sink": has_untrusted_dom_sink,
    }


def _detect_session_replay(
    html: str,
    js_files: list[tuple[str, str]],
    pci_script_inventory: list[dict[str, Any]],
    har_telemetry: dict[str, Any],
    pan_input_tags: list[str],
    cvv_input_tags: list[str],
) -> dict[str, Any]:
    """Audit session-replay vendors and missing PAN/CVV replay-masking attributes."""
    vendors: dict[str, dict[str, Any]] = {}
    combined = html + "\n" + "\n".join(t for _, t in js_files)

    # Check from script inventory (static + runtime DOM)
    for item in pci_script_inventory:
        h = item["host"].lower()
        if "clarity.ms" in h:
            v = vendors.setdefault("clarity", {"vendor": "Microsoft Clarity", "host": h, "account_id": None, "active_collection_observed": False, "collection_url": None, "expected_mask_attr": "data-clarity-mask"})
            if item.get("vendor_account"):
                v["account_id"] = item["vendor_account"]
        elif "heatmap.com" in h:
            vendors.setdefault("heatmap", {"vendor": "Heatmap.com", "host": h, "account_id": None, "active_collection_observed": False, "collection_url": None, "expected_mask_attr": "heatmap-ignore"})
        elif "posthog.com" in h or "/static/array.js" in str(item.get("path") or "").lower() or "dead-clicks-autocapture" in str(item.get("path") or "").lower():
            vendors.setdefault("posthog", {"vendor": "PostHog", "host": h, "account_id": None, "active_collection_observed": False, "collection_url": None, "expected_mask_attr": "ph-no-capture"})
        elif "hotjar.com" in h:
            vendors.setdefault("hotjar", {"vendor": "Hotjar", "host": h, "account_id": None, "active_collection_observed": False, "collection_url": None, "expected_mask_attr": "data-hj-suppress"})
        elif "fullstory.com" in h:
            vendors.setdefault("fullstory", {"vendor": "FullStory", "host": h, "account_id": None, "active_collection_observed": False, "collection_url": None, "expected_mask_attr": "fs-exclude"})

    # Check inline Clarity / PostHog init in HTML/JS
    m_cl = re.search(r"""clarity["']?\s*,\s*["']script["']\s*,\s*["']([A-Za-z0-9_-]{6,})["']|clarity\.ms/tag/([A-Za-z0-9_-]{6,})""", combined)
    if m_cl:
        cid = m_cl.group(1) or m_cl.group(2)
        v = vendors.setdefault("clarity", {"vendor": "Microsoft Clarity", "host": "www.clarity.ms", "account_id": None, "active_collection_observed": False, "collection_url": None, "expected_mask_attr": "data-clarity-mask"})
        v["account_id"] = f"clarity:{cid}"

    m_ph = re.search(r"""posthog\.init\(\s*["'](phc_[A-Za-z0-9_-]{8,})["']""", combined)
    posthog_hardening = None
    if m_ph:
        ph_prefix = m_ph.group(1)[:12] + "..."
        v = vendors.setdefault("posthog", {"vendor": "PostHog", "host": "posthog-proxy", "account_id": None, "active_collection_observed": False, "collection_url": None, "expected_mask_attr": "ph-no-capture"})
        v["account_id"] = f"posthog:{ph_prefix}"
        init_slice = combined[m_ph.start() : m_ph.start() + 900]
        posthog_hardening = {
            "disable_session_recording": bool(re.search(r"disable_session_recording\s*:\s*true", init_slice, re.IGNORECASE)),
            "autocapture_disabled": bool(re.search(r"autocapture\s*:\s*false", init_slice, re.IGNORECASE)),
            "mask_all_text": bool(re.search(r"mask_all_text\s*:\s*true", init_slice, re.IGNORECASE)),
        }

    # Merge HAR active collection observations
    for ev in har_telemetry.get("replay_events") or []:
        vn = ev["vendor"].lower()
        key = "clarity" if "clarity" in vn else ("heatmap" if "heatmap" in vn else ("posthog" if "posthog" in vn else vn))
        v = vendors.setdefault(
            key,
            {"vendor": ev["vendor"], "host": ev["host"], "account_id": None, "active_collection_observed": True, "collection_url": ev["collection_url"], "expected_mask_attr": "data-private"},
        )
        v["active_collection_observed"] = True
        v["collection_url"] = ev["collection_url"]

    # Check whether card / CVV inputs carry ANY replay-masking attributes
    card_tags = pan_input_tags + cvv_input_tags
    found_mask_attrs: set[str] = set()
    for tag in card_tags:
        low = tag.lower()
        for attr in REPLAY_MASK_ATTRS:
            if attr in low:
                found_mask_attrs.add(attr)

    expected_masks = sorted({v["expected_mask_attr"] for v in vendors.values() if v.get("expected_mask_attr")})
    missing_masks = [a for a in expected_masks if a not in found_mask_attrs]

    return {
        "vendors": sorted(vendors.values(), key=lambda x: x["vendor"]),
        "vendor_count": len(vendors),
        "active_collection_count": sum(1 for v in vendors.values() if v.get("active_collection_observed")),
        "card_inputs_replay_masked": bool(card_tags) and bool(found_mask_attrs) and not missing_masks,
        "found_mask_attributes": sorted(found_mask_attrs),
        "missing_mask_attributes": missing_masks if card_tags else [],
        "posthog_hardening": posthog_hardening,
    }


def analyze_page_and_js(
    label: str,
    html: str,
    js_texts: list[str] | list[tuple[str, str]],
    parsed_headers: dict[str, Any] | None = None,
    target_host: str | None = None,
    exposed_source_maps: list[dict[str, Any]] | None = None,
    dom_telemetry: dict[str, Any] | None = None,
    har_telemetry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Extract structured attack-surface facts and verbatim proofs for one captured page."""
    header_info = analyze_cookie_headers(parsed_headers or {"status_code": None, "headers": {}, "set_cookies": []})
    status_code = header_info.get("status_code")

    # Detect WAF challenges from headers, HTML body, or `.waf` capture suffix
    waf_status = header_info["waf_status"]
    if waf_status == "none" and (label.lower().endswith(".waf") or WAF_HTML_RE.search(html)):
        waf_status = "cloudflare-challenge"

    ver_m = VERSION_LABEL_RE.match(label)
    site_group = (ver_m.group(1) or label).rstrip("-_") if ver_m else label
    version_num = int(ver_m.group(2)) if ver_m else None

    # Short-circuit cleanly for WAF-blocked or HTTP 4xx/5xx error pages (never count as live checkouts)
    is_http_error = status_code is not None and status_code >= 400
    if waf_status != "none" or is_http_error:
        return {
            "label": label,
            "target_host": (target_host or "").lower().strip() or None,
            "site_group": site_group,
            "version": version_num,
            "page_status": "waf_blocked" if waf_status != "none" else f"http_{status_code}",
            "engine_type": "unknown",
            "waf_status": waf_status,
            "header_posture": header_info,
            "card_handling": {
                "mode": "no-card-form",
                "raw_pan_fields": [],
                "raw_cvv_fields": [],
                "third_party_scripts_on_dom_count": 0,
                "third_party_script_hosts": [],
                "pci_dom_skimmer_exposure": False,
                "pci_script_inventory": [],
                "missing_sri_count": 0,
                "unpinned_script_count": 0,
                "has_csp_form_action": False,
            },
            "payment_paths": [],
            "forms": [],
            "endpoints": {"php_endpoints": [], "inc_or_api_files": [], "ajax_methods": [], "ajax_extensions": [], "js_call_sites": []},
            "money_fields": [],
            "js_float_artifacts_seen": False,
            "state_identifiers": [],
            "hidden_input_count": 0,
        }

    # Normalize js_texts into `list[tuple[filename, text]]`
    named_js: list[tuple[str, str]] = []
    for idx, item in enumerate(js_texts, 1):
        if isinstance(item, tuple) and len(item) == 2:
            named_js.append((str(item[0]), str(item[1])))
        else:
            named_js.append((f"bundle_{idx}.js", str(item)))

    combined = html + "\n" + "\n".join(t for _, t in named_js)

    # Forms & inputs (with verbatim evidence capture)
    forms: list[dict[str, str]] = []
    card_form_tag = ""
    card_form_line: int | None = None
    for m_fm in FORM_TAG_RE.finditer(html):
        fm_tag = m_fm.group(0)
        attrs = _parse_attrs(fm_tag)
        action = attrs.get("action", "")
        fid = attrs.get("id", "")
        fname = attrs.get("name", "")
        forms.append({"action": action, "method": attrs.get("method", "GET").upper(), "id": fid, "name": fname})
        if any(k in (action + " " + fid + " " + fname).lower() for k in ("process.php", "payment", "checkout", "downsell")):
            if not card_form_tag:
                card_form_tag = fm_tag[:260]
                card_form_line = _line_number_at(html, m_fm.start())

    input_names: list[str] = []
    hidden_inputs: list[str] = []
    raw_pan_fields: set[str] = set()
    raw_cvv_fields: set[str] = set()
    money_fields: set[str] = set()
    state_ids: set[str] = set()
    pan_input_tags: list[str] = []
    cvv_input_tags: list[str] = []
    pan_line: int | None = None
    cvv_line: int | None = None
    money_evidence: list[dict[str, Any]] = []
    seen_money_ev: set[str] = set()

    for m_inp in INPUT_TAG_RE.finditer(html):
        inp = m_inp.group(0)
        attrs = _parse_attrs(inp)
        name = attrs.get("name", "").strip()
        inp_type = attrs.get("type", "text").lower()
        if not name:
            continue
        input_names.append(name)
        if inp_type == "hidden":
            hidden_inputs.append(name)
        if RAW_PAN_FIELD_RE.match(name):
            raw_pan_fields.add(name)
            pan_input_tags.append(inp[:240])
            if pan_line is None:
                pan_line = _line_number_at(html, m_inp.start())
        if RAW_CVV_FIELD_RE.match(name):
            raw_cvv_fields.add(name)
            cvv_input_tags.append(inp[:240])
            if cvv_line is None:
                cvv_line = _line_number_at(html, m_inp.start())
        if MONEY_INPUT_RE.match(name):
            money_fields.add(name)
            if name not in seen_money_ev and len(money_evidence) < 12:
                seen_money_ev.add(name)
                money_evidence.append(
                    {
                        "field": name,
                        "source": "html-input",
                        "file": f"{label}.body.html",
                        "line": _line_number_at(html, m_inp.start()),
                        "raw_snippet": inp[:220],
                    }
                )
        if STATE_ID_INPUT_RE.match(name):
            state_ids.add(name)

    # Engine classification — prioritize HTML-native signals so shared JS filenames never cross-pollinate
    html_engine_b = bool(
        AJAX_METHOD_RE.search(html)
        or AJAX_EXT_RE.search(html)
        or re.search(r"codebase\.min\.js|prospectId|campaigns\[", html, re.IGNORECASE)
    )
    html_engine_a = bool(
        re.search(r"/1/api/process\.php|/1/api/wallet-gateway\.php|checkout_prefill\.php|order_validation\.php", html, re.IGNORECASE)
    )
    if html_engine_b and not html_engine_a:
        engine_type = "konnektive-php-shell"
        named_js = [
            (fn, j)
            for fn, j in named_js
            if not re.search(
                r"/1/api/process\.php|/1/api/wallet-gateway\.php|checkout_prefill\.php|order_validation\.php",
                j,
                re.IGNORECASE,
            )
        ]
        combined = html + "\n" + "\n".join(t for _, t in named_js)
        state_ids = {s for s in state_ids if STATE_ID_INPUT_RE.match(s) and s in html}
    elif html_engine_a:
        engine_type = "in-house-php"
    else:
        has_engine_b_markers = bool(
            AJAX_METHOD_RE.search(combined)
            or AJAX_EXT_RE.search(combined)
            or re.search(r"codebase\.min\.js|prospectId|campaigns\[", combined, re.IGNORECASE)
        )
        has_engine_a_markers = bool(
            re.search(r"/1/api/process\.php|/1/api/wallet-gateway\.php|checkout_prefill\.php|order_validation\.php", combined, re.IGNORECASE)
        )
        if has_engine_b_markers and not has_engine_a_markers:
            engine_type = "konnektive-php-shell"
        elif has_engine_a_markers:
            engine_type = "in-house-php"
        else:
            engine_type = "unknown"

    # Clean quoted JS money keys & state identifiers (no CSS class false positives)
    for fn, text in [(f"{label}.body.html", html)] + named_js:
        for m in JS_MONEY_KEY_RE.finditer(text):
            mf = m.group(1)
            money_fields.add(mf)
            if mf not in seen_money_ev and len(money_evidence) < 12:
                seen_money_ev.add(mf)
                ln = _line_number_at(text, m.start())
                money_evidence.append(
                    {
                        "field": mf,
                        "source": "js-key",
                        "file": fn,
                        "line": ln,
                        "raw_snippet": _snippet_around_line(text, ln, before=0, after=1, max_chars=220),
                    }
                )
        for m in STATE_ID_JS_RE.finditer(text):
            state_ids.add(m.group(1))

    # Endpoints & routers (including verbatim helper & offer snippets)
    php_endpoints = sorted({m.group(1).split("?")[0] for m in PHP_ENDPOINT_RE.finditer(combined)})
    ajax_methods = sorted(
        {m.group(1) for m in AJAX_METHOD_RE.finditer(combined)}
        | {m.group(1) for m in AJAX_SUBPATH_RE.finditer(combined)}
    )
    ajax_extensions = sorted({m.group(1) for m in AJAX_EXT_RE.finditer(combined)})
    inc_or_api_files = sorted({m.group(0) for m in INC_PATH_RE.finditer(combined)})

    helper_call_snippets: list[dict[str, Any]] = []
    seen_helpers: set[str] = set()
    offer_snippets: list[dict[str, Any]] = []
    seen_offers: set[str] = set()
    for fn, text in [(f"{label}.body.html", html)] + named_js:
        for m in INC_PATH_RE.finditer(text):
            hname = m.group(0)
            if hname not in seen_helpers and len(helper_call_snippets) < 10:
                seen_helpers.add(hname)
                ln = _line_number_at(text, m.start())
                helper_call_snippets.append(
                    {"helper": hname, "file": fn, "line": ln, "snippet": _snippet_around_line(text, ln, before=0, after=1, max_chars=240)}
                )
        for m in re.finditer(r"ajax\.php(?:\?method=|/)(downsell\d*|upsell\d*|validate-coupon)", text, re.IGNORECASE):
            mname = m.group(1)
            if mname not in seen_offers and len(offer_snippets) < 6:
                seen_offers.add(mname)
                ln = _line_number_at(text, m.start())
                offer_snippets.append(
                    {"method": mname, "file": fn, "line": ln, "snippet": _snippet_around_line(text, ln, before=0, after=1, max_chars=240)}
                )

    # Payment paths, wallet isolation, and card handling
    has_stripe_wallet = bool(re.search(r"createConfirmationToken|wallet-gateway\.php|wallet-pay\.js", combined, re.IGNORECASE))
    has_stripe_elements_card = bool(re.search(r"elements\.create\(\s*['\"]card", combined, re.IGNORECASE))
    has_paypal = bool(re.search(r"cctype\s*=\s*['\"]?paypal|process_paypal\.php|express_checkout\.php", combined, re.IGNORECASE))
    payment_iframes = (dom_telemetry or {}).get("payment_iframes") or []
    if any("stripe.com" in str(f.get("src") or "").lower() for f in payment_iframes if isinstance(f, dict)):
        has_stripe_wallet = True

    wallet_providers: list[str] = []
    if has_stripe_wallet:
        wallet_providers.append("stripe-express-checkout")
    if has_paypal:
        wallet_providers.append("paypal")

    if raw_pan_fields and raw_cvv_fields:
        card_handling = "raw-pan-to-origin"
    elif raw_pan_fields or raw_cvv_fields:
        card_handling = "partial-card-fields-lead"
    elif has_stripe_elements_card:
        card_handling = "tokenized-iframe"
    else:
        card_handling = "no-card-form"

    payment_paths: list[str] = []
    if card_handling == "raw-pan-to-origin":
        payment_paths.append("raw-card-post")
    elif card_handling == "tokenized-iframe":
        payment_paths.append("stripe-elements-card")
    if has_stripe_wallet:
        payment_paths.append("stripe-wallet")
    if has_paypal:
        payment_paths.append("paypal-server")

    # Find card submit JS snippet (FormData / .serialize() -> process.php / ajax.php)
    card_submit_snippet: dict[str, Any] | None = None
    if card_handling == "raw-pan-to-origin":
        for fn, text in named_js:
            m_sub = re.search(
                r"(?:new\s+FormData\(\s*form\s*\)|\$form\.serialize\(\)|formElement\.serialize\(\))",
                text,
            )
            if m_sub:
                ln = _line_number_at(text, m_sub.start())
                card_submit_snippet = {
                    "file": fn,
                    "line": ln,
                    "snippet": _snippet_around_line(text, ln, before=2, after=4, max_chars=360),
                }
                break

    # External scripts (static HTML + live DOM runtime scripts + HAR runtime JS + CDP provenance)
    dom_scripts = (dom_telemetry or {}).get("scripts") if isinstance(dom_telemetry, dict) else None
    har_scripts = (har_telemetry or {}).get("runtime_har_3p_scripts") if isinstance(har_telemetry, dict) else None
    cdp_prov = (dom_telemetry or {}).get("cdp_provenance") if isinstance(dom_telemetry, dict) else None
    if isinstance(cdp_prov, dict) and cdp_prov.get("parsed_scripts"):
        cdp_extra = [
            {"host": (urlsplit(str(ps.get("url") or "")).hostname or "").lower(), "path": urlsplit(str(ps.get("url") or "")).path or "/", "url": str(ps.get("url") or "")}
            for ps in cdp_prov["parsed_scripts"]
            if isinstance(ps, dict) and ps.get("url") and ps.get("third_party")
        ]
        har_scripts = list(har_scripts or []) + cdp_extra
    pci_script_inventory, static_3p_count, runtime_dom_3p_count = _build_pci_script_inventory(
        html, target_host, dom_scripts=dom_scripts, har_scripts=har_scripts
    )
    # Attach runtime SHA-384 hashes from CDP provenance onto matching script inventory rows
    if isinstance(cdp_prov, dict) and cdp_prov.get("parsed_scripts"):
        sha_by_hp: dict[tuple[str, str], str] = {}
        for ps in cdp_prov["parsed_scripts"]:
            if isinstance(ps, dict) and ps.get("url") and ps.get("sha384"):
                u = urlsplit(str(ps["url"]))
                sha_by_hp[(str(u.hostname or "").lower(), u.path or "/")] = str(ps["sha384"])
        for item in pci_script_inventory:
            sha = sha_by_hp.get((item["host"], item["path"]))
            if sha:
                item["runtime_sha384"] = sha
    third_party_hosts = sorted({item["host"] for item in pci_script_inventory})
    effective_dom_3p_count = max(static_3p_count, runtime_dom_3p_count, len(pci_script_inventory))
    has_csp_form_action = header_info["csp_analysis"]["enforced_has_form_action"]

    js_call_sites = sorted(
        {
            m.group(1).strip()
            for m in JS_CALL_SITE_RE.finditer(combined)
            if not any(v in m.group(1).lower() for v in THIRD_PARTY_VENDORS)
        }
    )

    # Deep offline security detectors
    deep_findings = _detect_deep_client_findings(
        label=label,
        html=html,
        js_files=named_js,
        has_raw_card_form=(card_handling == "raw-pan-to-origin"),
        forms=forms,
    )
    client_libraries = _detect_client_libraries(
        html=html,
        js_files=named_js,
        pci_script_inventory=pci_script_inventory,
        has_untrusted_dom_sink=deep_findings["has_untrusted_dom_sink"],
    )
    session_replay = _detect_session_replay(
        html=html,
        js_files=named_js,
        pci_script_inventory=pci_script_inventory,
        har_telemetry=har_telemetry or {},
        pan_input_tags=pan_input_tags,
        cvv_input_tags=cvv_input_tags,
    )

    # Bot gate stub check
    if any("checktrafficnew" in ext.lower() for ext in ajax_extensions) and len(input_names) == 0:
        waf_status = "bot-gate-stub"

    raw_pan_evidence = None
    if card_handling == "raw-pan-to-origin":
        raw_pan_evidence = {
            "capture_url": (dom_telemetry or {}).get("final_url") if isinstance(dom_telemetry, dict) else None,
            "captured_at": (dom_telemetry or {}).get("captured_at") if isinstance(dom_telemetry, dict) else None,
            "form_html": card_form_tag or (forms[0]["action"] if forms else ""),
            "form_line": card_form_line,
            "pan_input_html": pan_input_tags[0] if pan_input_tags else "",
            "pan_line": pan_line,
            "cvv_input_html": cvv_input_tags[0] if cvv_input_tags else "",
            "cvv_line": cvv_line,
            "submit_js": card_submit_snippet,
        }

    return {
        "label": label,
        "target_host": (target_host or "").lower().strip() or None,
        "site_group": site_group,
        "version": version_num,
        "page_status": "live" if waf_status == "none" else "waf_blocked",
        "engine_type": engine_type,
        "waf_status": waf_status,
        "header_posture": header_info,
        "card_handling": {
            "mode": card_handling,
            "raw_pan_fields": sorted(raw_pan_fields),
            "raw_cvv_fields": sorted(raw_cvv_fields),
            "third_party_scripts_on_dom_count": effective_dom_3p_count,
            "static_third_party_scripts_count": static_3p_count,
            "runtime_dom_third_party_scripts_count": runtime_dom_3p_count,
            "third_party_script_hosts": third_party_hosts,
            "pci_dom_skimmer_exposure": card_handling == "raw-pan-to-origin" and effective_dom_3p_count > 0,
            "pci_script_inventory": pci_script_inventory,
            "missing_sri_count": sum(1 for item in pci_script_inventory if item["missing_sri"]),
            "unpinned_script_count": sum(1 for item in pci_script_inventory if item["unpinned_version"]),
            "has_csp_form_action": has_csp_form_action,
            "wallet_providers_detected": wallet_providers,
            "payment_iframe_count": len(payment_iframes),
            "raw_pan_evidence": raw_pan_evidence,
        },
        "session_replay": session_replay,
        "client_libraries": client_libraries,
        "confirmed_client_findings": deep_findings["confirmed_client_findings"],
        "client_bypass_leads": deep_findings["client_bypass_leads"],
        "har_signals": {
            "csp_violations": (har_telemetry or {}).get("csp_violations") or [],
            "ab_test_referenced_domain_count": (har_telemetry or {}).get("ab_test_referenced_domain_count", 0),
            "wallet_subresource_hosts": (har_telemetry or {}).get("wallet_subresource_hosts") or [],
            "vendor_accounts": (har_telemetry or {}).get("vendor_accounts") or [],
            "posthog_server_config": (har_telemetry or {}).get("posthog_server_config"),
        },
        "cdp_provenance_summary": (
            {
                "enabled": bool(cdp_prov.get("enabled")),
                "parsed_script_count": len(cdp_prov.get("parsed_scripts") or []),
                "eval_or_blob_script_count": sum(
                    1
                    for ps in (cdp_prov.get("parsed_scripts") or [])
                    if isinstance(ps, dict) and (ps.get("is_eval") or ps.get("is_blob"))
                ),
                "script_initiator_chains": (cdp_prov.get("script_initiator_chains") or [])[:25],
                "card_input_listeners": (cdp_prov.get("card_input_listeners") or [])[:25],
                "form_listeners": (cdp_prov.get("form_listeners") or [])[:25],
                "webrtc_signals": cdp_prov.get("webrtc_signals") or [],
            }
            if isinstance(cdp_prov, dict)
            else None
        ),
        "payment_paths": payment_paths,
        "forms": forms,
        "endpoints": {
            "php_endpoints": php_endpoints,
            "inc_or_api_files": inc_or_api_files,
            "ajax_methods": ajax_methods,
            "ajax_extensions": ajax_extensions,
            "js_call_sites": js_call_sites,
            "helper_call_snippets": helper_call_snippets,
            "offer_snippets": offer_snippets,
        },
        "exposed_source_maps": list(exposed_source_maps or []),
        "money_fields": sorted(money_fields),
        "money_fields_evidence": money_evidence,
        "js_float_artifacts_seen": bool(FLOAT_ARTIFACT_RE.search(html)),
        "state_identifiers": sorted(state_ids),
        "hidden_input_count": len(hidden_inputs),
    }


def compute_version_diffs(pages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Diff oldest vs newest live versioned pages per `(target_host, site_group, engine_type)`."""
    grouped: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for p in pages:
        if p.get("page_status") == "live" and p.get("version") is not None:
            key = (str(p.get("target_host") or "").lower(), p.get("site_group", p["label"]), p["engine_type"])
            grouped.setdefault(key, []).append(p)

    diffs: list[dict[str, Any]] = []
    for (_host, site_group, engine), group in sorted(grouped.items()):
        ordered = sorted(group, key=lambda x: x["version"])
        if len(ordered) < 2:
            continue
        oldest, newest = ordered[0], ordered[-1]
        if oldest["version"] == newest["version"]:
            continue
        old_money = set(oldest.get("money_fields") or [])
        new_money = set(newest.get("money_fields") or [])
        old_ep = set((oldest.get("endpoints") or {}).get("php_endpoints") or [])
        new_ep = set((newest.get("endpoints") or {}).get("php_endpoints") or [])
        old_scripts = {
            f"{s['host']}{s['path']}"
            for s in ((oldest.get("card_handling") or {}).get("pci_script_inventory") or [])
        }
        new_scripts = {
            f"{s['host']}{s['path']}"
            for s in ((newest.get("card_handling") or {}).get("pci_script_inventory") or [])
        }

        # Detect client-library downgrades (e.g., jQuery 3.5.1 -> 2.0.0) across live versions
        libs_by_ver: dict[str, dict[str, str]] = {}
        for p in ordered:
            lmap: dict[str, str] = {}
            for lib in p.get("client_libraries") or []:
                lname = str(lib.get("library") or "")
                lver = str(lib.get("version") or "")
                if lname and lver and lname not in lmap:
                    lmap[lname] = lver
            libs_by_ver[p["label"]] = lmap

        library_regressions: list[dict[str, Any]] = []
        old_libs = libs_by_ver.get(oldest["label"], {})
        new_libs = libs_by_ver.get(newest["label"], {})
        for lname in sorted(set(old_libs) & set(new_libs)):
            if _semver_tuple(new_libs[lname]) < _semver_tuple(old_libs[lname]):
                library_regressions.append(
                    {
                        "library": lname,
                        "oldest_label": oldest["label"],
                        "oldest_version": old_libs[lname],
                        "newest_label": newest["label"],
                        "newest_version": new_libs[lname],
                    }
                )

        old_missing_h = set((oldest.get("header_posture") or {}).get("missing_security_headers") or [])
        new_missing_h = set((newest.get("header_posture") or {}).get("missing_security_headers") or [])

        diffs.append(
            {
                "site_group": site_group,
                "engine_type": engine,
                "oldest_label": oldest["label"],
                "newest_label": newest["label"],
                "version_bracket": f"v{oldest['version']}..v{newest['version']}",
                "live_versions": [p["label"] for p in ordered],
                "live_version_count": len(ordered),
                "card_handling_changed": oldest["card_handling"]["mode"] != newest["card_handling"]["mode"],
                "oldest_card_mode": oldest["card_handling"]["mode"],
                "newest_card_mode": newest["card_handling"]["mode"],
                "money_fields_only_in_oldest": sorted(old_money - new_money),
                "money_fields_only_in_newest": sorted(new_money - old_money),
                "endpoints_only_in_oldest": sorted(old_ep - new_ep),
                "endpoints_only_in_newest": sorted(new_ep - old_ep),
                "scripts_only_in_oldest": sorted(old_scripts - new_scripts),
                "scripts_only_in_newest": sorted(new_scripts - old_scripts),
                "libraries_by_version": libs_by_ver,
                "library_regressions": library_regressions,
                "header_diff": {
                    "missing_only_in_oldest": sorted(old_missing_h - new_missing_h),
                    "missing_only_in_newest": sorted(new_missing_h - old_missing_h),
                },
                "legacy_saq_a_contamination": any(
                    (p.get("card_handling") or {}).get("mode") == "raw-pan-to-origin" for p in ordered
                ),
            }
        )
    return diffs


def compute_fleet_spof_summary(pages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Aggregate cross-brand third-party script single points of failure across live raw-card pages."""
    live_pages = [p for p in pages if p.get("page_status", "live") == "live" and p.get("waf_status", "none") == "none"]
    if not live_pages:
        return []
    by_host: dict[str, dict[str, Any]] = {}
    for p in live_pages:
        ch = p.get("card_handling") or {}
        if ch.get("mode") != "raw-pan-to-origin":
            continue
        brand = str(p.get("site_group") or p.get("label") or "unknown")
        label = str(p.get("label") or "")
        for s in ch.get("pci_script_inventory") or []:
            host = str(s.get("host") or "").lower()
            if not host:
                continue
            rec = by_host.setdefault(
                host,
                {
                    "host": host,
                    "category": str(s.get("category") or "third-party"),
                    "missing_sri": False,
                    "unpinned_version": False,
                    "hosting_flags": set(),
                    "vendor_accounts": set(),
                    "brands": {},
                    "pages": set(),
                    "paths": set(),
                },
            )
            rec["missing_sri"] = rec["missing_sri"] or bool(s.get("missing_sri"))
            rec["unpinned_version"] = rec["unpinned_version"] or bool(s.get("unpinned_version"))
            for fl in s.get("hosting_flags") or []:
                rec["hosting_flags"].add(str(fl))
            if s.get("vendor_account"):
                rec["vendor_accounts"].add(str(s["vendor_account"]))
            rec["pages"].add(label)
            rec["paths"].add(str(s.get("path") or "/"))
            rec["brands"].setdefault(brand, set()).add(label)

    # Enrich with vendor accounts from session_replay + HAR signals
    for p in live_pages:
        sr = p.get("session_replay") or {}
        for v in sr.get("vendors") or []:
            vh = str(v.get("host") or "").lower()
            if vh in by_host and v.get("account_id"):
                by_host[vh]["vendor_accounts"].add(str(v["account_id"]))

    summary: list[dict[str, Any]] = []
    for rec in by_host.values():
        brands_map = {b: sorted(lbls) for b, lbls in sorted(rec["brands"].items())}
        summary.append(
            {
                "host": rec["host"],
                "category": rec["category"],
                "missing_sri": rec["missing_sri"],
                "unpinned_version": rec["unpinned_version"],
                "hosting_flags": sorted(rec["hosting_flags"]),
                "vendor_accounts": sorted(rec["vendor_accounts"]),
                "brands_hit": len(brands_map),
                "pages_hit": len(rec["pages"]),
                "brands": brands_map,
                "paths": sorted(rec["paths"])[:4],
            }
        )
    summary.sort(key=lambda x: (-x["brands_hit"], -x["pages_hit"], not x["missing_sri"], x["host"]))
    return summary


def build_surface_from_dir(capture_dir: Path, target_host: str | None = None) -> dict[str, Any]:
    """Build a complete `attack-surface.json` from a local capture directory."""
    if not capture_dir.exists() or not capture_dir.is_dir():
        raise SurfaceError(f"Capture directory does not exist: {capture_dir}")

    # Auto-read dom-telemetry.json if present
    dom_telem: dict[str, Any] | None = None
    dom_exposed_maps: list[dict[str, Any]] = []
    cloudflare_internal_files: set[str] = set()
    dom_telem_path = capture_dir / "dom-telemetry.json"
    if dom_telem_path.exists():
        try:
            parsed_dom = json.loads(dom_telem_path.read_text(encoding="utf-8"))
            if isinstance(parsed_dom, dict):
                dom_telem = parsed_dom
                if not target_host and isinstance(dom_telem.get("target_host"), str) and dom_telem["target_host"].strip():
                    target_host = dom_telem["target_host"].strip()
                if isinstance(dom_telem.get("exposed_source_maps"), list):
                    dom_exposed_maps = [m for m in dom_telem["exposed_source_maps"] if isinstance(m, dict)]
                for cf in dom_telem.get("captured_files") or []:
                    if isinstance(cf, dict) and "/cdn-cgi/" in str(cf.get("url") or "").lower():
                        cloudflare_internal_files.add(str(cf.get("file") or "").lower())
        except Exception:
            pass

    excluded_reports = {"executive-brief.html", "brief.html", "report.html", "lunch-brief.html", "checkout-security-dossier.html"}
    html_files = sorted(capture_dir.glob("*.body.html")) + sorted(capture_dir.glob("*.html"))
    seen: set[Path] = set()
    unique_html: list[Path] = []
    for p in html_files:
        if p in seen or p.name.lower() in excluded_reports:
            continue
        seen.add(p)
        unique_html.append(p)

    if not unique_html:
        raise SurfaceError(f"No HTML capture files (*.body.html or *.html) found in {capture_dir}")

    js_files = sorted(capture_dir.rglob("*.js"))
    js_index: dict[str, tuple[str, str]] = {}
    for jp in js_files:
        low = jp.name.lower()
        if any(v in low for v in THIRD_PARTY_VENDORS) or low in cloudflare_internal_files:
            continue
        rel_name = str(jp.relative_to(capture_dir)).replace("\\", "/")
        js_index[low] = (rel_name, jp.read_text(encoding="utf-8", errors="ignore"))

    har_path = capture_dir / "funnel.har"
    har_telem = (
        _extract_har_telemetry(har_path, target_host)
        if len(unique_html) == 1
        else None
    )

    # Auto-read optional offline HAR replay sandbox outputs (`replay-audit.json` & `replay-params.json`)
    replay_audit: dict[str, Any] | None = None
    replay_params: dict[str, Any] | None = None
    replay_path = capture_dir / "replay-audit.json"
    if len(unique_html) == 1 and replay_path.exists():
        try:
            parsed_rep = json.loads(replay_path.read_text(encoding="utf-8"))
            if isinstance(parsed_rep, dict):
                # Store compact, proof-complete replay summary (avoid multi-MB raw script/egress dumps)
                rep_cdp = parsed_rep.get("cdp_provenance")
                replay_audit = {
                    "schema_version": parsed_rep.get("schema_version"),
                    "audited_at": parsed_rep.get("audited_at"),
                    "mode": parsed_rep.get("mode"),
                    "offline_guarantee": parsed_rep.get("offline_guarantee") or {"live_packets_sent": 0},
                    "retroactive_har_hits": parsed_rep.get("retroactive_har_hits", 0),
                    "intercepted_egress_count": len(parsed_rep.get("intercepted_egress") or []),
                    "findings_proven_live": (parsed_rep.get("findings_proven_live") or [])[:40],
                    "session_replay_verdict": parsed_rep.get("session_replay_verdict") or {},
                    "datalayer_canary_entries": (parsed_rep.get("datalayer_canary_entries") or [])[:12],
                    "global_gtm_xhr_snapshot": parsed_rep.get("global_gtm_xhr_snapshot"),
                    "window_jquery_version": parsed_rep.get("window_jquery_version"),
                    "cdp_card_listener_count": len((rep_cdp or {}).get("card_input_listeners") or []) if isinstance(rep_cdp, dict) else 0,
                    "cdp_parsed_script_count": len((rep_cdp or {}).get("parsed_scripts") or []) if isinstance(rep_cdp, dict) else 0,
                }
                # Backfill CDP provenance if Dec-7 dom-telemetry predated CDP capture
                if isinstance(rep_cdp, dict) and rep_cdp.get("enabled"):
                    if not isinstance(dom_telem, dict):
                        dom_telem = {}
                    cur_cdp = dom_telem.get("cdp_provenance")
                    if not (isinstance(cur_cdp, dict) and cur_cdp.get("enabled")):
                        dom_telem = {**dom_telem, "cdp_provenance": rep_cdp}
        except Exception:
            pass
    replay_params_path = capture_dir / "replay-params.json"
    if len(unique_html) == 1 and replay_params_path.exists():
        try:
            parsed_pm = json.loads(replay_params_path.read_text(encoding="utf-8"))
            if isinstance(parsed_pm, dict) and parsed_pm.get("params_mutation_proof"):
                submits = [
                    {
                        "method": e.get("method"),
                        "path": e.get("path"),
                        "decoded_preview": str(e.get("decoded_preview") or "")[:320],
                    }
                    for e in (parsed_pm.get("intercepted_egress") or [])
                    if isinstance(e, dict) and e.get("kind") == "checkout_submit"
                ][:2]
                replay_params = {
                    **parsed_pm["params_mutation_proof"],
                    "intercepted_submits": submits,
                }
        except Exception:
            pass

    pages: list[dict[str, Any]] = []
    for html_path in unique_html:
        label = html_path.name.replace(".body.html", "").replace(".html", "")
        html_text = html_path.read_text(encoding="utf-8", errors="ignore")
        header_path = capture_dir / f"{label}.headers.txt"
        parsed_headers = (
            parse_headers_text(header_path.read_text(encoding="utf-8", errors="ignore"))
            if header_path.exists()
            else None
        )
        matched_js = _match_js_for_page(label, html_text, js_index, total_pages=len(unique_html))
        page_maps = dom_exposed_maps if len(unique_html) == 1 else []
        page_dom = dom_telem if len(unique_html) == 1 else None
        page_obj = analyze_page_and_js(
            label,
            html_text,
            matched_js,
            parsed_headers,
            target_host=target_host,
            exposed_source_maps=page_maps,
            dom_telemetry=page_dom,
            har_telemetry=har_telem,
        )
        if len(unique_html) == 1 and _AUDIT_TAG_BUNDLES is not None and har_path.exists():
            ch = page_obj.get("card_handling") or {}
            page_card_fields = list(ch.get("raw_pan_fields") or []) + list(ch.get("raw_cvv_fields") or [])
            page_obj["tag_bundle_audit"] = _AUDIT_TAG_BUNDLES(har_path, page_card_fields=page_card_fields)
        if replay_audit is not None:
            page_obj["replay_audit"] = replay_audit
        if replay_params is not None:
            page_obj["replay_params"] = replay_params
        pages.append(page_obj)

    # Optional JSluice URLs merge (filtering known third-party vendor hosts)
    jsluice_urls: list[str] = []
    jsluice_path = capture_dir / "jsluice-urls.json"
    if jsluice_path.exists():
        raw_urls = json.loads(jsluice_path.read_text(encoding="utf-8"))
        if isinstance(raw_urls, list):
            for u in raw_urls:
                if isinstance(u, str) and not any(v in u.lower() for v in THIRD_PARTY_VENDORS):
                    jsluice_urls.append(u)

    return {
        "schema_version": "cirrus-attack-surface/v2",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "page_count": len(pages),
        "live_page_count": sum(1 for p in pages if p.get("page_status") == "live"),
        "pages": pages,
        "version_diffs": compute_version_diffs(pages),
        "fleet_spof_summary": compute_fleet_spof_summary(pages),
        "jsluice_first_party_urls": sorted(set(jsluice_urls)),
    }


def merge_surfaces(surfaces: list[dict[str, Any]]) -> dict[str, Any]:
    """Merge multiple per-link `attack-surface.json` objects while preserving each link's host context."""
    pages: list[dict[str, Any]] = []
    jsluice_urls: set[str] = set()
    for surf in surfaces:
        pages.extend(surf.get("pages") or [])
        for u in surf.get("jsluice_first_party_urls") or []:
            if isinstance(u, str):
                jsluice_urls.add(u)
    if not pages:
        raise SurfaceError("Cannot merge surfaces: zero pages across input files")
    return {
        "schema_version": "cirrus-attack-surface/v2",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "page_count": len(pages),
        "live_page_count": sum(1 for p in pages if p.get("page_status") == "live"),
        "pages": pages,
        "version_diffs": compute_version_diffs(pages),
        "fleet_spof_summary": compute_fleet_spof_summary(pages),
        "jsluice_first_party_urls": sorted(jsluice_urls),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build structured attack-surface.json from local captures.")
    ap.add_argument("--capture-dir", default=None, help="Directory holding *.body.html, *.headers.txt, *.js captures")
    ap.add_argument("--capture-parent", default=None, help="Parent directory containing one subdirectory per captured page (auto-builds & merges all runs)")
    ap.add_argument("--merge-surfaces", nargs="+", default=None, help="Merge multiple per-link attack-surface.json files into one unified surface")
    ap.add_argument("--target-host", default=None, help="Optional target hostname for first-party vs third-party script tagging")
    ap.add_argument("--out", required=True, help="Output path for attack-surface.json")
    args = ap.parse_args(argv)

    try:
        if args.merge_surfaces:
            loaded = []
            for p_str in args.merge_surfaces:
                p = Path(p_str)
                if not p.exists():
                    raise SurfaceError(f"Surface file not found for merge: {p}")
                loaded.append(json.loads(p.read_text(encoding="utf-8")))
            surface = merge_surfaces(loaded)
        elif args.capture_parent:
            parent = Path(args.capture_parent)
            if not parent.exists() or not parent.is_dir():
                raise SurfaceError(f"Capture parent directory does not exist: {parent}")
            built = []
            for sub in sorted(parent.iterdir()):
                if not sub.is_dir():
                    continue
                if any(sub.glob("*.body.html")) or any(sub.glob("*.html")):
                    built.append(build_surface_from_dir(sub))
            if not built:
                raise SurfaceError(f"No capture subdirectories with HTML found in {parent}")
            surface = merge_surfaces(built)
        elif args.capture_dir:
            surface = build_surface_from_dir(Path(args.capture_dir), target_host=args.target_host)
        else:
            raise SurfaceError("Provide --capture-dir, --capture-parent, or --merge-surfaces")
    except SurfaceError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(surface, indent=2) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "ok": True,
                "pages": surface["page_count"],
                "live_pages": surface["live_page_count"],
                "version_diffs": len(surface["version_diffs"]),
                "fleet_spof_hosts": len(surface.get("fleet_spof_summary") or []),
                "out": str(out_path),
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
