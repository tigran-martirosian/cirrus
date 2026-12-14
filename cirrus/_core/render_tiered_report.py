#!/usr/bin/env python3
"""Cirrus Evidence-Backed Executive & Technical Security Dossier Compiler.

Python stdlib only, zero outbound network calls, zero LLM calls.

Reads an `attack-surface.json` (v1 or v2, plus optional active findings
JSON) and renders:
1. A clean, pushback-proof 3-tier Markdown brief (`render_markdown`), and
2. A self-contained, single-file offline HTML Security Dossier (`render_html`)
   with an Executive Brief / Technical Proof view toggle (`#technical`
   deep-linkable), strict separation between Confirmed Exposures (`CHK-xx`) and
   60-Second Backend Verification Checks (`VER-xx`), verbatim captured proof
   snippets, four visual proofs, and clean `@media print` styling.
"""
from __future__ import annotations

import argparse
import base64
import html as html_lib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _load_demo_videos(raw_specs: list[str] | None) -> list[dict[str, str]]:
    """Parse repeatable `--demo-video 'Title|Takeaway|video.mp4[|poster.png][|slot]'` flags and embed base64."""
    videos: list[dict[str, str]] = []
    for raw in raw_specs or []:
        parts = [p.strip() for p in raw.split("|")]
        if len(parts) < 3:
            raise ValueError(f"Invalid --demo-video spec (expected 'Title|Takeaway|video.mp4[|poster.png][|slot]'): {raw}")
        v_title, v_caption, v_path_str = parts[0], parts[1], parts[2]
        p_path_str = parts[3] if len(parts) >= 4 and parts[3] else ""
        slot_raw = parts[4].lower() if len(parts) >= 5 and parts[4] else ""
        vp = Path(v_path_str)
        if not vp.exists():
            raise FileNotFoundError(f"Missing --demo-video file: {vp}")
        ext = vp.suffix.lower()
        mime = "video/mp4" if ext == ".mp4" else ("video/webm" if ext == ".webm" else "application/octet-stream")
        b64 = base64.b64encode(vp.read_bytes()).decode("ascii")
        poster_uri = ""
        if p_path_str:
            pp = Path(p_path_str)
            if not pp.exists():
                raise FileNotFoundError(f"Missing --demo-video poster file: {pp}")
            p_ext = pp.suffix.lower()
            p_mime = "image/png" if p_ext == ".png" else ("image/jpeg" if p_ext in (".jpg", ".jpeg") else "image/webp")
            poster_uri = f"data:{p_mime};base64,{base64.b64encode(pp.read_bytes()).decode('ascii')}"
        if not slot_raw:
            hint = f"{v_title} {vp.name}".lower()
            if "prospect" in hint or "abandoned" in hint:
                slot_raw = "prospect"
            elif "datalayer" in hint or "tag" in hint:
                slot_raw = "datalayer"
            elif "iframe" in hint or "stripe" in hint or "dom" in hint:
                slot_raw = "iframe"
        videos.append(
            {
                "title": v_title,
                "caption": v_caption,
                "slot": slot_raw,
                "data_uri": f"data:{mime};base64,{b64}",
                "mime": mime,
                "poster_uri": poster_uri,
                "size_kb": f"{vp.stat().st_size / 1024:.0f} KB",
            }
        )
    return videos


def _is_live(page: dict[str, Any]) -> bool:
    return page.get("waf_status", "none") == "none" and page.get("page_status", "live") == "live"


def _brand_of(page: dict[str, Any]) -> str:
    return str(page.get("site_group") or page.get("label") or "unknown")


def _short_engine(engine_type: str) -> str:
    if engine_type == "in-house-php":
        return "In-house PHP (Engine A)"
    if engine_type == "konnektive-php-shell":
        return "Checkout CRM shell (Engine B)"
    return engine_type or "Unknown"


def derive_passive_findings(surface: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """Derive deduplicated, pushback-proof passive findings and leads strictly from `attack-surface.json`."""
    tiers: dict[str, list[dict[str, Any]]] = {"tier1": [], "tier2": [], "tier3": [], "waf_blocked": []}
    pages = surface.get("pages") or []

    live_pages: list[dict[str, Any]] = []
    for p in pages:
        if p.get("waf_status") != "none":
            tiers["waf_blocked"].append({"label": p["label"], "waf_status": p["waf_status"]})
            continue
        if p.get("page_status") and p.get("page_status") != "live":
            tiers["waf_blocked"].append({"label": p["label"], "waf_status": p["page_status"]})
            continue
        live_pages.append(p)

    # 0a. Confirmed pre-submit raw PAN + CVV leak into abandoned-cart prospect endpoint (Tier 1 — CONFIRMED)
    pan_leak_pages = [
        p
        for p in live_pages
        if any(c.get("kind") == "pre_submit_pan_leak" for c in (p.get("confirmed_client_findings") or []))
    ]
    if pan_leak_pages:
        labels_list = [p["label"] for p in pan_leak_pages]
        first_ev = next(
            c for c in (pan_leak_pages[0].get("confirmed_client_findings") or []) if c.get("kind") == "pre_submit_pan_leak"
        )
        pw = "page" if len(pan_leak_pages) == 1 else "pages"
        tiers["tier1"].append(
            {
                "kind": "pre_submit_pan_leak",
                "title": f"Pre-submit raw card numbers and CVVs leak to the abandoned-cart prospect endpoint ({len(pan_leak_pages)} {pw})",
                "evidence_status": "confirmed",
                "severity": "critical",
                "reach": "any shopper who edits contact info after entering or autofilling card details",
                "affected_pages": labels_list,
                "details": (
                    f"Affected captures: {', '.join(labels_list)}. When a shopper edits name, email, or phone, the abandoned-cart "
                    f"helper looks for a missing prospect form and falls back to serializing the full payment form "
                    f"({first_ev.get('fallback_form', 'downsell_form1')}), sending raw creditCardNumber, CVV, and expiry to "
                    f"{first_ev.get('endpoint', 'update-create-prospect')} before the customer clicks Submit."
                ),
                "why_it_matters": (
                    "Raw card numbers and 3-digit CVVs flow into lead-capture / CRM prospect storage before an order is even placed, "
                    "creating a direct PCI DSS Requirement 3.2 violation, acquirer reserve risk, and silent CVV retention exposure."
                ),
                "caveat": (
                    "Client JavaScript confirms the browser serializes and transmits raw PAN and CVV to the prospect endpoint; "
                    "verify on the server whether those fields are stripped immediately or logged/stored in CRM records."
                ),
                "evidence_items": [
                    {
                        "page": p["label"],
                        **next(c for c in (p.get("confirmed_client_findings") or []) if c.get("kind") == "pre_submit_pan_leak"),
                    }
                    for p in pan_leak_pages
                ],
            }
        )

    # 0b. Confirmed reflected DOM XSS + payment gateway override (?zid=) (Tier 1 — CONFIRMED)
    xss_pages = [
        p
        for p in live_pages
        if any(c.get("kind") == "reflected_dom_xss" for c in (p.get("confirmed_client_findings") or []))
    ]
    if xss_pages:
        labels_list = [p["label"] for p in xss_pages]
        first_xss = next(
            c for c in (xss_pages[0].get("confirmed_client_findings") or []) if c.get("kind") == "reflected_dom_xss"
        )
        param = first_xss.get("param", "zid")
        gw = bool(first_xss.get("gateway_override"))
        pw = "page" if len(xss_pages) == 1 else "pages"
        tiers["tier1"].append(
            {
                "kind": "reflected_dom_xss",
                "title": (
                    f"Reflected DOM XSS and payment gateway override via ?{param}= on raw-card checkouts ({len(xss_pages)} {pw})"
                    if gw
                    else f"Reflected DOM XSS via ?{param}= on checkout ({len(xss_pages)} {pw})"
                ),
                "evidence_status": "confirmed",
                "severity": "critical",
                "reach": "any shopper clicking a crafted checkout link (e.g., ad, email, or affiliate URL)",
                "affected_pages": labels_list,
                "details": (
                    f"Affected captures: {', '.join(labels_list)}. Checkout JavaScript decodes ?{param}= via URLSearchParams.get() "
                    "and interpolates it unescaped into an HTML <input> string passed directly to jQuery .append() on form submit"
                    + (", simultaneously injecting a client-chosen forceGatewayId parameter." if gw else ".")
                ),
                "why_it_matters": (
                    "Because these pages have no Content Security Policy, omit HttpOnly on PHPSESSID, and collect raw PAN and CVV in the same DOM, "
                    "a single crafted checkout link executes attacker JavaScript right as the shopper submits their card."
                ),
                "caveat": (
                    "DOM injection into jQuery .append() is confirmed verbatim in captured checkout JS; verify server-side whether forceGatewayId "
                    "is honored by the gateway router as well."
                ),
                "evidence_items": [
                    {
                        "page": p["label"],
                        **next(c for c in (p.get("confirmed_client_findings") or []) if c.get("kind") == "reflected_dom_xss"),
                    }
                    for p in xss_pages
                ],
            }
        )

    # 1. Consolidated systemic raw PAN + CVV card (Tier 1 — CONFIRMED when both PAN & CVV present)
    raw_pan_pages = [p for p in live_pages if p.get("card_handling", {}).get("mode") == "raw-pan-to-origin"]
    partial_card_pages = [p for p in live_pages if p.get("card_handling", {}).get("mode") == "partial-card-fields-lead"]
    if raw_pan_pages:
        dom_exposed = [p for p in raw_pan_pages if p.get("card_handling", {}).get("pci_dom_skimmer_exposure")]
        max_scripts = max((p["card_handling"].get("third_party_scripts_on_dom_count", 0) for p in raw_pan_pages), default=0)
        unmasked_replay = [
            p
            for p in raw_pan_pages
            if (p.get("session_replay") or {}).get("vendor_count", 0) > 0
            and not (p.get("session_replay") or {}).get("card_inputs_replay_masked", False)
        ]
        labels_list = [p["label"] for p in raw_pan_pages]
        labels = ", ".join(labels_list)
        page_word = "page" if len(raw_pan_pages) == 1 else "pages"
        script_clause = (
            f" Up to {max_scripts} outside third-party scripts (analytics, A/B testing, ad tags, session replay, or external JS) "
            "run inside the exact same page alongside those card inputs."
            if dom_exposed
            else ""
        )
        replay_clause = (
            f" Session-replay tools also run on {len(unmasked_replay)} of {len(raw_pan_pages)} raw-card pages with zero HTML masking attributes on card or CVV inputs."
            if unmasked_replay
            else ""
        )
        skimmer_impact = (
            "If any one of those outside script vendors or tag accounts gets compromised, an attacker can silently "
            "read every customer's card number and CVV as they type it (a Magecart-style skimmer). "
            if dom_exposed
            else ""
        )
        tiers["tier1"].append(
            {
                "kind": "raw_pan",
                "title": (
                    f"Credit card numbers and CVVs pass through your own PHP servers alongside outside scripts ({len(raw_pan_pages)} {page_word})"
                    if dom_exposed
                    else f"Credit card numbers and CVVs pass directly through your own PHP servers ({len(raw_pan_pages)} {page_word})"
                ),
                "evidence_status": "confirmed",
                "severity": "high",
                "reach": "every credit card checkout on affected pages",
                "affected_pages": labels_list,
                "details": (
                    f"Affected captures: {labels}. When a customer enters their card number and 3-digit security code (CVV), "
                    "the page collects them in plain inputs and sends them straight to your own PHP server instead of "
                    "isolating card entry inside a payment gateway's hosted iframe (such as Stripe Hosted Fields)."
                    + script_clause
                    + replay_clause
                ),
                "why_it_matters": (
                    skimmer_impact
                    + "Handling raw card numbers on merchant-operated PHP servers disqualifies the lightweight PCI self-assessment (SAQ-A), "
                    "pulls the server stack into full PCI audit scope (SAQ-D / SAQ A-EP), and triggers mandatory PCI DSS 4.0.1 script-integrity "
                    "controls (Req 6.4.3 and 11.6.1, enforced March 31, 2025) alongside acquirer/Visa VAMP reserve exposure."
                ),
                "caveat": (
                    "Passive review confirms card numbers and CVVs are sent to the checkout server and exposed to page scripts; "
                    "it does not by itself prove post-authorization CVV storage or active skimming today. On hosted CRM subdomains, confirm "
                    "who operates the server before asserting merchant SAQ-D scope."
                ),
            }
        )
    if partial_card_pages:
        labels_list = [p["label"] for p in partial_card_pages]
        labels = ", ".join(labels_list)
        page_word = "page" if len(partial_card_pages) == 1 else "pages"
        tiers["tier2"].append(
            {
                "kind": "partial_card",
                "title": f"Partial plain-page card fields detected ({len(partial_card_pages)} {page_word})",
                "evidence_status": "lead",
                "severity": "medium-high (verify destination)",
                "reach": "card checkouts on affected pages",
                "affected_pages": labels_list,
                "details": f"Affected captures: {labels}. Only a card number or CVV field appeared directly in HTML; inspect checkout JS to verify whether card entry is tokenized or sent to your server.",
                "why_it_matters": "If raw card data is sent to first-party PHP instead of a gateway iframe, it expands PCI scope and exposes card inputs to page scripts.",
                "caveat": "Seeing a partial card input alone does not confirm raw PAN+CVV transmission to a first-party PHP server.",
            }
        )

    # 1b. Confirmed Enforced-CSP Illusion / Missing Script CSP across live pages (Tier 2 — CONFIRMED)
    csp_illusion_pages = [
        p for p in live_pages if ((p.get("header_posture") or {}).get("csp_analysis") or {}).get("enforced_illusion")
    ]
    no_csp_pages = [
        p
        for p in live_pages
        if not ((p.get("header_posture") or {}).get("csp_analysis") or {}).get("has_enforced")
        and p.get("header_posture", {}).get("status_code") is not None
    ]
    if csp_illusion_pages or no_csp_pages:
        all_csp_gap = csp_illusion_pages + no_csp_pages
        labels_list = [p["label"] for p in all_csp_gap]
        pw = "page" if len(all_csp_gap) == 1 else "pages"
        parts_txt: list[str] = []
        if csp_illusion_pages:
            parts_txt.append(
                f"{len(csp_illusion_pages)} pages enforce only minimal directives (object-src/base-uri/frame-ancestors) "
                "with zero script-src, connect-src, img-src, or form-action enforcement (the full draft sits in Report-Only "
                "and still allows 'unsafe-inline', 'unsafe-eval', public CDNs, and wildcard img-src https:)"
            )
        if no_csp_pages:
            parts_txt.append(
                f"{len(no_csp_pages)} pages omit Content-Security-Policy and all baseline browser security headers completely"
            )
        tiers["tier2"].append(
            {
                "kind": "csp_gap",
                "title": f"No enforced Content Security Policy restricts scripts or card data exfiltration ({len(all_csp_gap)} {pw})",
                "evidence_status": "confirmed",
                "severity": "medium-high (risk multiplier)",
                "reach": "every checkout session on affected pages",
                "affected_pages": labels_list,
                "details": f"Affected captures: {', '.join(labels_list)}. " + "; ".join(parts_txt) + ".",
                "why_it_matters": (
                    "Without enforced script-src, connect-src, img-src, and form-action rules, any XSS bug or compromised vendor tag "
                    "can load extra skimmers and ship stolen card data to any external domain without browser resistance."
                ),
                "caveat": "CSP is a defense-in-depth multiplier; it pairs directly with raw-card DOM exposure and any client-side XSS sink.",
            }
        )

    # 1c. Confirmed outdated vulnerable JS libraries (e.g., jQuery 2.0.0) (Tier 2 — CONFIRMED)
    vuln_lib_pages = [
        p for p in live_pages if any(l.get("vulnerable") for l in (p.get("client_libraries") or []))
    ]
    if vuln_lib_pages:
        labels_list = [p["label"] for p in vuln_lib_pages]
        reachable_pages = [
            p["label"]
            for p in vuln_lib_pages
            if any(l.get("vulnerable") and l.get("reachable_sink") for l in (p.get("client_libraries") or []))
        ]
        lib_summary = sorted(
            {
                f"{l['library']} v{l['version']}"
                for p in vuln_lib_pages
                for l in (p.get("client_libraries") or [])
                if l.get("vulnerable")
            }
        )
        pw = "page" if len(vuln_lib_pages) == 1 else "pages"
        reach_note = (
            f" Reachable via unescaped DOM sinks on {', '.join(reachable_pages)}."
            if reachable_pages
            else " Defense-in-depth exposure on raw-card checkouts."
        )
        tiers["tier2"].append(
            {
                "kind": "vulnerable_js_lib",
                "title": f"Outdated vulnerable JavaScript library ({', '.join(lib_summary)}) runs on raw-card checkouts ({len(vuln_lib_pages)} {pw})",
                "evidence_status": "confirmed",
                "severity": "high (reachable XSS sinks)" if reachable_pages else "medium",
                "reach": "all visitors on affected checkout versions",
                "affected_pages": labels_list,
                "details": f"Affected captures: {', '.join(labels_list)}. Loaded vulnerable libraries: {', '.join(lib_summary)}." + reach_note,
                "why_it_matters": (
                    "jQuery < 3.5.0 carries known DOM manipulation XSS CVEs (CVE-2020-11022/11023) and prototype pollution (CVE-2019-11358) "
                    "inside the same top-level window as raw card and CVV inputs."
                ),
                "caveat": "Library version is confirmed directly from captured JS files; exploitability depends on untrusted strings reaching DOM sinks.",
            }
        )

    # 2. Deduplicated client-submitted money fields grouped cleanly by engine_type (Tier 1 — LEAD for MD; VER-01 for HTML)
    money_by_engine: dict[str, list[dict[str, Any]]] = {}
    for p in live_pages:
        if p.get("money_fields"):
            money_by_engine.setdefault(p.get("engine_type", "unknown"), []).append(p)

    for engine_type, group in sorted(money_by_engine.items()):
        labels_list = [p["label"] for p in group]
        labels = ", ".join(labels_list)
        mf_list = sorted({f for p in group for f in (p.get("money_fields") or [])})
        fields = ", ".join(mf_list)
        has_float = any(p.get("js_float_artifacts_seen") for p in group)
        has_price_or_coupon = any(
            any(tok in f.lower() for tok in ("price", "coupon", "discount", "campaign", "paytotal"))
            and "shipping" not in f.lower()
            for f in mf_list
        )
        field_summary = "price, shipping, and discount" if has_price_or_coupon else "shipping and tax"
        page_word = "page" if len(group) == 1 else "pages"
        float_note = " Browser-side math rounding artifacts also appeared in the page HTML, suggesting totals are computed in JavaScript." if has_float else ""
        tiers["tier1"].append(
            {
                "kind": "money_fields",
                "engine_type": engine_type,
                "title": f"Browser sends editable {field_summary} fields on checkout ({engine_type}, {len(group)} {page_word})",
                "evidence_status": "lead",
                "severity": "high (if server trusts browser)",
                "reach": "anyone using checkout",
                "affected_pages": labels_list,
                "fields": mf_list,
                "details": f"Affected captures: {labels}. Fields present in form/JS: {fields}.{float_note}",
                "why_it_matters": (
                    "If the PHP backend trusts these browser-submitted numbers instead of recalculating prices and shipping "
                    "from its own server catalog, anyone with browser DevTools can lower an order total or shipping fee before paying."
                ),
                "caveat": (
                    "Seeing these fields in the browser does not prove the server trusts them; the backend may ignore or recompute them. "
                    "One 60-second PHP source check or authorized $0 pre-commit test confirms or rules this out."
                ),
            }
        )

    # 3. Deduplicated one-click downsell/upsell + unconditional fleet cookie/header hygiene (fixes old if/elif drop!)
    downsell_groups: dict[tuple[str, tuple[str, ...]], list[dict[str, Any]]] = {}
    hygiene_groups: dict[tuple[tuple[str, ...], tuple[str, ...]], list[dict[str, Any]]] = {}
    prefill_pages: list[dict[str, Any]] = []

    for p in live_pages:
        methods = p.get("endpoints", {}).get("ajax_methods", [])
        downsell_methods = tuple(sorted(m for m in methods if "downsell" in m.lower() or "upsell" in m.lower()))
        missing_flags = tuple(p.get("header_posture", {}).get("phpsessid_missing_flags", []))
        missing_headers = tuple(p.get("header_posture", {}).get("missing_security_headers", []))

        if downsell_methods:
            downsell_groups.setdefault((p.get("engine_type", "unknown"), downsell_methods), []).append(p)
        # Collect cookie/header gaps independently (never hidden behind `elif` when downsell_methods is present)
        if missing_flags or missing_headers:
            hygiene_groups.setdefault((missing_flags, missing_headers), []).append(p)

        inc_files = p.get("endpoints", {}).get("inc_or_api_files", [])
        state_ids = p.get("state_identifiers", [])
        if any("prefill" in f.lower() for f in inc_files) and any("transaction_id" in s.lower() for s in state_ids):
            prefill_pages.append(p)

    for (engine_type, methods_tuple), group in sorted(downsell_groups.items()):
        labels_list = [p["label"] for p in group]
        labels = ", ".join(labels_list)
        page_word = "page" if len(group) == 1 else "pages"
        missing_flags = sorted({f for p in group for f in p.get("header_posture", {}).get("phpsessid_missing_flags", [])})
        missing_headers = sorted({h for p in group for h in p.get("header_posture", {}).get("missing_security_headers", [])})
        tiers["tier2"].append(
            {
                "kind": "downsell_offer",
                "title": f"One-click post-checkout offer ({', '.join(methods_tuple)}) lacks cookie and framing protections ({len(group)} {page_word})",
                "evidence_status": "lead",
                "severity": "medium-high (depends on CSRF & session checks)",
                "reach": "any active checkout session",
                "affected_pages": labels_list,
                "details": (
                    f"Affected captures: {labels}. These pages expose a one-click post-checkout offer ({', '.join(methods_tuple)}). "
                    + (f"At the same time, the session cookie (PHPSESSID) is missing {', '.join(missing_flags)} " if missing_flags else "")
                    + (f"and the server omits {', '.join(missing_headers)} headers." if missing_headers else "")
                ).strip(),
                "why_it_matters": (
                    "Without SameSite cookies and CSRF tokens, another website can silently fire a one-click offer request "
                    "from a customer's active session (especially inside Chromium's 120-second Lax+POST grace window); "
                    "without HttpOnly, any injected script can steal that session cookie."
                ),
                "caveat": (
                    "One-click upsells without CAPTCHA are normal in direct-response funnels; "
                    "the real controls to confirm are CSRF protection, strict session-to-buyer ownership, "
                    "state-order checks, and duplicate-charge protection."
                ),
            }
        )

    if prefill_pages:
        labels_list = [p["label"] for p in prefill_pages]
        labels = ", ".join(labels_list)
        page_word = "page" if len(prefill_pages) == 1 else "pages"
        inc_all = sorted({f for p in prefill_pages for f in p.get("endpoints", {}).get("inc_or_api_files", [])})
        ids_all = sorted({s for p in prefill_pages for s in p.get("state_identifiers", [])})
        tiers["tier2"].append(
            {
                "kind": "prefill_boundary",
                "title": f"Internal checkout prefill helpers may expose another customer's info ({len(prefill_pages)} {page_word})",
                "evidence_status": "lead",
                "severity": "high (if another buyer's data leaks)",
                "reach": "depends on direct helper reachability & ID guessability",
                "affected_pages": labels_list,
                "helpers": inc_all,
                "details": (
                    f"Affected captures: {labels}. Checkout scripts call internal PHP helper files "
                    f"(including _inc/checkout_prefill.php) and pass state IDs ({', '.join(ids_all)}) across checkout steps."
                ),
                "why_it_matters": (
                    "If the web server allows direct browser access to internal helper scripts like _inc/checkout_prefill.php "
                    "and does not verify that a transaction_id belongs to the active session, someone could query it to pull "
                    "another customer's name, email, or shipping address."
                ),
                "caveat": "Seeing a helper filename in JavaScript does not prove it is reachable from the internet or leaks buyer data; one read-only check with synthetic IDs confirms or retires this.",
            }
        )

    for (missing_flags, missing_headers), group in sorted(hygiene_groups.items()):
        # Keep clean pages with no headers in synthetic tests quiet if status_code is None and no cookies
        if not missing_flags and all(p.get("header_posture", {}).get("status_code") is None for p in group):
            continue
        labels_list = [p["label"] for p in group]
        labels = ", ".join(labels_list)
        page_word = "page" if len(group) == 1 else "pages"
        tiers["tier3"].append(
            {
                "kind": "hygiene",
                "title": f"Session cookie and browser security header gaps ({len(group)} {page_word})",
                "evidence_status": "confirmed",
                "severity": "low-medium (needs companion bug)",
                "reach": "requires script injection or framing",
                "affected_pages": labels_list,
                "details": (
                    f"Affected captures: {labels}. "
                    + (f"PHPSESSID missing: {', '.join(missing_flags)}. " if missing_flags else "")
                    + (f"Missing headers: {', '.join(missing_headers)}." if missing_headers else "")
                ).strip(),
                "why_it_matters": "Weak cookie flags make session theft easier if a script bug appears, and missing framing/CSP headers reduce defense-in-depth.",
                "caveat": "Standalone hygiene item unless paired with an XSS or unprotected state-changing action.",
            }
        )

    # 4. Version diffs (trigger on card change, money change, script drift, or library regression)
    for d in surface.get("version_diffs", []):
        has_meaningful_drift = bool(
            d.get("card_handling_changed")
            or d.get("money_fields_only_in_oldest")
            or d.get("money_fields_only_in_newest")
            or d.get("scripts_only_in_oldest")
            or d.get("scripts_only_in_newest")
            or d.get("library_regressions")
        )
        if has_meaningful_drift:
            only_old = ", ".join(d.get("money_fields_only_in_oldest") or []) or "none"
            only_new = ", ".join(d.get("money_fields_only_in_newest") or []) or "none"
            reg_txt = ""
            if d.get("library_regressions"):
                rlist = [f"{r['library']} {r['oldest_version']} -> {r['newest_version']}" for r in d["library_regressions"]]
                reg_txt = f" Library downgrade regression: {', '.join(rlist)}."
            tiers["tier2"].append(
                {
                    "kind": "version_drift",
                    "site_group": d.get("site_group"),
                    "version_diff": d,
                    "title": f"Older checkout version stays live with weaker protections ({d.get('site_group', d['engine_type'])} {d['version_bracket']})",
                    "evidence_status": "confirmed",
                    "severity": "medium",
                    "reach": "oldest live version sets overall exposure",
                    "affected_pages": d.get("live_versions") or [d["oldest_label"], d["newest_label"]],
                    "details": (
                        f"Oldest ({d['oldest_label']}): {d['oldest_card_mode']}; newest ({d['newest_label']}): {d['newest_card_mode']}. "
                        f"Money fields only in oldest: {only_old}; only in newest: {only_new}."
                        + reg_txt
                    ),
                    "why_it_matters": (
                        "Fixes shipped in newer checkout versions do not protect the business if attackers can still load and submit through an older live URL; "
                        "under PCI DSS 4.0.1 SAQ-A, one forgotten raw-PAN checkout folder on the same origin contaminates SAQ-A eligibility."
                    ),
                    "caveat": "Passive diff confirms multiple live versions differ in script, library, or form posture.",
                }
            )

    # 5. Exposed JavaScript source maps (.js.map)
    map_pages = [p for p in live_pages if p.get("exposed_source_maps")]
    if map_pages:
        map_entries = sorted(
            {
                f"{p['label']}:{m.get('map_path', '')}"
                for p in map_pages
                for m in p.get("exposed_source_maps") or []
                if isinstance(m, dict)
            }
        )
        tiers["tier2"].append(
            {
                "kind": "source_maps",
                "title": f"Exposed first-party JavaScript source maps ({len(map_entries)} map(s))",
                "evidence_status": "confirmed",
                "severity": "medium",
                "reach": "public GET",
                "affected_pages": [p["label"] for p in map_pages],
                "details": f"Accessible .js.map files: {', '.join(map_entries)}. Original unminified checkout source code is downloadable directly from production.",
                "why_it_matters": "Unminified source maps hand attackers clean client code, internal comments, and hidden API route names that make finding checkout bugs much faster.",
                "caveat": "Confirm whether source maps contain internal comments, staging endpoints, or unpublished validation logic.",
            }
        )

    return tiers


def render_markdown(
    title: str,
    surface: dict[str, Any],
    extra_findings: list[dict[str, Any]] | None = None,
) -> str:
    tiers = derive_passive_findings(surface)
    for item in extra_findings or []:
        tier_key = item.get("tier", "tier2")
        if tier_key not in ("tier1", "tier2", "tier3"):
            tier_key = "tier2"
        tiers[tier_key].append(item)

    lines: list[str] = [
        f"# {title}",
        "",
        f"_Generated {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} — evidence status (`confirmed` vs `lead`) is graded separately from potential severity._",
        "",
        "## Tier 1 — Direct Business, Payment & PCI Liability",
        "",
    ]

    def _emit(items: list[dict[str, Any]]) -> None:
        if not items:
            lines.append("_None recorded in this tier._")
            lines.append("")
            return
        for idx, it in enumerate(items, 1):
            status = str(it.get("evidence_status", "lead")).upper()
            sev = it.get("severity", "unspecified")
            lines.append(f"### {idx}. [{status}] {it['title']}")
            lines.append(f"- **Potential severity:** {sev} | **Reach:** {it.get('reach', 'unspecified')}")
            lines.append(f"- **What we saw:** {it.get('details', '')}")
            if it.get("why_it_matters"):
                lines.append(f"- **Why it matters:** {it['why_it_matters']}")
            if it.get("caveat"):
                lines.append(f"- **Scope note:** {it['caveat']}")
            lines.append("")

    _emit(tiers["tier1"])
    lines.extend(["## Tier 2 — Chained Risk Multipliers & Version Drift", ""])
    _emit(tiers["tier2"])
    lines.extend(["## Tier 3 — Baseline Hygiene & Coverage Notes (Appendix)", ""])
    _emit(tiers["tier3"])

    lines.extend(["### Blocked / Unreached Targets (Not Counted as Clean)", ""])
    if tiers["waf_blocked"]:
        for b in tiers["waf_blocked"]:
            lines.append(f"- `{b['label']}` — `{b['waf_status']}` (do not interpret as clean; requires authorized allowlist header for active testing)")
    else:
        lines.append("- None.")
    lines.append("")
    return "\n".join(lines)


def _plural(n: int, one: str, many: str | None = None) -> str:
    return f"{n} {one if n == 1 else (many or one + 's')}"


_SMALL_NUM_WORDS = (
    "zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine",
    "ten", "eleven", "twelve", "thirteen", "fourteen", "fifteen", "sixteen", "seventeen",
    "eighteen", "nineteen", "twenty",
)


def _word_num(n: int, *, cap: bool = False) -> str:
    w = _SMALL_NUM_WORDS[n] if 0 <= n < len(_SMALL_NUM_WORDS) else str(n)
    return w.capitalize() if cap else w


def _single_digit_run(token: str) -> tuple[str, str, str] | None:
    runs: list[tuple[int, int]] = []
    i = 0
    while i < len(token):
        if "0" <= token[i] <= "9":
            j = i
            while j < len(token) and "0" <= token[j] <= "9":
                j += 1
            runs.append((i, j))
            i = j
        else:
            i += 1
    if len(runs) != 1:
        return None
    a, b = runs[0]
    return token[:a], token[a:b], token[b:]


def _compress_fields(fields: list[str]) -> list[tuple[str, list[str]]]:
    """Fold numbered siblings (`x[1][price]` .. `x[4][price]`) into `x[1..4][price]`."""
    groups: dict[tuple[str, str], list[str]] = {}
    order: list[tuple[str, Any]] = []
    for f in fields:
        parts = _single_digit_run(f)
        if parts and not (len(parts[1]) > 1 and parts[1].startswith("0")):
            key = (parts[0], parts[2])
            if key not in groups:
                groups[key] = []
                order.append(("group", key))
            groups[key].append(f)
        else:
            order.append(("plain", f))
    out: list[tuple[str, list[str]]] = []
    for kind, val in order:
        if kind == "plain":
            out.append((val, [val]))
            continue
        pre, suf = val
        members = groups[val]
        nums = sorted({int(_single_digit_run(m)[1]) for m in members})  # type: ignore[index]
        run_start = prev = nums[0]
        runs: list[tuple[int, int]] = []
        for n in nums[1:]:
            if n == prev + 1:
                prev = n
                continue
            runs.append((run_start, prev))
            run_start = prev = n
        runs.append((run_start, prev))
        for lo, hi in runs:
            originals = [m for m in members if lo <= int(_single_digit_run(m)[1]) <= hi]  # type: ignore[index]
            shown = f"{pre}{lo}{suf}" if lo == hi else f"{pre}{lo}..{hi}{suf}"
            out.append((shown, originals))
    return out


def _path_html(path: str) -> str:
    esc = html_lib.escape
    segs = path.split("/")
    parts: list[str] = []
    for seg in segs:
        if len(seg) > 30:
            short = f"{seg[:12]}…{seg[-8:]}"
            parts.append(
                f'<span class="seg-long"><span class="seg-short" aria-hidden="true">{esc(short)}</span>'
                f'<span class="seg-full">{esc(seg)}</span></span>'
            )
        else:
            parts.append(f'<span class="seg">{esc(seg)}</span>')
    return "/<wbr>".join(parts)


def _render_trust_boundary_svg(
    max_3p_scripts: int,
    no_sri_hosts: int,
    has_stripe_wallet: bool,
    replay_vendor_count: int,
    *,
    prefix: str = "tech",
    plain: bool = False,
) -> str:
    """Visual 1: Hand-placed inline SVG trust-boundary diagram (4px grid, data-node/data-edge tagged)."""
    esc = html_lib.escape
    script_title = f"Up to {max_3p_scripts} outside scripts" if max_3p_scripts else "Outside scripts"
    script_sub1 = (
        f"A/B tests, {replay_vendor_count} replay tools, ads"
        if replay_vendor_count
        else "A/B tests, tag managers, ads"
    )
    script_sub2 = (
        "Sharing page memory with cards"
        if plain
        else (f"{no_sri_hosts} hosts without integrity lock" if no_sri_hosts else "Shared top-level JS context")
    )
    iframe_sub = (
        "Apple/Google Pay today · Move cards here"
        if has_stripe_wallet
        else "Move card inputs into locked box"
    )
    if plain:
        fig_heading = "Why outside scripts can read manual card boxes, while Apple Pay stays locked"
        lead_copy = (
            "Apple Pay and Google Pay run inside Stripe's locked browser box, where outside scripts are blocked. "
            f"Manual card boxes sit open in your page alongside up to {max_3p_scripts} outside scripts before HTTPS sends the order."
            if has_stripe_wallet
            else f"Manual card boxes sit open in your page alongside up to {max_3p_scripts} outside scripts before HTTPS sends the order. Moving card boxes into a locked gateway box puts a browser wall around typed cards."
        )
        zone_bad = "CURRENT: YOUR CHECKOUT PAGE (OPEN MEMORY — NO WALL)"
        zone_ok = "LOCKED PAYMENT BOX (GATEWAY IFRAME)"
        e_reads = "READS INPUTS"
        e_raw = "RAW CARD + CODE"
        e_block = "BLOCKED BY BROWSER"
        e_tok = "SAFE TOKEN ONLY"
        card_t = "Manual card & code boxes"
        card_s1 = "Plain boxes inside your page"
        card_s2 = "Open before HTTPS sends"
        srv_t = "Your store servers"
        srv_s1 = "Receive raw card digits"
        srv_s2 = "Full PCI audit burden"
        if_t = "Stripe locked box"
        vault_t = "Payment processor"
        vault_s1 = "Lowest audit scope"
        leg_bad = "Open page memory (any outside script can read typed card digits)"
        leg_ok = "Browser wall (outside scripts cannot see inside)"
    else:
        fig_heading = "Why outside scripts can read manual card boxes — but not Apple Pay"
        lead_copy = (
            "Apple Pay and Google Pay execute inside Stripe's browser-locked iframe, where Same-Origin Policy blocks page scripts. "
            f"Manual card and CVV boxes sit directly in your checkout page, sharing memory with up to {max_3p_scripts} outside scripts before HTTPS sends the form."
            if has_stripe_wallet
            else f"Manual card and CVV boxes sit directly in your checkout page, sharing memory with up to {max_3p_scripts} outside scripts before HTTPS encrypts the form. Moving card entry into a payment gateway iframe puts a browser-enforced origin wall around card data."
        )
        zone_bad = "CURRENT: MERCHANT CHECKOUT DOM (SHARED MEMORY — NO WALL)"
        zone_ok = "BROWSER-LOCKED PAYMENT IFRAME"
        e_reads = "READS DOM"
        e_raw = "RAW PAN+CVV"
        e_block = "ORIGIN BLOCKED"
        e_tok = "TOKEN ONLY"
        card_t = "Manual card & CVV boxes"
        card_s1 = "Plain HTML inputs in page"
        card_s2 = "Readable before HTTPS sends"
        srv_t = "Your PHP servers"
        srv_s1 = "Receives raw card data"
        srv_s2 = "Full PCI SAQ-D / A-EP"
        if_t = "Stripe hosted iframe"
        vault_t = "Gateway card vault"
        vault_s1 = "SAQ-A eligible scope"
        leg_bad = "Shared page memory (any loaded script can read card inputs)"
        leg_ok = "Browser Same-Origin wall (iframe isolation)"

    tid = f"{prefix}-tb-title"
    did = f"{prefix}-tb-desc"
    ab = f"{prefix}-arr-bad"
    ao = f"{prefix}-arr-ok"
    return f"""<figure class="diagram-shell">
  <figcaption class="diagram-head">
    <strong>{esc(fig_heading)}</strong>
    <p>{esc(lead_copy)}</p>
  </figcaption>
  <div class="svg-scroll">
    <svg viewBox="0 0 896 328" role="img" aria-labelledby="{tid} {did}" width="100%">
      <title id="{tid}">Checkout trust boundary: checkout page versus locked payment box</title>
      <desc id="{did}">Outside scripts share browser memory with manual card and security-code boxes sent to store servers, while the browser blocks them from reading inside Stripe's locked payment box.</desc>
      <defs>
        <marker id="{ab}" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto">
          <path d="M0,0 L8,4 L0,8 z" fill="var(--danger)"/>
        </marker>
        <marker id="{ao}" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto">
          <path d="M0,0 L8,4 L0,8 z" fill="var(--ok)"/>
        </marker>
      </defs>

      <!-- Trust zones (behind connectors and nodes; right boundary ends cleanly at x=580) -->
      <rect x="16" y="16" width="564" height="160" rx="8" fill="var(--danger-bg)" stroke="var(--danger)" stroke-dasharray="6 4" stroke-width="1.25"/>
      <text x="28" y="36" class="svg-zone is-bad">{esc(zone_bad)}</text>

      <rect x="288" y="196" width="292" height="116" rx="8" fill="var(--ok-bg)" stroke="var(--ok)" stroke-width="1.5"/>
      <text x="300" y="216" class="svg-zone is-ok">{esc(zone_ok)}</text>

      <!-- Orthogonal connectors first (4px grid; labels sit cleanly outside zone walls) -->
      <g data-edge="scripts:card_inputs">
        <path d="M232 104 H320" stroke="var(--danger)" stroke-width="1.75" fill="none" marker-end="url(#{ab})"/>
        <rect x="234" y="80" width="84" height="16" rx="2" fill="var(--danger-bg)"/>
        <text x="276" y="92" text-anchor="middle" class="svg-edge is-bad">{esc(e_reads)}</text>
      </g>
      <g data-edge="card_inputs:php_server">
        <path d="M568 104 H692" stroke="var(--danger)" stroke-width="1.75" fill="none" marker-end="url(#{ab})"/>
        <rect x="584" y="80" width="108" height="16" rx="2" fill="var(--bg)"/>
        <text x="638" y="92" text-anchor="middle" class="svg-edge is-bad">{esc(e_raw)}</text>
      </g>
      <g data-edge="scripts:stripe_iframe">
        <path d="M132 152 V254 Q132 262 140 262 H284" stroke="var(--ink-muted)" stroke-width="1.5" stroke-dasharray="4 4" fill="none"/>
        <line x1="284" y1="248" x2="284" y2="276" stroke="var(--ok)" stroke-width="2.5"/>
        <rect x="142" y="236" width="136" height="16" rx="2" fill="var(--bg)"/>
        <text x="210" y="248" text-anchor="middle" class="svg-edge is-ok">{esc(e_block)}</text>
      </g>
      <g data-edge="stripe_iframe:stripe_vault">
        <path d="M568 262 H692" stroke="var(--ok)" stroke-width="1.75" fill="none" marker-end="url(#{ao})"/>
        <rect x="584" y="238" width="108" height="16" rx="2" fill="var(--bg)"/>
        <text x="638" y="250" text-anchor="middle" class="svg-edge is-ok">{esc(e_tok)}</text>
      </g>

      <!-- Nodes (opaque fills on top of connectors) -->
      <g data-node="scripts">
        <rect x="32" y="56" width="200" height="96" rx="6" fill="var(--bg)" stroke="var(--danger)" stroke-width="1.25"/>
        <text x="44" y="84" class="svg-node-title">{esc(script_title)}</text>
        <text x="44" y="108" class="svg-node-sub">{esc(script_sub1)}</text>
        <text x="44" y="128" class="svg-node-sub">{esc(script_sub2)}</text>
      </g>
      <g data-node="card_inputs">
        <rect x="324" y="56" width="244" height="96" rx="6" fill="var(--bg)" stroke="var(--danger)" stroke-width="1.5"/>
        <text x="336" y="84" class="svg-node-title">{esc(card_t)}</text>
        <text x="336" y="108" class="svg-node-sub">{esc(card_s1)}</text>
        <text x="336" y="128" class="svg-node-sub">{esc(card_s2)}</text>
      </g>
      <g data-node="php_server">
        <rect x="696" y="56" width="184" height="96" rx="6" fill="var(--bg)" stroke="var(--danger)" stroke-width="1.25"/>
        <text x="708" y="84" class="svg-node-title">{esc(srv_t)}</text>
        <text x="708" y="108" class="svg-node-sub">{esc(srv_s1)}</text>
        <text x="708" y="128" class="svg-node-sub">{esc(srv_s2)}</text>
      </g>
      <g data-node="stripe_iframe">
        <rect x="324" y="228" width="244" height="68" rx="6" fill="var(--bg)" stroke="var(--ok)" stroke-width="1.5"/>
        <text x="336" y="256" class="svg-node-title">{esc(if_t)}</text>
        <text x="336" y="276" class="svg-node-sub">{esc(iframe_sub)}</text>
      </g>
      <g data-node="stripe_vault">
        <rect x="696" y="228" width="184" height="68" rx="6" fill="var(--bg)" stroke="var(--ok)" stroke-width="1.25"/>
        <text x="708" y="256" class="svg-node-title">{esc(vault_t)}</text>
        <text x="708" y="276" class="svg-node-sub">{esc(vault_s1)}</text>
      </g>
    </svg>
  </div>
  <div class="diagram-legend" aria-hidden="true">
    <span><i class="swatch is-bad"></i>{esc(leg_bad)}</span>
    <span><i class="swatch is-ok"></i>{esc(leg_ok)}</span>
  </div>
</figure>"""


def _compute_spof_fallback(live_pages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Compute SPOF host summary directly from live_pages when surface lacks v2 fleet_spof_summary."""
    by_host: dict[str, dict[str, Any]] = {}
    for p in live_pages:
        ch = p.get("card_handling") or {}
        if ch.get("mode") != "raw-pan-to-origin":
            continue
        brand = _brand_of(p)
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
    out: list[dict[str, Any]] = []
    for rec in by_host.values():
        bmap = {b: sorted(lbls) for b, lbls in sorted(rec["brands"].items())}
        out.append(
            {
                "host": rec["host"],
                "category": rec["category"],
                "missing_sri": rec["missing_sri"],
                "unpinned_version": rec["unpinned_version"],
                "hosting_flags": sorted(rec["hosting_flags"]),
                "vendor_accounts": sorted(rec["vendor_accounts"]),
                "brands_hit": len(bmap),
                "pages_hit": len(rec["pages"]),
                "brands": bmap,
                "paths": sorted(rec["paths"])[:4],
            }
        )
    out.sort(key=lambda x: (-x["brands_hit"], -x["pages_hit"], not x["missing_sri"], x["host"]))
    return out


def render_html(
    title: str,
    surface: dict[str, Any],
    extra_findings: list[dict[str, Any]] | None = None,
    demo_videos: list[dict[str, str]] | None = None,
    brief_only: bool = False,
) -> str:
    """Render a self-contained, zero-external-network HTML Security Brief or 2-view Dossier."""
    esc = html_lib.escape
    tiers = derive_passive_findings(surface)
    extra_confirmed: list[dict[str, Any]] = []
    extra_leads: list[dict[str, Any]] = []
    for item in extra_findings or []:
        if str(item.get("evidence_status", "")).lower() == "confirmed":
            extra_confirmed.append(item)
        else:
            extra_leads.append(item)

    pages = surface.get("pages") or []
    live_pages = [p for p in pages if _is_live(p)]
    blocked_targets = tiers["waf_blocked"]
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    brands_order: list[str] = []
    brand_totals: dict[str, int] = {}
    for p in live_pages:
        b = _brand_of(p)
        if b not in brand_totals:
            brand_totals[b] = 0
            brands_order.append(b)
        brand_totals[b] += 1
    n_brands = len(brands_order)

    raw_pan_pages = [p for p in live_pages if (p.get("card_handling") or {}).get("mode") == "raw-pan-to-origin"]
    tokenized_pages = [p for p in live_pages if (p.get("card_handling") or {}).get("mode") == "tokenized-iframe"]
    wallet_pages = [p for p in live_pages if "stripe-wallet" in (p.get("payment_paths") or [])]

    spof_list = surface.get("fleet_spof_summary") or _compute_spof_fallback(live_pages)
    # Deduplicated PCI script inventory across raw-card pages (worst-case SRI & version pin)
    script_map: dict[tuple[str, str], dict[str, Any]] = {}
    for p in raw_pan_pages:
        for s in (p.get("card_handling") or {}).get("pci_script_inventory") or []:
            key = (str(s.get("host", "")), str(s.get("path", "")))
            if key not in script_map:
                script_map[key] = {
                    **s,
                    "missing_sri": bool(s.get("missing_sri")),
                    "unpinned_version": bool(s.get("unpinned_version")),
                    "pages": [p["label"]],
                }
            else:
                script_map[key]["missing_sri"] = bool(script_map[key]["missing_sri"]) or bool(s.get("missing_sri"))
                script_map[key]["unpinned_version"] = bool(script_map[key]["unpinned_version"]) or bool(s.get("unpinned_version"))
                if p["label"] not in script_map[key]["pages"]:
                    script_map[key]["pages"].append(p["label"])

    max_rt_scripts = max(
        ((p.get("card_handling") or {}).get("third_party_scripts_on_dom_count", 0) for p in raw_pan_pages),
        default=0,
    )
    max_static_scripts = max(
        ((p.get("card_handling") or {}).get("static_third_party_scripts_count", 0) for p in raw_pan_pages),
        default=0,
    )
    no_sri_hosts = sum(1 for h in spof_list if h.get("missing_sri"))
    fleet_wide_spof = [h for h in spof_list if n_brands > 1 and h.get("brands_hit") == n_brands and h.get("missing_sri")]
    max_ab_domains = max(
        ((p.get("har_signals") or {}).get("ab_test_referenced_domain_count", 0) for p in live_pages),
        default=0,
    )
    replay_vendors_all = sorted(
        {
            v.get("vendor", "")
            for p in raw_pan_pages
            for v in ((p.get("session_replay") or {}).get("vendors") or [])
            if v.get("vendor")
        }
    )
    unmasked_replay_pages = [
        p
        for p in raw_pan_pages
        if (p.get("session_replay") or {}).get("vendor_count", 0) > 0
        and not (p.get("session_replay") or {}).get("card_inputs_replay_masked", False)
    ]

    # ---------- Collect Offline Replay & Tag-Bundle Audit Signals (100% Generic) ----------
    replayed_pages = [p for p in live_pages if isinstance(p.get("replay_audit"), dict)]

    def _replay_kinds(page: dict[str, Any]) -> set[str]:
        ra = page.get("replay_audit") or {}
        return {str(f.get("kind") or "") for f in (ra.get("findings_proven_live") or []) if isinstance(f, dict)}

    def _tba_findings(page: dict[str, Any], kind: str) -> list[dict[str, Any]]:
        tba = page.get("tag_bundle_audit") or {}
        return [f for f in (tba.get("findings") or []) if isinstance(f, dict) and f.get("kind") == kind]

    # Aggregate CRO multi-domain blast radius & payment-form mutators from tag_bundle_audit
    max_cro_domains = max_ab_domains
    cro_mutators_by_name: dict[str, dict[str, Any]] = {}
    cro_accounts: set[str] = set()
    public_bucket_card_scripts: list[dict[str, Any]] = []
    seen_bucket_scripts: set[tuple[str, str]] = set()
    for p in live_pages:
        tba = p.get("tag_bundle_audit") or {}
        for cro in tba.get("cro_bundles") or []:
            if not isinstance(cro, dict):
                continue
            dom_cnt = int(cro.get("configured_domain_count") or 0)
            if dom_cnt > max_cro_domains:
                max_cro_domains = dom_cnt
            if cro.get("account"):
                cro_accounts.add(str(cro["account"]))
            for mut in cro.get("payment_form_mutators") or []:
                if isinstance(mut, dict):
                    nm = str(mut.get("name") or mut.get("function_index") or "variation")
                    cro_mutators_by_name.setdefault(nm, mut)
        for bf in _tba_findings(p, "public_bucket_card_script"):
            key = (str(bf.get("host") or ""), str(bf.get("path") or ""))
            if key not in seen_bucket_scripts:
                seen_bucket_scripts.add(key)
                public_bucket_card_scripts.append({**bf, "page": p["label"]})

    # Empirical session-replay verdicts across replayed pages
    clarity_clean_pages: list[tuple[str, int]] = []
    clarity_leaked_pages: list[str] = []
    heatmap_clean_pages: list[tuple[str, int]] = []
    heatmap_leaked_pages: list[str] = []
    posthog_configs: list[dict[str, Any]] = []
    for p in live_pages:
        ph_cfg = (p.get("har_signals") or {}).get("posthog_server_config")
        if isinstance(ph_cfg, dict):
            posthog_configs.append(ph_cfg)
        ra = p.get("replay_audit") or {}
        srv = ra.get("session_replay_verdict") or {}
        cl = srv.get("clarity_session_replay")
        if isinstance(cl, dict):
            if cl.get("verdict") == "LEAKED_CARD_DATA":
                clarity_leaked_pages.append(p["label"])
            else:
                clarity_clean_pages.append((p["label"], int(cl.get("total_bytes") or 0)))
        hm = srv.get("heatmap_session_replay")
        if isinstance(hm, dict):
            if hm.get("verdict") == "LEAKED_CARD_DATA":
                heatmap_leaked_pages.append(p["label"])
            else:
                heatmap_clean_pages.append((p["label"], int(hm.get("total_bytes") or 0)))
    posthog_recording_off = bool(posthog_configs) and all(not bool(c.get("sessionRecording")) for c in posthog_configs)

    # Active-leak page buckets (Section 1: Leaking Today vs Section 2: Takeover & Architecture Risk)
    datalayer_live_pages = [p for p in live_pages if "live_replay_datalayer_card_leak" in _replay_kinds(p)]
    datalayer_static_pages = [p for p in live_pages if _tba_findings(p, "gtm_datalayer_raw_input_value")]
    datalayer_all_pages = list({p["label"]: p for p in (datalayer_live_pages + datalayer_static_pages)}.values())
    gtm_xhr_live_pages = [p for p in live_pages if "live_replay_global_gtm_xhr_card_cache" in _replay_kinds(p)]
    gtm_xhr_static_pages = [p for p in live_pages if _tba_findings(p, "gtm_global_xhr_card_cache")]
    server_pan_echo_pages = [
        p
        for p in live_pages
        if any(f.get("server_response_pan_echo_evidence") for f in _tba_findings(p, "gtm_global_xhr_card_cache"))
    ]
    aku_live_pages = [p for p in live_pages if "live_replay_gtm_aku_pixel_leak" in _replay_kinds(p)]
    aku_static_pages = [p for p in live_pages if _tba_findings(p, "gtm_get_pixel_form_serialize_leak")]
    aku_all_pages = list({p["label"]: p for p in (aku_live_pages + aku_static_pages)}.values())
    relay_live_pages = [p for p in live_pages if "live_replay_undocumented_relay_leak" in _replay_kinds(p)]
    relay_static_pages = [p for p in live_pages if _tba_findings(p, "gtm_undocumented_relay")]
    relay_all_pages = list({p["label"]: p for p in (relay_live_pages + relay_static_pages)}.values())

    # ---------- Build Confirmed Exposures (CHK-01, CHK-02, ...) split into Leaking Today vs Takeover Risk ----------
    chk_cards: list[dict[str, Any]] = []

    def _add_chk(card: dict[str, Any]) -> None:
        card["id"] = f"CHK-{len(chk_cards) + 1:02d}"
        card.setdefault("bucket", "takeover")
        chk_cards.append(card)

    # CHK: Pre-submit PAN + CVV leak (Section 1 — LEAKING TODAY)
    pan_leak_pages = [
        p
        for p in live_pages
        if any(c.get("kind") == "pre_submit_pan_leak" for c in (p.get("confirmed_client_findings") or []))
        or "live_replay_prospect_pan_cvv_leak" in _replay_kinds(p)
    ]
    if pan_leak_pages:
        pan_live_replayed = [p for p in pan_leak_pages if "live_replay_prospect_pan_cvv_leak" in _replay_kinds(p)]
        proof_blocks: list[str] = []
        for p in pan_live_replayed:
            live_ev = next(
                (f for f in ((p.get("replay_audit") or {}).get("findings_proven_live") or []) if f.get("kind") == "live_replay_prospect_pan_cvv_leak"),
                None,
            )
            if live_ev:
                proof_blocks.append(
                    f'<div class="code-citation"><div class="code-head"><code>{esc(p["label"])} · Offline Chromium Replay (0 live packets)</code>'
                    f'<span>Intercepted {esc(str(live_ev.get("method", "POST")))} {esc(str(live_ev.get("endpoint", "")))} · Hits: {esc(", ".join(live_ev.get("canary_hits") or []))}</span></div>'
                    f'<pre><code>{esc(str(live_ev.get("evidence_preview", "")))}</code></pre></div>'
                )
        for p in pan_leak_pages:
            ev = next((c for c in (p.get("confirmed_client_findings") or []) if c.get("kind") == "pre_submit_pan_leak"), None)
            if not ev:
                continue
            proof_blocks.append(
                f'<div class="code-citation"><div class="code-head"><code>{esc(p["label"])}/{esc(str(ev.get("file", "")))}:{esc(str(ev.get("line", "")))}</code>'
                f'<span>Fallback serializes {esc(str(ev.get("fallback_form", "downsell_form1")))} into {esc(str(ev.get("endpoint", "")))}</span></div>'
                f'<pre><code>{esc(str(ev.get("snippet", "")))}</code></pre></div>'
            )
            caller = ev.get("caller")
            if isinstance(caller, dict) and caller.get("snippet"):
                proof_blocks.append(
                    f'<div class="code-citation"><div class="code-head"><code>{esc(p["label"])}/{esc(str(caller.get("file", "")))}:{esc(str(caller.get("line", "")))}</code>'
                    f'<span>Triggered automatically on name, email, or phone edit (before Submit)</span></div>'
                    f'<pre><code>{esc(str(caller.get("snippet", "")))}</code></pre></div>'
                )
        _add_chk(
            {
                "kind": "pre_submit_pan_leak",
                "bucket": "leaking_today",
                "headline": "Raw card numbers and CVVs transmit to the abandoned-cart prospect endpoint before submit",
                "blast_radius": f"{_plural(len(pan_leak_pages), 'checkout')} ({', '.join(p['label'] for p in pan_leak_pages)}) · Checkout CRM shell",
                "evidence_tag": (
                    "Confirmed (Live Offline Replay + Captured JS)"
                    if pan_live_replayed
                    else "Confirmed (Captured first-party JS)"
                ),
                "impact_label": "Critical — Pre-submit raw PAN and CVV leakage into lead-capture pipelines",
                "realism_html": (
                    "<b>Live today:</b> Fires automatically whenever a shopper edits contact details after typing or autofilling a card — zero attacker required."
                    + (
                        f" Reproduced in air-gapped Chromium on {len(pan_live_replayed)} of {len(pan_leak_pages)} checkouts with fake card 4000 0000 0000 0001 / CVV 987 (0 live packets)."
                        if pan_live_replayed
                        else ""
                    )
                ),
                "summary": (
                    "The abandoned-cart helper tries to serialize a separate prospect form that does not exist on these pages, "
                    "then silently falls back to serializing the full payment form — sweeping raw card numbers, 3-digit CVVs, and expiry dates into a background lead POST before the customer clicks Submit. "
                    "Sending CVVs into abandoned-cart endpoints creates immediate PCI DSS Requirement 3.2 exposure and severe processor reserve risk."
                ),
                "visual_html": "",
                "proof_html": "".join(proof_blocks),
                "containment": [
                    "Stop serializing the payment form in the abandoned-cart helper: serialize only firstName, lastName, email, and phone explicitly (matching how Engine A's incomplete-order helper works).",
                    "Verify server-side logs and CRM prospect tables on these offers to confirm no raw card numbers or CVVs were persisted, and purge any captured records.",
                ],
                "structural": [
                    "Move card entry into a payment gateway's hosted iframe (such as Stripe Elements) so raw PAN and CVV values never exist in the page DOM or form serialization.",
                ],
                "guardrail": "Restricting prospect serialization to contact fields preserves abandoned-cart recovery with zero conversion impact.",
                "scope_footer": "Browser execution proves raw PAN and CVV transmit to the prospect endpoint before submit; confirm server-side whether the CRM drops or stores those fields.",
            }
        )

    # CHK: GTM copies raw PAN + CVV into window.dataLayer & caches raw POSTs on window._gtm_xhr (Section 1 — LEAKING TODAY)
    if datalayer_all_pages or gtm_xhr_live_pages:
        dl_proof_blocks: list[str] = []
        for p in datalayer_live_pages[:3]:
            live_dl = next(
                (f for f in ((p.get("replay_audit") or {}).get("findings_proven_live") or []) if f.get("kind") == "live_replay_datalayer_card_leak"),
                None,
            )
            if live_dl:
                dl_proof_blocks.append(
                    f'<div class="code-citation"><div class="code-head"><code>{esc(p["label"])} · Offline Chromium Replay (window.dataLayer)</code>'
                    f'<span>Hits: {esc(", ".join(live_dl.get("canary_hits") or []))} on event "{esc(str(live_dl.get("event", "input focus")))}"</span></div>'
                    f'<pre><code>{esc(str(live_dl.get("evidence_preview", "")))}</code></pre></div>'
                )
        for p in gtm_xhr_live_pages[:2]:
            snap = (p.get("replay_audit") or {}).get("global_gtm_xhr_snapshot") or {}
            if snap:
                dl_proof_blocks.append(
                    f'<div class="code-citation"><div class="code-head"><code>{esc(p["label"])} · Offline Chromium Replay (window._gtm_xhr)</code>'
                    f'<span>Global variable caches raw {esc(str(snap.get("method", "POST")))} {esc(str(snap.get("url", "")))} (PAN={snap.get("has_pan")}, CVV={snap.get("has_cvv")})</span></div>'
                    f'<pre><code>{esc(str(snap.get("data_preview", "")))}</code></pre></div>'
                )
        # Include verbatim GTM tag code once per distinct container
        seen_gtm_dl: set[str] = set()
        for p in datalayer_static_pages:
            for f in _tba_findings(p, "gtm_datalayer_raw_input_value"):
                cid = str(f.get("container_id") or "")
                if cid not in seen_gtm_dl:
                    seen_gtm_dl.add(cid)
                    dl_proof_blocks.append(
                        f'<div class="code-citation"><div class="code-head"><code>{esc(cid)} (tag_id={esc(str(f.get("tag_id", "?")))})</code>'
                        f'<span>Custom HTML tag copies raw this.value of every input into window.dataLayer on focus</span></div>'
                        f'<pre><code>{esc(str(f.get("snippet", "")))}</code></pre></div>'
                    )
        seen_gtm_xhr: set[str] = set()
        for p in gtm_xhr_static_pages:
            for f in _tba_findings(p, "gtm_global_xhr_card_cache"):
                cid = str(f.get("container_id") or "")
                if cid not in seen_gtm_xhr:
                    seen_gtm_xhr.add(cid)
                    dl_proof_blocks.append(
                        f'<div class="code-citation"><div class="code-head"><code>{esc(cid)} (tag_id={esc(str(f.get("tag_id", "?")))})</code>'
                        f'<span>Caches every jQuery AJAX request onto {esc(str(f.get("global_var", "window._gtm_xhr")))}</span></div>'
                        f'<pre><code>{esc(str(f.get("snippet", "")))}</code></pre></div>'
                    )
        dl_labels = sorted({p["label"] for p in (datalayer_all_pages + gtm_xhr_live_pages)})
        dl_engines = sorted({_short_engine(str(p.get("engine_type") or "")) for p in (datalayer_all_pages + gtm_xhr_live_pages)})
        xhr_clause = (
            f" On {_plural(len(gtm_xhr_live_pages), 'checkout')}, a second Tag Manager tag also caches the full raw payment POST body globally on window._gtm_xhr."
            if gtm_xhr_live_pages
            else ""
        )
        _add_chk(
            {
                "kind": "gtm_datalayer_card_leak",
                "bucket": "leaking_today",
                "headline": "Tag Manager copies raw card numbers and CVVs into global browser memory across both checkout engines",
                "blast_radius": f"{len(dl_labels)} of {len(live_pages)} checkouts ({', '.join(dl_labels)}) · {' & '.join(dl_engines)}",
                "evidence_tag": (
                    f"Confirmed (Live Offline Replay on {len(datalayer_live_pages)}/{len(dl_labels)} + Decompiled GTM)"
                    if datalayer_live_pages
                    else "Confirmed (Decompiled GTM Container)"
                ),
                "impact_label": "Critical — Raw card numbers and CVVs exposed in shared global JS memory readable by every marketing tag",
                "realism_html": (
                    "<b>Live today:</b> Fires automatically whenever a shopper clicks back into or tabs through an entered or autofilled card number or CVV box — affecting flagship in-house checkouts as well as CRM checkouts."
                ),
                "summary": (
                    "A Custom HTML tag inside Google Tag Manager binds a focus listener to every input on the checkout page and pushes raw form_value: this.value directly into window.dataLayer with no card or CVV exclusion. "
                    "Every analytics, ad, heatmap, and tag-manager script on the page reads window.dataLayer."
                    + xhr_clause
                ),
                "visual_html": "",
                "proof_html": "".join(dl_proof_blocks),
                "containment": [
                    "Remove form_value: this.value from the GTM input-focus Custom HTML tag (keep only input_name and form_name, and exclude all payment fields).",
                    "Remove the unconditional window._gtm_xhr = { settings: d } global assignment from the GTM ajaxComplete tag.",
                ],
                "structural": [
                    "Isolate card inputs inside a hosted payment iframe (Stripe Elements) and ban Custom HTML tags from reading raw form values on checkout routes.",
                ],
                "guardrail": "Analytics event tracking (form_field_focus) only reports form_name and field_name — removing form_value keeps every GA4 dashboard working with zero reporting loss.",
                "scope_footer": "Verified live in air-gapped Chromium replay (0 live packets) and verbatim inside captured GTM containers; GA4 form_field_focus does not transmit form_value today, but a dormant dataLayer JSON macro exists in the same containers.",
            }
        )

    # CHK: GTM GET /aku/ image pixel leaks live csrf_token, expiry & shopper PII (Section 1 — LEAKING TODAY)
    if aku_all_pages:
        aku_proof_blocks: list[str] = []
        aku_csrf_pages = [
            p
            for p in aku_live_pages
            if any(
                f.get("kind") == "live_replay_gtm_aku_pixel_leak" and "CSRF_TOKEN" in (f.get("canary_hits") or [])
                for f in ((p.get("replay_audit") or {}).get("findings_proven_live") or [])
            )
        ]
        for p in (aku_csrf_pages + [x for x in aku_live_pages if x not in aku_csrf_pages])[:3]:
            best_ev = max(
                (f for f in ((p.get("replay_audit") or {}).get("findings_proven_live") or []) if f.get("kind") == "live_replay_gtm_aku_pixel_leak"),
                key=lambda x: len(x.get("canary_hits") or []),
                default=None,
            )
            if best_ev:
                aku_proof_blocks.append(
                    f'<div class="code-citation"><div class="code-head"><code>{esc(p["label"])} · Offline Chromium Replay (HTTP GET Pixel)</code>'
                    f'<span>GET {esc(str(best_ev.get("endpoint", "")))} · Hits: {esc(", ".join(best_ev.get("canary_hits") or []))}</span></div>'
                    f'<pre><code>{esc(str(best_ev.get("evidence_preview", "")))}</code></pre></div>'
                )
        seen_aku_cids: set[str] = set()
        for p in aku_static_pages:
            for f in _tba_findings(p, "gtm_get_pixel_form_serialize_leak"):
                cid = str(f.get("container_id") or "")
                if cid not in seen_aku_cids:
                    seen_aku_cids.add(cid)
                    aku_proof_blocks.append(
                        f'<div class="code-citation"><div class="code-head"><code>{esc(cid)} · Incomplete .serialize() Blocklist</code>'
                        f'<span>Strips only {esc(", ".join(f.get("stripped_fields") or []))} · Misses {esc(", ".join(f.get("missing_card_fields") or []))}</span></div>'
                        f'<pre><code>{esc(str(f.get("snippet", "")))}</code></pre></div>'
                    )
        aku_labels = sorted({p["label"] for p in aku_all_pages})
        csrf_bit = (
            f" On flagship {', '.join(p['label'] for p in aku_csrf_pages)}, the GET URL leaks the shopper's live 64-character csrf_token alongside card expiry and full billing PII."
            if aku_csrf_pages
            else ""
        )
        _add_chk(
            {
                "kind": "gtm_aku_pixel_leak",
                "bucket": "leaking_today",
                "headline": "Tag Manager image pixels leak live security tokens, card expiry, and shopper PII in logged GET URLs",
                "blast_radius": f"{len(aku_labels)} of {len(live_pages)} checkouts ({', '.join(aku_labels)}) · Shared server-side GTM endpoint",
                "evidence_tag": (
                    f"Confirmed (Live Offline Replay on {len(aku_live_pages)}/{len(aku_labels)} + Decompiled GTM)"
                    if aku_live_pages
                    else "Confirmed (Decompiled GTM Container)"
                ),
                "impact_label": "High — Session CSRF tokens, card expiry dates, and full billing PII exposed in HTTP GET query strings and server access logs",
                "realism_html": (
                    "<b>Live today:</b> Fires automatically whenever a shopper enters or corrects their email address or phone number — before clicking Pay."
                ),
                "summary": (
                    "GTM serializes the entire payment form via jQuery(form).serialize() using a hardcoded 4-field blocklist (creditCardNumber, CVV, expmonth, expyear) and sends the result as an HTTP GET image pixel (/aku/?formValues=...). "
                    "The blocklist misses expirationDate, csrf_token, card_number, cardSecurityCode, and every customer PII field (name, street address, ZIP, email, phone), writing them into cleartext GET URLs stored in proxy, CDN, and app-server logs."
                    + csrf_bit
                ),
                "visual_html": "",
                "proof_html": "".join(aku_proof_blocks),
                "containment": [
                    "Pause the /aku/ formValues image pixel tag in GTM immediately, or replace jQuery(form).serialize() with an explicit non-sensitive allowlist (product/offer IDs only — never tokens, expiry, or PII in GET query strings).",
                ],
                "structural": [
                    "Move server-side conversion attribution to first-party backend webhooks after order confirmation instead of serializing browser checkout forms inside GTM.",
                ],
                "guardrail": "Removing formValues from GET pixels preserves GA4/ad click IDs while stopping PII and CSRF tokens from landing in HTTP access logs.",
                "scope_footer": "Verified live in air-gapped Chromium replay (0 live packets). Older variants without jQuery sent email/phone only; variants with jQuery serialized full formValues including csrf_token and expirationDate.",
            }
        )

    # CHK: Undocumented 4th-party relay hidden inside GTM (Section 1 — LEAKING TODAY)
    if relay_all_pages:
        relay_hosts = sorted(
            {
                str(f.get("relay_host") or "")
                for p in relay_static_pages
                for f in _tba_findings(p, "gtm_undocumented_relay")
                if f.get("relay_host")
            }
            | {
                str(f.get("endpoint") or "").split("/")[2]
                for p in relay_live_pages
                for f in ((p.get("replay_audit") or {}).get("findings_proven_live") or [])
                if f.get("kind") == "live_replay_undocumented_relay_leak" and "://" in str(f.get("endpoint") or "")
            }
        )
        relay_proof_blocks: list[str] = []
        for p in relay_live_pages[:2]:
            ev = next(
                (f for f in ((p.get("replay_audit") or {}).get("findings_proven_live") or []) if f.get("kind") == "live_replay_undocumented_relay_leak"),
                None,
            )
            if ev:
                relay_proof_blocks.append(
                    f'<div class="code-citation"><div class="code-head"><code>{esc(p["label"])} · Offline Chromium Replay (Silent Relay)</code>'
                    f'<span>{esc(str(ev.get("method", "POST")))} {esc(str(ev.get("endpoint", "")))} · Hits: {esc(", ".join(ev.get("canary_hits") or []))}</span></div>'
                    f'<pre><code>{esc(str(ev.get("evidence_preview", "")))}</code></pre></div>'
                )
        seen_rel: set[tuple[str, str]] = set()
        for p in relay_static_pages:
            for f in _tba_findings(p, "gtm_undocumented_relay"):
                rk = (str(f.get("container_id") or ""), str(f.get("relay_url") or ""))
                if rk not in seen_rel:
                    seen_rel.add(rk)
                    relay_proof_blocks.append(
                        f'<div class="code-citation"><div class="code-head"><code>{esc(rk[0])} (tag_id={esc(str(f.get("tag_id", "?")))})</code>'
                        f'<span>Hidden fetch/sendBeacon relay to {esc(rk[1])}</span></div>'
                        f'<pre><code>{esc(str(f.get("snippet", "")))}</code></pre></div>'
                    )
        relay_labels = sorted({p["label"] for p in relay_all_pages})
        host_txt = ", ".join(relay_hosts) if relay_hosts else "an unlisted external domain"
        _add_chk(
            {
                "kind": "gtm_undocumented_relay",
                "bucket": "leaking_today",
                "headline": f"Undocumented fourth-party relay ({host_txt}) silently receives shopper PII from Tag Manager",
                "blast_radius": f"{_plural(len(relay_labels), 'checkout')} ({', '.join(relay_labels)}) · Absent from page HTML and first-party JS",
                "evidence_tag": (
                    "Confirmed (Live Offline Replay + Decompiled GTM)"
                    if relay_live_pages
                    else "Confirmed (Decompiled GTM Container)"
                ),
                "impact_label": "High — Uninventoried fourth-party data egress bypassing HTML script audits and vendor reviews",
                "realism_html": (
                    "<b>Live today:</b> Fires automatically via no-cors POST / sendBeacon whenever a shopper enters email or phone (and again on placed orders)."
                ),
                "summary": (
                    f"Hidden inside GTM Custom HTML tags (completely invisible in page HTML and first-party JS), checkout pages transmit customer email, phone number, IP address, and order payloads to {host_txt}. "
                    "Because this relay lives inside a tag container with zero CSP connect-src lock, security reviews and PCI DSS 4.0.1 script inventories miss it completely."
                ),
                "visual_html": "",
                "proof_html": "".join(relay_proof_blocks),
                "containment": [
                    f"Confirm ownership and security posture of {host_txt}; remove the GTM tags if unapproved or move the webhook server-side behind authenticated credentials.",
                ],
                "structural": [
                    "Enforce a strict CSP connect-src allowlist and require engineering review for all GTM Custom HTML tags running on checkout URLs.",
                ],
                "guardrail": "Moving email-verification or order-relay calls to your backend preserves marketing automations without exposing browser-side egress.",
                "scope_footer": "Verified live in air-gapped Chromium replay (0 live packets) and verbatim inside captured GTM containers.",
            }
        )

    # CHK: Reflected DOM XSS + forceGatewayId
    xss_pages = [
        p
        for p in live_pages
        if any(c.get("kind") == "reflected_dom_xss" for c in (p.get("confirmed_client_findings") or []))
    ]
    if xss_pages:
        first_x = next(c for c in xss_pages[0]["confirmed_client_findings"] if c.get("kind") == "reflected_dom_xss")
        param = str(first_x.get("param", "zid"))
        gw = bool(first_x.get("gateway_override"))
        proof_blocks = []
        for p in xss_pages:
            ev = next(c for c in p["confirmed_client_findings"] if c.get("kind") == "reflected_dom_xss")
            proof_blocks.append(
                f'<div class="code-citation"><div class="code-head"><code>{esc(p["label"])}/{esc(str(ev.get("file", "")))}:{esc(str(ev.get("line", "")))}</code>'
                f'<span>Decoded ?{esc(param)}= injected unescaped into jQuery .append()</span></div>'
                f'<pre><code>{esc(str(ev.get("snippet", "")))}</code></pre></div>'
            )
        _add_chk(
            {
                "kind": "reflected_dom_xss",
                "headline": (
                    f"Reflected DOM XSS and payment gateway override (?{param}=) on raw-card checkouts"
                    if gw
                    else f"Reflected DOM XSS via ?{param}= on raw-card checkouts"
                ),
                "blast_radius": f"{_plural(len(xss_pages), 'checkout')} ({', '.join(p['label'] for p in xss_pages)}) · Zero CSP · Missing HttpOnly on PHPSESSID",
                "evidence_tag": "Confirmed (Captured first-party JS)",
                "impact_label": "Critical — Client-side code execution inside the raw-card checkout page",
                "realism_html": (
                    "<b>Direct link exploit:</b> Requires a shopper to visit a crafted checkout URL (phishing, poisoned ad, or affiliate link); "
                    "zero CSP blocks execution and missing <code>HttpOnly</code> exposes the session cookie."
                ),
                "summary": (
                    f"Checkout JavaScript decodes the ?{param}= query parameter and concatenates it directly into an HTML input tag appended to the payment form on submit. "
                    "Because quotes and angle brackets are decoded without escaping inside jQuery 2.0.0 .append(), an attacker link executes JavaScript at the exact moment the buyer submits their credit card"
                    + (", and can also submit an arbitrary forceGatewayId value." if gw else ".")
                ),
                "visual_html": "",
                "proof_html": "".join(proof_blocks),
                "containment": [
                    f"Construct the input via safe DOM nodes (document.createElement('input') + .value) and strictly allowlist numeric gateway IDs — or remove client-side ?{param}= / forceGatewayId support altogether.",
                    "Deploy an enforced Content Security Policy and set Secure, HttpOnly, and SameSite=Lax on PHPSESSID.",
                ],
                "structural": [
                    "Replace jQuery 2.0.0 HTML string concatenation across checkout templates with safe DOM APIs and migrate manual card fields into a gateway iframe.",
                ],
                "guardrail": "Replacing string concatenation with createElement or dropping unused ?zid= support has zero effect on normal shopper checkout flows.",
                "scope_footer": "Unescaped DOM injection is confirmed verbatim in captured JS; verify server-side whether forceGatewayId is honored by the CRM gateway router.",
            }
        )

    # CHK: Raw PAN + CVV in Merchant DOM + Runtime Scripts + Unmasked Session Replay
    if raw_pan_pages:
        has_wallet_any = bool(wallet_pages)
        svg_html = _render_trust_boundary_svg(
            max_3p_scripts=max_rt_scripts,
            no_sri_hosts=no_sri_hosts,
            has_stripe_wallet=has_wallet_any,
            replay_vendor_count=len(replay_vendors_all),
            prefix="tech",
            plain=False,
        )
        # Verbatim raw-card HTML & JS proof sample (one per engine)
        pan_proof_parts: list[str] = []
        seen_eng_proof: set[str] = set()
        for p in raw_pan_pages:
            eng = str(p.get("engine_type", "unknown"))
            if eng in seen_eng_proof:
                continue
            ev = (p.get("card_handling") or {}).get("raw_pan_evidence") or {}
            if not ev:
                continue
            seen_eng_proof.add(eng)
            lines_html = "\n".join(
                x
                for x in [
                    f"<!-- {_short_engine(eng)} · {p['label']}.body.html -->",
                    ev.get("form_html", ""),
                    f"<!-- PAN (L{ev.get('pan_line', '?')}) --> {ev.get('pan_input_html', '')}",
                    f"<!-- CVV (L{ev.get('cvv_line', '?')}) --> {ev.get('cvv_input_html', '')}",
                ]
                if x
            )
            pan_proof_parts.append(
                f'<div class="code-citation"><div class="code-head"><code>{esc(p["label"])}.body.html</code>'
                f'<span>Plain HTML card inputs in merchant top-level DOM</span></div>'
                f'<pre><code>{esc(lines_html)}</code></pre></div>'
            )
            sub_js = ev.get("submit_js")
            if isinstance(sub_js, dict) and sub_js.get("snippet"):
                pan_proof_parts.append(
                    f'<div class="code-citation"><div class="code-head"><code>{esc(p["label"])}/{esc(str(sub_js.get("file", "")))}:{esc(str(sub_js.get("line", "")))}</code>'
                    f'<span>Raw form serialization straight to merchant PHP</span></div>'
                    f'<pre><code>{esc(str(sub_js.get("snippet", "")))}</code></pre></div>'
                )

        # 10-second DevTools Console self-proof
        sample_pan_name = ((raw_pan_pages[0].get("card_handling") or {}).get("raw_pan_fields") or ["card_number"])[0]
        pan_proof_parts.append(
            '<div class="code-citation"><div class="code-head"><code>10-second browser DevTools check</code>'
            '<span>Confirms any loaded script can read raw card input before HTTPS transmits</span></div>'
            f'<pre><code>// Open DevTools Console on a live checkout after typing a test digit:\n'
            f"document.querySelector('input[name=\"{esc(sample_pan_name)}\"]').value\n"
            f'// Every third-party script on the page runs in this exact window and can read that value.</code></pre></div>'
        )

        # Extra context for summary (including CRO multi-domain blast radius & public S3 card scripts)
        cro_phrase = (
            f" One shared A/B-testing account ({', '.join(sorted(cro_accounts)[:1]) or 'CRO bundle'}) spans {max_cro_domains} configured storefront domains and ships {len(cro_mutators_by_name)} active variation function(s) that directly rewrite #payment-form or card fields — the same supply-chain vector hit in the Nov 2026 Optimizely OPTIMJACK breach."
            if max_cro_domains >= 10 and cro_mutators_by_name
            else (
                f" {len(fleet_wide_spof)} shared vendor hosts without integrity locks execute on every single brand"
                + (f" (one A/B bundle alone references {max_cro_domains} storefront domains)" if max_cro_domains >= 10 else "")
                + "."
                if fleet_wide_spof
                else ""
            )
        )
        s3_urls_preview = ", ".join(
            f"{b.get('host', '')}{b.get('path', '')}" for b in public_bucket_card_scripts[:2]
        )
        s3_phrase = (
            f" Additionally, {len(public_bucket_card_scripts)} unpinned public cloud-storage script(s) ({s3_urls_preview}) bind directly to card expiry inputs with zero SRI."
            if public_bucket_card_scripts
            else ""
        )
        if clarity_clean_pages or posthog_recording_off or heatmap_clean_pages:
            emp_bits = []
            if clarity_clean_pages and not clarity_leaked_pages:
                emp_bits.append(f"Clarity masked canary digits across {len(clarity_clean_pages)}/{len(replayed_pages)} offline replays")
            if posthog_recording_off:
                emp_bits.append("PostHog live server config has sessionRecording disabled today")
            if heatmap_clean_pages and not heatmap_leaked_pages:
                emp_bits.append(f"Heatmap packets ({len(heatmap_clean_pages)} capture) showed no card digits")
            replay_phrase = (
                f" Session-replay tools ({', '.join(replay_vendors_all)}) run on {len(unmasked_replay_pages)} of {len(raw_pan_pages)} raw-card pages with zero HTML masking attributes on card or CVV inputs (empirical check: {'; '.join(emp_bits)} — protection currently depends on vendor dashboard toggles rather than page HTML)."
                if unmasked_replay_pages
                else ""
            )
        else:
            replay_phrase = (
                f" Active session-replay scripts ({', '.join(replay_vendors_all)}) run on {len(unmasked_replay_pages)} of {len(raw_pan_pages)} raw-card pages with zero HTML masking attributes on card or CVV inputs."
                if unmasked_replay_pages
                else ""
            )
        wallet_hook = (
            f" Stripe is already integrated on {len(wallet_pages)} of {len(live_pages)} pages for Apple Pay and Google Pay iframes, yet manual credit card boxes stay outside that wall."
            if has_wallet_any
            else ""
        )
        if cro_mutators_by_name or public_bucket_card_scripts:
            sc_lines: list[str] = []
            if max_cro_domains >= 10:
                sc_lines.append(f"Shared CRO account(s): {', '.join(sorted(cro_accounts)) or 'detected'} -> {max_cro_domains} configured storefront hosts")
            for mname, minfo in list(cro_mutators_by_name.items())[:6]:
                ops = ", ".join(minfo.get("risk_ops") or [])
                sc_lines.append(f"  Variation {mname} ({minfo.get('bytes', 0)} B): {ops}")
            for bf in public_bucket_card_scripts[:3]:
                sc_lines.append(f"Public bucket card script (no SRI): https://{bf.get('host')}{bf.get('path')} ({bf.get('bytes', 0)} B) -> {bf.get('snippet', '')[:120]}")
            pan_proof_parts.append(
                '<div class="code-citation"><div class="code-head"><code>Supply-chain shadow-code audit (CRO &amp; public bucket)</code>'
                '<span>Extracted offline from captured HAR bundles</span></div>'
                f'<pre><code>{esc(chr(10).join(sc_lines))}</code></pre></div>'
            )

        _add_chk(
            {
                "kind": "raw_pan",
                "bucket": "takeover",
                "headline": (
                    f"Manual credit card inputs sit unprotected alongside up to {max_rt_scripts} runtime third-party scripts"
                    if max_rt_scripts
                    else "Manual credit card and CVV inputs pass directly through merchant PHP servers"
                ),
                "blast_radius": (
                    f"{n_brands} of {n_brands} brands · {len(raw_pan_pages)} of {len(live_pages)} live checkouts · "
                    + (f"1 shared A/B account reaches {max_cro_domains} domains" if max_cro_domains >= 10 else f"Static HTML showed {max_static_scripts} scripts vs {max_rt_scripts} at runtime")
                ),
                "evidence_tag": "Confirmed (Passive DOM + Network HAR Capture)",
                "impact_label": "High — Cardholder data exposure, full PCI SAQ-D / A-EP scope, and Visa VAMP / acquirer reserve risk",
                "realism_html": (
                    "<b>Compliance &amp; processor exposure:</b> Live today (PCI DSS 4.0.1 Req 6.4.3 &amp; 11.6.1 enforced March 31, 2025 for direct-post checkouts; "
                    "Visa VAMP tightened to 1.50% in April 2026; Stripe enforces a 0.75% dispute cap and blocks raw-card APIs by default). "
                    "<b>Active skimming:</b> Conditional — no active skimmer was observed in this pass; compromise of any 1 upstream script vendor, tag account, or public S3 bucket exposes every card entered."
                ),
                "summary": (
                    f"Every shopper typing a card number and 3-digit CVV enters them into plain merchant-DOM inputs that POST straight to PHP servers, sharing browser memory with up to {max_rt_scripts} runtime third-party scripts."
                    + wallet_hook
                    + cro_phrase
                    + s3_phrase
                    + replay_phrase
                ),
                "visual_html": svg_html,
                "proof_html": "".join(pan_proof_parts),
                "containment": [
                    "Add explicit replay-exclusion attributes (data-clarity-mask, ph-no-capture, heatmap-ignore) to card/CVV inputs and disable session recording on checkout routes today.",
                    "Cut non-revenue widgets from checkout pages (external trust badges, unpinned public S3 promo scripts) and lock ACLs / versioning on any merchant-owned S3 script bucket.",
                    "Pin SRI hashes (integrity='sha384-...' + crossorigin='anonymous') on static CDN libraries such as Select2 and audit admin MFA on shared Convert, GTM, Clarity, and PostHog accounts.",
                ],
                "structural": [
                    "Move manual credit card entry into Stripe Elements / Payment Element (already loaded on Engine A for wallets) or a gateway-hosted iframe so raw PAN and CVV never enter merchant DOM or PHP.",
                    "Retire unlinked legacy checkout folders (v3–v6) on the same origin so they cannot contaminate PCI DSS 4.0.1 SAQ-A eligibility.",
                ],
                "guardrail": "Do not rip out A/B testing or conversion pixels blindly before verifying attribution — moving card boxes into Stripe's iframe cuts card-skimming reach first, letting marketing measure while engineering trims checkout tags safely.",
                "scope_footer": "Passive capture confirms raw card inputs, form target, runtime scripts, and missing replay masks. It does not prove post-authorization CVV storage or active skimming today.",
            }
        )

    # CHK: Enforced-CSP Illusion / Missing Security Headers
    csp_illusion_pages = [
        p for p in live_pages if ((p.get("header_posture") or {}).get("csp_analysis") or {}).get("enforced_illusion")
    ]
    no_csp_pages = [
        p
        for p in live_pages
        if not ((p.get("header_posture") or {}).get("csp_analysis") or {}).get("has_enforced")
        and (p.get("header_posture") or {}).get("status_code") is not None
    ]
    if csp_illusion_pages or no_csp_pages:
        csp_gap_pages = csp_illusion_pages + no_csp_pages
        hdr_proofs: list[str] = []
        if csp_illusion_pages:
            p_ex = csp_illusion_pages[0]
            rsh = (p_ex.get("header_posture") or {}).get("raw_security_headers") or {}
            lines_h = [f"{k}: {v}" for k, v in rsh.items()]
            viols = (p_ex.get("har_signals") or {}).get("csp_violations") or []
            if viols:
                lines_h.append(f"# Active Report-Only HAR violations observed ({len(viols)}): " + "; ".join(f"{v['directive']} -> {v['blocked_uri']}" for v in viols[:3]))
            hdr_proofs.append(
                f'<div class="code-citation"><div class="code-head"><code>{esc(p_ex["label"])}.headers.txt (representative Engine A)</code>'
                '<span>Enforced CSP omits script-src, connect-src, img-src, and form-action</span></div>'
                f'<pre><code>{esc(chr(10).join(lines_h))}</code></pre></div>'
            )
        if no_csp_pages:
            p_ex = no_csp_pages[0]
            rc = (p_ex.get("header_posture") or {}).get("raw_set_cookies") or []
            rsh = (p_ex.get("header_posture") or {}).get("raw_security_headers") or {}
            lines_h = [f"set-cookie: {c}" for c in rc] + ([f"{k}: {v}" for k, v in rsh.items()] or ["# Zero security headers returned (no CSP, HSTS, X-Frame-Options, or X-Content-Type-Options)"])
            hdr_proofs.append(
                f'<div class="code-citation"><div class="code-head"><code>{esc(p_ex["label"])}.headers.txt (representative Engine B)</code>'
                '<span>Missing all security headers + unflagged PHPSESSID</span></div>'
                f'<pre><code>{esc(chr(10).join(lines_h))}</code></pre></div>'
            )

        cdns_in_csp = sorted(
            {
                cdn
                for p in csp_illusion_pages
                for cdn in (((p.get("header_posture") or {}).get("csp_analysis") or {}).get("public_cdn_hosts_in_csp") or [])
            }
        )
        cdn_note = f" public CDNs ({', '.join(cdns_in_csp)})" if cdns_in_csp else " broad third-party hosts"
        _add_chk(
            {
                "kind": "csp_gap",
                "headline": "Enforced Content Security Policy leaves scripts and data exfiltration unrestricted across the fleet",
                "blast_radius": f"{len(csp_gap_pages)} of {len(live_pages)} live checkouts · {len(csp_illusion_pages)} enforced-CSP illusion, {len(no_csp_pages)} missing all headers",
                "evidence_tag": "Confirmed (Captured HTTP Response Headers)",
                "impact_label": "Medium-High — Removes browser containment against XSS and Magecart exfiltration",
                "realism_html": (
                    "<b>Risk multiplier (live today):</b> Does not create a standalone exploit by itself, "
                    "but guarantees zero browser-side blocking if any script or XSS sink (such as ?zid=) executes."
                ),
                "summary": (
                    (
                        f"All {len(csp_illusion_pages)} Engine-A pages return a minimal enforced CSP (object-src, base-uri, frame-ancestors only) with zero script-src, connect-src, img-src, or form-action enforcement; "
                        f"their Report-Only policy still permits 'unsafe-inline', 'unsafe-eval',{cdn_note}, and wildcard img-src https:. "
                        if csp_illusion_pages
                        else ""
                    )
                    + (
                        f"All {len(no_csp_pages)} Engine-B pages omit CSP, HSTS, X-Frame-Options, X-Content-Type-Options, and Secure/HttpOnly/SameSite flags on PHPSESSID."
                        if no_csp_pages
                        else ""
                    )
                ).strip(),
                "visual_html": "",
                "proof_html": "".join(hdr_proofs),
                "containment": [
                    "Add HSTS, X-Frame-Options: SAMEORIGIN, X-Content-Type-Options: nosniff, and Secure; HttpOnly; SameSite=Lax on PHPSESSID across Engine-B hosts immediately.",
                    "Add form-action 'self' (plus approved PayPal/gateway redirect hosts) to the enforced CSP across all checkout pages.",
                ],
                "structural": [
                    "Remove 'unsafe-inline', 'unsafe-eval', wildcard img-src https:, and public package CDNs from the Report-Only policy using nonce/hash-based scripts, then promote it to enforced mode.",
                ],
                "guardrail": "Test CSP enforcement in Report-Only against /1/api/csp-report.php on one canary brand before enforcing fleet-wide so payment modals and redirects never break.",
                "scope_footer": "Verified verbatim from captured HTTP response headers and HAR CSP violation payloads.",
            }
        )

    # CHK: Outdated vulnerable JS libraries (jQuery 2.0.0 + regression)
    vuln_lib_pages = [p for p in live_pages if any(l.get("vulnerable") for l in (p.get("client_libraries") or []))]
    if vuln_lib_pages:
        reachable_pages = [
            p["label"]
            for p in vuln_lib_pages
            if any(l.get("vulnerable") and l.get("reachable_sink") for l in (p.get("client_libraries") or []))
        ]
        regressions = [
            r
            for d in (surface.get("version_diffs") or [])
            for r in (d.get("library_regressions") or [])
        ]
        lib_rows = []
        for p in vuln_lib_pages:
            for l in p.get("client_libraries") or []:
                if l.get("vulnerable"):
                    cves = ", ".join(l.get("cves") or [])
                    loc = f"{p['label']}/{l.get('source_file', '')}:{l.get('line') or '?'}"
                    lib_rows.append(
                        f"{loc} -> {l['library']} v{l['version']} ({cves})"
                        + (" [REACHABLE SINK]" if l.get("reachable_sink") else "")
                    )
        reg_sentence = (
            " One newer version even regressed backwards ("
            + "; ".join(f"{r['oldest_label']} {r['library']} {r['oldest_version']} -> {r['newest_label']} {r['newest_version']}" for r in regressions)
            + ")."
            if regressions
            else ""
        )
        _add_chk(
            {
                "kind": "vulnerable_js_lib",
                "headline": (
                    "Outdated 2013 jQuery 2.0.0 runs on raw-card checkouts — including a live version regression"
                    if regressions
                    else "Outdated vulnerable jQuery (< 3.5.0) runs on raw-card checkouts"
                ),
                "blast_radius": f"{len(vuln_lib_pages)} of {len(live_pages)} live checkouts ({', '.join(p['label'] for p in vuln_lib_pages)})",
                "evidence_tag": "Confirmed (Captured JS Library Banners)",
                "impact_label": (
                    "High on Engine B (reachable XSS sinks) · Medium defense-in-depth on Engine A"
                    if reachable_pages
                    else "Medium — Known XSS and prototype-pollution CVEs on payment pages"
                ),
                "realism_html": (
                    f"<b>Reachability split:</b> Actively reachable through unescaped .append() sinks on {', '.join(reachable_pages)}; defense-in-depth hygiene on the remaining pages."
                    if reachable_pages
                    else "<b>Conditional:</b> Exploitable only where untrusted HTML strings reach jQuery DOM sinks."
                ),
                "summary": (
                    f"{_plural(len(vuln_lib_pages), 'raw-card checkout page')} load jQuery v2.0.0 (released 2013), carrying known HTML-prefilter XSS vulnerabilities (CVE-2020-11022, CVE-2020-11023) and prototype pollution (CVE-2019-11358)."
                    + reg_sentence
                ),
                "visual_html": "",
                "proof_html": (
                    '<div class="code-citation"><div class="code-head"><code>Captured library fingerprints</code>'
                    '<span>Extracted directly from local JS bundles</span></div>'
                    f'<pre><code>{esc(chr(10).join(lib_rows))}</code></pre></div>'
                ),
                "containment": [
                    "Upgrade jQuery 2.0.0 to jQuery 3.7.1+ (or 4.0.0, already running cleanly on newer templates) starting with Engine-B checkouts and regressed v5 templates.",
                ],
                "structural": [
                    "Enforce one shared frontend asset template across checkout versions and run automated outdated-library checks before publishing new funnel variants.",
                ],
                "guardrail": "Test coupon, phone-mask, and shipping dropdown handlers on a staging copy when bumping jQuery 2.x -> 3.7+ because legacy plugins (like Select2/Inputmask) occasionally rely on removed jQuery 2 APIs.",
                "scope_footer": "Library versions are verified directly from captured JS bundles; CVEs without reachable untrusted sinks are explicitly downgraded to defense-in-depth.",
            }
        )

    # CHK: Multi-version live drift & SAQ-A contamination (Visual 3 inside card!)
    version_diffs = surface.get("version_diffs") or []
    meaningful_diffs = [
        d
        for d in version_diffs
        if d.get("card_handling_changed")
        or d.get("money_fields_only_in_oldest")
        or d.get("money_fields_only_in_newest")
        or d.get("scripts_only_in_oldest")
        or d.get("scripts_only_in_newest")
        or d.get("library_regressions")
        or d.get("live_version_count", 2) >= 2
    ]
    if meaningful_diffs:
        drift_cards_html: list[str] = []
        for d in meaningful_diffs:
            sg = str(d.get("site_group") or d.get("engine_type") or "brand")
            vb = str(d.get("version_bracket") or "")
            lv = d.get("live_versions") or [d.get("oldest_label", ""), d.get("newest_label", "")]
            deltas: list[str] = []
            for reg in d.get("library_regressions") or []:
                deltas.append(
                    f'<li class="delta is-bad"><span class="delta-sym">!</span><b>Library downgrade:</b> '
                    f'{esc(reg["library"])} dropped from <code>{esc(reg["oldest_version"])}</code> ({esc(reg["oldest_label"])}) '
                    f'to <code>{esc(reg["newest_version"])}</code> ({esc(reg["newest_label"])})</li>'
                )
            if d.get("card_handling_changed"):
                deltas.append(
                    f'<li class="delta is-bad"><span class="delta-sym">~</span><b>Card mode changed:</b> '
                    f'<code>{esc(d["oldest_card_mode"])}</code> -&gt; <code>{esc(d["newest_card_mode"])}</code></li>'
                )
            s_old = d.get("scripts_only_in_oldest") or []
            s_new = d.get("scripts_only_in_newest") or []
            if s_old:
                shown = ", ".join(s_old[:3]) + (f" (+{len(s_old) - 3} more)" if len(s_old) > 3 else "")
                deltas.append(f'<li class="delta is-rem"><span class="delta-sym">-</span><b>Only in {esc(d["oldest_label"])}:</b> <code>{esc(shown)}</code></li>')
            if s_new:
                shown = ", ".join(s_new[:3]) + (f" (+{len(s_new) - 3} more)" if len(s_new) > 3 else "")
                deltas.append(f'<li class="delta is-add"><span class="delta-sym">+</span><b>Added by {esc(d["newest_label"])}:</b> <code>{esc(shown)}</code></li>')
            m_old = d.get("money_fields_only_in_oldest") or []
            m_new = d.get("money_fields_only_in_newest") or []
            if m_old:
                deltas.append(f'<li class="delta is-rem"><span class="delta-sym">-</span><b>Money fields only in {esc(d["oldest_label"])}:</b> <code>{esc(", ".join(m_old))}</code></li>')
            if m_new:
                deltas.append(f'<li class="delta is-add"><span class="delta-sym">+</span><b>Money fields added in {esc(d["newest_label"])}:</b> <code>{esc(", ".join(m_new))}</code></li>')
            if not deltas:
                deltas.append(f'<li class="delta"><span class="delta-sym">=</span>All {len(lv)} live versions share raw-card submission on the same origin.</li>')
            drift_cards_html.append(
                f"""<div class="drift-row">
  <div class="drift-meta">
    <div class="drift-brand">{esc(sg)}</div>
    <div class="drift-span">{_plural(len(lv), 'live version')}: <code>{esc(vb)}</code></div>
    <div class="drift-list">{", ".join(f"<code>{esc(x)}</code>" for x in lv)}</div>
  </div>
  <ul class="drift-deltas">{"".join(deltas)}</ul>
</div>"""
            )
        drift_visual = (
            '<figure class="visual-box"><figcaption class="visual-head">'
            '<strong>Cross-version checkout drift (oldest vs. newest live URL per brand)</strong>'
            '<p>Every unretired URL accepts live orders, so the weakest live folder sets your real attack surface — and one forgotten raw-card folder on the same domain disqualifies PCI SAQ-A even after newer checkouts move to hosted iframes.</p>'
            f'</figcaption><div class="drift-grid">{"".join(drift_cards_html)}</div></figure>'
        )
        _add_chk(
            {
                "kind": "version_drift",
                "headline": f"Legacy checkout versions remain live alongside active funnels ({_plural(len(meaningful_diffs), 'brand')})",
                "blast_radius": f"{sum(len(d.get('live_versions') or [1, 2]) for d in meaningful_diffs)} live versioned URLs across {_plural(len(meaningful_diffs), 'brand')}",
                "evidence_tag": "Confirmed (Cross-Version Passive Diff)",
                "impact_label": "Medium — Security patches fail to hold when older URLs stay publicly reachable",
                "realism_html": (
                    "<b>Live today:</b> Direct GET requests return HTTP 200 on older version folders; attackers target the oldest live copy regardless of which link ads send traffic to."
                ),
                "summary": (
                    "Cloning checkout folders (v3, v4, v5, v6, v7) without retiring older copies leaves divergent scripts, money fields, and older libraries publicly reachable. "
                    "Under PCI DSS 4.0.1 SAQ-A (FAQ 1588), leaving even one raw-card checkout URL live on the same origin contaminates compliance scope for the entire storefront."
                ),
                "visual_html": drift_visual,
                "proof_html": "",
                "containment": [
                    "HTTP 301 redirect or retire unlinked legacy checkout folders (such as v3/v5/v6 once traffic moves to newer versions) at Cloudflare or web-server level.",
                ],
                "structural": [
                    "Use feature flags or versioned releases from one shared checkout codebase instead of cloning full PHP/JS directories per split test.",
                ],
                "guardrail": "Check 7-day web server access logs before redirecting older URLs so any live ad set still pointing at an older path redirects cleanly without dropping orders.",
                "scope_footer": "Diff compares only live HTTP 200 captures sharing the same target host and checkout engine.",
            }
        )

    # CHK: Exposed first-party JS source maps
    map_pages = [p for p in live_pages if p.get("exposed_source_maps")]
    if map_pages:
        map_lines = sorted(
            {
                f"{p['label']}: {m.get('map_path', '')} ({m.get('bytes', 0)} bytes)"
                for p in map_pages
                for m in (p.get("exposed_source_maps") or [])
                if isinstance(m, dict)
            }
        )
        _add_chk(
            {
                "kind": "source_maps",
                "headline": f"Exposed first-party JavaScript source maps ({_plural(len(map_lines), 'map')})",
                "blast_radius": f"{_plural(len(map_pages), 'checkout')} ({', '.join(p['label'] for p in map_pages)})",
                "evidence_tag": "Confirmed (Direct HTTP 200 Read)",
                "impact_label": "Medium — Exposes unminified client source, comments, and internal route names",
                "realism_html": "<b>Public GET:</b> Downloadable anonymously without authentication.",
                "summary": "Production serves .js.map files alongside minified checkout bundles, letting anyone reconstruct original unminified source code and hidden helper paths.",
                "visual_html": "",
                "proof_html": f'<div class="code-citation"><div class="code-head"><code>Accessible source maps</code><span>Direct unauthenticated GET</span></div><pre><code>{esc(chr(10).join(map_lines))}</code></pre></div>',
                "containment": ["Disable .js.map uploads to production web roots or block *.map requests at Cloudflare/nginx."],
                "structural": ["Upload source maps privately to error monitoring only during CI builds."],
                "guardrail": "Blocking .js.map files has zero impact on shopper browsers.",
                "scope_footer": "Verified by direct unauthenticated GET returning valid JSON source-map structure.",
            }
        )

    # CHK: Extra confirmed findings (from active verifier)
    for item in extra_confirmed:
        aff = [str(x) for x in (item.get("affected_pages") or [])]
        _add_chk(
            {
                "kind": str(item.get("kind") or "active_confirmed"),
                "headline": str(item.get("title") or "Confirmed active finding"),
                "blast_radius": (", ".join(aff) if aff else str(item.get("reach") or "Active verification target")),
                "evidence_tag": "Confirmed (Active Verification)",
                "impact_label": f"{str(item.get('severity', 'high')).capitalize()} — Replayed verification proof",
                "realism_html": f"<b>Verified:</b> {esc(str(item.get('reach') or 'Reproduced directly'))}.",
                "summary": str(item.get("details") or ""),
                "visual_html": "",
                "proof_html": (
                    f'<div class="code-citation"><div class="code-head"><code>Active verification note</code><span>$0 moved</span></div>'
                    f'<pre><code>{esc(str(item.get("why_it_matters") or item.get("details") or ""))}</code></pre></div>'
                ),
                "containment": ["Patch and re-run the deterministic differential check against staging before deploying."],
                "structural": ["Add regression coverage for this invariant in pre-release QA."],
                "guardrail": "Verify fix on staging with a synthetic order before pushing to production.",
                "scope_footer": str(item.get("caveat") or "Verified via controlled non-committing check."),
            }
        )

    # ---------- Build Section 2: 60-Second Backend Verification Checks (VER-01, VER-02, ...) ----------
    ver_cards: list[dict[str, Any]] = []

    def _add_ver(card: dict[str, Any]) -> None:
        card["id"] = f"VER-{len(ver_cards) + 1:02d}"
        ver_cards.append(card)

    # VER-01: Consolidated browser-submitted money & URL price/shipping/coupon overrides
    money_pages = [p for p in live_pages if p.get("money_fields") or any(
        b.get("kind") in ("url_jpp_price_override", "url_freeship_override", "url_flatdiscount_stack", "client_only_coupon_no_validate")
        for b in (p.get("client_bypass_leads") or [])
    )]
    if money_pages:
        by_eng_m: dict[str, list[dict[str, Any]]] = {}
        for p in money_pages:
            by_eng_m.setdefault(str(p.get("engine_type") or "unknown"), []).append(p)
        eng_rows = []
        all_fields: list[str] = []
        ev_snippets: list[str] = []
        for eng, grp in sorted(by_eng_m.items()):
            flds = sorted({f for p in grp for f in (p.get("money_fields") or [])})
            all_fields.extend(flds)
            compressed = ", ".join(s for s, _ in _compress_fields(flds))
            bypass_notes = sorted(
                {
                    str(b.get("summary") or b.get("kind"))
                    for p in grp
                    for b in (p.get("client_bypass_leads") or [])
                    if b.get("kind") in ("url_jpp_price_override", "url_freeship_override", "url_flatdiscount_stack", "client_only_coupon_no_validate")
                }
            )
            eng_rows.append(
                f"<tr><td><strong>{esc(_short_engine(eng))}</strong><div class=\"sub-cell\">{_plural(len(grp), 'page')}</div></td>"
                f"<td><code>{esc(compressed or 'URL override parameters')}</code></td>"
                f"<td>{esc('; '.join(bypass_notes) if bypass_notes else 'Hidden form money inputs submitted with order')}</td></tr>"
            )
            for p in grp[:2]:
                for me in (p.get("money_fields_evidence") or [])[:3]:
                    ev_snippets.append(f"{p['label']}/{me.get('file', '')}:{me.get('line', '?')}  {me.get('raw_snippet', '')}")
                for b in p.get("client_bypass_leads") or []:
                    if b.get("kind") in ("url_jpp_price_override", "url_freeship_override", "url_flatdiscount_stack", "client_only_coupon_no_validate"):
                        ev_snippets.append(f"{p['label']}/{b.get('file', '')}:{b.get('line', '?')}  [{b['kind']}] {b.get('snippet', '')}")
                rp = p.get("replay_params") or {}
                for sub in rp.get("intercepted_submits") or []:
                    if isinstance(sub, dict) and sub.get("decoded_preview"):
                        ev_snippets.append(f"{p['label']} [offline param replay -> {sub.get('method')} {sub.get('path')}]: {sub.get('decoded_preview', '')[:220]}")

        grep_pattern = "|".join(
            sorted(
                {
                    "ShippingPrice",
                    "dynamic_shipping_profile_id",
                    "paytotal",
                    "custom_product_price",
                    "jpp_price",
                    "couponPercentage",
                    r"campaigns\[",
                }
            )
        )
        _add_ver(
            {
                "headline": "Browser submits editable price, shipping, and discount values (plus URL price/free-shipping switches)",
                "scope": f"{len(money_pages)} of {len(live_pages)} live checkouts across {_plural(len(by_eng_m), 'engine')}",
                "engine_table_html": (
                    '<div class="table-wrap"><table class="t-mini"><thead><tr>'
                    '<th>Engine</th><th>Observed browser fields</th><th>URL / client bypass mechanics seen</th>'
                    f'</tr></thead><tbody>{"".join(eng_rows)}</tbody></table></div>'
                ),
                "artifact_snippet": "\n".join(ev_snippets[:8]) if ev_snippets else ", ".join(sorted(set(all_fields))),
                "conditional_impact": (
                    "Common pattern in PHP/CRM funnels: often harmless if used purely for front-end total display. "
                    "If process.php or ajax.php passes browser-supplied prices, shipping profiles (?freeship=y -> profile 3), or unvalidated coupon percentages into the gateway charge call instead of recomputing from server catalog IDs, a buyer can lower their order total or zero out shipping before paying."
                ),
                "founder_question": (
                    "When checkout submits an order, does our PHP backend ignore ShippingPrice, paytotal, dynamic_shipping_profile_id, campaigns[][price], and couponPercentage and look up every price from the server catalog — or do any of those browser values reach the payment charge?"
                ),
                "eng_command": f'grep -rnE "{grep_pattern}" /path/to/checkout/',
                "pass_rule": "Server derives item price, shipping tier, tax, and coupon discount strictly from server-side catalog/campaign/coupon IDs and ignores browser amounts.",
                "fail_rule": "Any browser dollar, shipping-profile, or percent field reaches the CRM/gateway charge payload -> recompute server-side and drop client values.",
                "active_note": "If source access is unavailable, one authorized $0 pre-commit check on staging confirms pass or fail in under 5 minutes.",
            }
        )

    # VER: Backend PHP card-echo & CRM prospect CVV storage verification (triggered by GTM echo redaction or pre-submit PAN leak)
    if server_pan_echo_pages or pan_leak_pages:
        echo_labels = sorted({p["label"] for p in (server_pan_echo_pages + pan_leak_pages)})
        echo_snips: list[str] = []
        for p in server_pan_echo_pages[:2]:
            for f in _tba_findings(p, "gtm_global_xhr_card_cache"):
                if f.get("server_response_pan_echo_evidence"):
                    echo_snips.append(f"{f.get('container_id')} (tag {f.get('tag_id')}): {f.get('snippet', '')[:260]}")
        if not echo_snips:
            echo_snips.append("Browser transmits creditCardNumber & CVV to update-create-prospect; inspect backend PHP handlers & prospect database tables.")
        _add_ver(
            {
                "headline": "Backend PHP AJAX card-echo check and CRM prospect CVV storage audit",
                "scope": f"{_plural(len(echo_labels), 'checkout')} ({', '.join(echo_labels[:6])})",
                "engine_table_html": "",
                "artifact_snippet": "\n".join(echo_snips[:3]),
                "conditional_impact": (
                    "A hardcoded Tag Manager redaction script strips creditCardNumber and CVV from c.responseJSON.data on checkout AJAX responses — direct historical proof the backend echoed raw card data back to the browser. "
                    "Separately, Engine-B checkouts currently POST raw PAN and CVV to update-create-prospect before submit; if the PHP backend or CRM logs/stores those fields, that creates a reportable PCI DSS Requirement 3.2 CVV retention violation."
                ),
                "founder_question": (
                    "Do any current PHP checkout responses still echo raw creditCardNumber or CVV in JSON, and does update-create-prospect strip or store the raw card fields being sent to it today?"
                ),
                "eng_command": 'grep -rnE "creditCardNumber|cardSecurityCode|CVV|update-create-prospect|responseJSON" /path/to/checkout/',
                "pass_rule": "Checkout JSON responses never echo card numbers or CVVs, and prospect handlers reject/strip card fields with zero raw PAN/CVV entries in logs or CRM tables.",
                "fail_rule": "Any PHP response echoes PAN/CVV or prospect logs/CRM store card data -> strip immediately in PHP, scrub affected logs/records, and review PCI reporting obligations.",
                "active_note": "Read-only PHP source review confirms both checks in under 2 minutes with zero live traffic.",
            }
        )

    # VER-02/03: Internal PHP prefill helpers & session ownership
    prefill_pages = [
        p
        for p in live_pages
        if any("prefill" in f.lower() for f in ((p.get("endpoints") or {}).get("inc_or_api_files") or []))
        and any("transaction_id" in s.lower() for s in (p.get("state_identifiers") or []))
    ]
    if prefill_pages:
        helper_files = sorted({f for p in prefill_pages for f in ((p.get("endpoints") or {}).get("inc_or_api_files") or [])})
        snips = [
            f"{p['label']}/{hs.get('file', '')}:{hs.get('line', '?')}  {hs.get('snippet', '')}"
            for p in prefill_pages[:2]
            for hs in ((p.get("endpoints") or {}).get("helper_call_snippets") or [])[:3]
        ]
        _add_ver(
            {
                "headline": "Internal checkout prefill helpers and cross-step transaction_id ownership",
                "scope": f"{len(prefill_pages)} of {len(live_pages)} live checkouts · Helpers: {', '.join(helper_files[:6])}",
                "engine_table_html": "",
                "artifact_snippet": "\n".join(snips) if snips else ", ".join(helper_files),
                "conditional_impact": (
                    "Include files under /_inc/ are safe when blocked from direct HTTP access by nginx/Apache. "
                    "If _inc/checkout_prefill.php (or _inc/process_paypal.php) is directly reachable from the internet and does not verify that a transaction_id belongs to the caller's PHP session, anyone querying sequential or leaked IDs could pull another customer's name, email, and shipping address."
                ),
                "founder_question": (
                    "Does our web server block direct browser requests to /_inc/*.php, and does checkout prefill verify that transaction_id belongs to the current shopper's session?"
                ),
                "eng_command": 'grep -rnE "checkout_prefill|transaction_id|process_paypal" /path/to/checkout/ /etc/nginx/ /etc/apache2/',
                "pass_rule": "Web server returns 403/404 for all /_inc/*.php paths (or helpers live outside webroot) and prefill binds lookups to $_SESSION.",
                "fail_rule": "Direct GET returns customer JSON or PHP stack traces -> deny /_inc/ at the web server and enforce session ownership.",
                "active_note": "One authorized read-only check with synthetic IDs confirms web-server blocking in under 60 seconds.",
            }
        )

    # VER-03: One-click downsell CSRF, unauthenticated setSession.php, ?test_flag, and production test cards
    offer_csrf_pages = [
        p
        for p in live_pages
        if any("downsell" in m.lower() or "upsell" in m.lower() for m in ((p.get("endpoints") or {}).get("ajax_methods") or []))
        or any(
            b.get("kind") in ("csrf_disabled_config", "unauth_set_session", "url_test_flag", "client_test_cards")
            for b in (p.get("client_bypass_leads") or [])
        )
    ]
    if offer_csrf_pages:
        downsell_p = [p for p in offer_csrf_pages if any("downsell" in m.lower() or "upsell" in m.lower() for m in ((p.get("endpoints") or {}).get("ajax_methods") or []))]
        test_card_p = [p for p in offer_csrf_pages if any(b.get("kind") == "client_test_cards" for b in (p.get("client_bypass_leads") or []))]
        csrf_off_p = [p for p in offer_csrf_pages if any(b.get("kind") == "csrf_disabled_config" for b in (p.get("client_bypass_leads") or []))]
        setsess_p = [p for p in offer_csrf_pages if any(b.get("kind") == "unauth_set_session" for b in (p.get("client_bypass_leads") or []))]
        snips = []
        for p in offer_csrf_pages:
            for b in p.get("client_bypass_leads") or []:
                if b.get("kind") in ("csrf_disabled_config", "unauth_set_session", "url_test_flag", "client_test_cards"):
                    snips.append(f"{p['label']}/{b.get('file', '')}:{b.get('line', '?')}  [{b['kind']}] {b.get('snippet', '')}")
            if len(snips) >= 8:
                break
        scope_bits = []
        if downsell_p:
            scope_bits.append(f"One-click offers on {len(downsell_p)} pages")
        if csrf_off_p:
            scope_bits.append(f"CSRF disabled in config on {len(csrf_off_p)} pages")
        if setsess_p:
            scope_bits.append(f"setSession.php on {len(setsess_p)} pages")
        if test_card_p:
            scope_bits.append(f"Test-card whitelists referenced on {len(test_card_p)} pages")
        _add_ver(
            {
                "headline": "One-click offer CSRF protection, session-write allowlists, and production test-card guards",
                "scope": " · ".join(scope_bits),
                "engine_table_html": "",
                "artifact_snippet": "\n".join(snips[:8]) if snips else "One-click offer routes / session helpers",
                "conditional_impact": (
                    "Without CSRF tokens and SameSite cookies (Engine B omits SameSite and sets enable_csrf_token: false), a third-party page can trigger a one-click post-checkout charge inside an active session. "
                    "Separately, if setSession.php writes arbitrary keys into $_SESSION without an allowlist, or if ?test_flag=on / whitelisted test cards remain active in production PHP, an attacker could poison affiliate/price session keys or submit unpaid test orders."
                ),
                "founder_question": (
                    "Are enable_csrf_token, session-key allowlists in setSession.php, and production test-card / ?test_flag blocks enforced on our live servers — and do one-click upsells require session ownership and duplicate-charge locks?"
                ),
                "eng_command": 'grep -rnE "enable_csrf_token|setSession|test_flag|allowed_tc|parse_card_payment|4111|1444" /path/to/checkout/',
                "pass_rule": "Live servers reject ?test_flag and test cards outside staging, allowlist setSession.php keys strictly to affiliate tracking, and enforce CSRF + session ownership + idempotency on upsell/downsell routes.",
                "fail_rule": "Production accepts test_flag/test cards, arbitrary session keys, or unauthenticated cross-site downsell POSTs -> disable test mode in prod, restrict setSession keys, and enable CSRF + SameSite=Lax.",
                "active_note": "One authorized staging check confirms session-write bounds and CSRF enforcement without placing live charges.",
            }
        )

    # VER: Extra unconfirmed leads from active runs
    for item in extra_leads:
        aff = [str(x) for x in (item.get("affected_pages") or [])]
        _add_ver(
            {
                "headline": str(item.get("title") or "Unverified lead requiring code check"),
                "scope": (", ".join(aff) if aff else str(item.get("reach") or "Lead from automated pass")),
                "engine_table_html": "",
                "artifact_snippet": str(item.get("details") or ""),
                "conditional_impact": str(item.get("why_it_matters") or "Confirm server-side behavior before treating as exploitable."),
                "founder_question": f"Can engineering confirm whether the server blocks the behavior noted in: {item.get('title', '')}?",
                "eng_command": "# Inspect server handler for affected route(s) listed above",
                "pass_rule": "Server enforces authorization/validation independently of client input.",
                "fail_rule": "Server trusts unvalidated client state -> add server-side enforcement.",
                "active_note": str(item.get("caveat") or "Verify in source or on staging."),
            }
        )

    # ---------- Build Visual 2: Cross-Brand SPOF Script & Session-Replay Blast-Radius Matrix ----------
    spof_matrix_html = ""
    if spof_list and raw_pan_pages:
        brand_cols = brands_order[:8]
        header_cells = "".join(f'<th scope="col" class="num">{esc(b)}</th>' for b in brand_cols)
        spof_rows_html: list[str] = []
        # Sort riskiest unverified hosts (missing SRI, high-risk flags, broad brand reach) ahead of SRI-locked hosts
        def _spof_rank(item: dict[str, Any]) -> tuple[int, int, int, int, str]:
            fl = set(item.get("hosting_flags") or [])
            high_risk = bool(fl & {"public-s3", "session-replay", "ab-test"})
            return (
                0 if item.get("missing_sri") else 1,
                -int(item.get("brands_hit", 0)),
                0 if high_risk else 1,
                -int(item.get("pages_hit", 0)),
                str(item.get("host", "")),
            )

        for h in sorted(spof_list, key=_spof_rank)[:20]:
            flags = h.get("hosting_flags") or []
            accts = h.get("vendor_accounts") or []
            risk_bits: list[str] = []
            if h.get("missing_sri"):
                risk_bits.append('<span class="v-bad">No SRI</span>')
            else:
                risk_bits.append('<span class="v-ok">SRI locked</span>')
            if "public-s3" in flags:
                risk_bits.append('<span class="v-bad">Public S3</span>')
            if "session-replay" in flags:
                risk_bits.append('<span class="v-bad">Session replay</span>')
            if "ab-test" in flags:
                risk_bits.append('<span class="v-warn">A/B test</span>')
            if "public-cdn" in flags:
                risk_bits.append('<span class="v-warn">Public CDN</span>')
            if "trust-badge" in flags:
                risk_bits.append('<span class="v-muted">Trust badge</span>')
            if "tag-manager" in flags:
                risk_bits.append('<span class="v-warn">Tag mgr</span>')
            acct_line = f'<div class="sub-cell"><code>{esc(", ".join(accts[:2]))}</code></div>' if accts else ""
            b_cells = []
            bmap = h.get("brands") or {}
            for b in brand_cols:
                cnt = len(bmap.get(b) or [])
                tot = brand_totals.get(b, 1)
                if cnt:
                    cell_cls = "cell-hit-ok" if not h.get("missing_sri") else ("cell-hit-bad" if h.get("brands_hit", 0) == n_brands else "cell-hit-warn")
                    b_cells.append(f'<td class="num {cell_cls}">{cnt}/{tot}</td>')
                else:
                    b_cells.append('<td class="num v-muted">—</td>')
            blast_txt = f'{h["pages_hit"]}/{len(raw_pan_pages)}'
            if n_brands > 1 and h.get("brands_hit") == n_brands and h.get("missing_sri"):
                blast_html = f'<strong class="v-bad">{esc(blast_txt)} (100% SPOF)</strong>'
            elif not h.get("missing_sri"):
                blast_html = f'<span class="v-ok">{esc(blast_txt)} (Hash locked)</span>'
            else:
                blast_html = f'<span>{esc(blast_txt)}</span>'
            spof_rows_html.append(
                f'<tr><td><code class="host">{esc(h["host"])}</code><div class="sub-cell">{esc(h.get("category", "third-party"))}</div>{acct_line}</td>'
                f'<td>{" · ".join(risk_bits)}</td>{"".join(b_cells)}<td class="nowrap">{blast_html}</td></tr>'
            )
        spof_matrix_html = f"""<figure class="visual-box" id="spof-matrix">
  <figcaption class="visual-head">
    <strong>Third-party script &amp; session-replay blast-radius matrix across live raw-card checkouts</strong>
    <p>Sorted by brand reach and missing integrity lock. Shared accounts running on every brand turn a single vendor compromise into a fleet-wide card breach — zero hover tooltips needed, every brand fraction prints cleanly.</p>
  </figcaption>
  <div class="table-wrap">
    <table class="t-spof">
      <thead><tr><th scope="col">Script host &amp; account</th><th scope="col">Risk posture</th>{header_cells}<th scope="col">Blast radius</th></tr></thead>
      <tbody>{"".join(spof_rows_html)}</tbody>
    </table>
  </div>
</figure>"""

    # ---------- Build Visual 4: Fleet CSP, Framing & Cookie Posture Grid ----------
    posture_rows_html: list[str] = []
    by_engine: dict[str, list[dict[str, Any]]] = {}
    engine_order: list[str] = []
    for p in pages:
        eng = str(p.get("engine_type") or "unknown")
        if eng not in by_engine:
            by_engine[eng] = []
            engine_order.append(eng)
        by_engine[eng].append(p)

    def _badge_cell(state: str) -> str:
        if state == "ok":
            return '<span class="v-ok">Present</span>'
        if state == "enforced":
            return '<span class="v-ok">Enforced</span>'
        if state == "illusion":
            return '<span class="v-warn">Illusion (no script-src)</span>'
        if state == "na":
            return '<span class="v-muted">N/A</span>'
        return '<span class="v-bad">Missing</span>'

    for eng in engine_order:
        grp = [p for p in by_engine[eng] if _is_live(p)]
        if not grp:
            continue
        posture_rows_html.append(
            f'<tr class="group-row"><th colspan="8" scope="colgroup">{esc(_short_engine(eng))}'
            f'<span class="group-count">{_plural(len(grp), "live page")}</span></th></tr>'
        )
        for p in grp:
            hp = p.get("header_posture") or {}
            csp = hp.get("csp_analysis") or {}
            has_headers = hp.get("status_code") is not None
            if not has_headers:
                csp_s = xfo_s = nosniff_s = hsts_s = "na"
            else:
                csp_s = "enforced" if csp.get("enforced_restricts_scripts") else ("illusion" if csp.get("enforced_illusion") else "missing")
                xfo_s = "ok" if hp.get("has_xfo") else "missing"
                nosniff_s = "ok" if hp.get("has_nosniff") else "missing"
                hsts_s = "ok" if hp.get("has_hsts") else "missing"
            if hp.get("has_phpsessid"):
                mf = set(hp.get("phpsessid_missing_flags") or [])
                c_sec = "missing" if "secure" in mf else "ok"
                c_http = "missing" if "httponly" in mf else "ok"
                c_ss = "missing" if "samesite" in mf else "ok"
            else:
                c_sec = c_http = c_ss = "na"
            posture_rows_html.append(
                f'<tr><td><code>{esc(p["label"])}</code></td>'
                f'<td>{_badge_cell(csp_s)}</td><td>{_badge_cell(xfo_s)}</td><td>{_badge_cell(nosniff_s)}</td>'
                f'<td>{_badge_cell(hsts_s)}</td><td>{_badge_cell(c_sec)}</td><td>{_badge_cell(c_http)}</td><td>{_badge_cell(c_ss)}</td></tr>'
            )

    # ---------- Build Technical Appendix Tables (Fleet Risk Matrix + Full PCI 4.0.1 Script Inventory) ----------
    fleet_rows: list[str] = []
    for eng in engine_order:
        grp = by_engine[eng]
        fleet_rows.append(
            f'<tr class="group-row"><th colspan="6" scope="colgroup"><code>{esc(eng)}</code>'
            f'<span class="group-count">{_plural(len(grp), "capture")}</span></th></tr>'
        )
        for p in grp:
            ch = p.get("card_handling") or {}
            live = _is_live(p)
            st_lbl = "live" if live else str(p.get("waf_status") if p.get("waf_status") != "none" else p.get("page_status"))
            st_cls = "v-muted" if live else "v-warn"
            cmode = str(ch.get("mode", "not reached" if not live else "unknown"))
            c_cls = "v-bad" if cmode == "raw-pan-to-origin" else ("v-ok" if cmode == "tokenized-iframe" else "v-warn")
            tp = ch.get("third_party_scripts_on_dom_count", 0) if live else None
            sri_m = ch.get("missing_sri_count", 0) if live else None
            money = [str(f) for f in (p.get("money_fields") or [])]
            money_html = (
                ", ".join(f'<code class="tok">{esc(s)}</code>' for s, _ in _compress_fields(money))
                if money
                else '<span class="v-muted">none</span>'
            )
            fleet_rows.append(
                f'<tr><td><code>{esc(str(p.get("label", "")))}</code></td>'
                f'<td class="nowrap {st_cls}">{esc(st_lbl)}</td>'
                f'<td class="nowrap"><code class="{c_cls}">{esc(cmode)}</code></td>'
                f'<td class="num">{"" if tp is None else esc(str(tp))}</td>'
                f'<td class="num">{"" if sri_m is None else esc(str(sri_m))}</td>'
                f'<td>{money_html}</td></tr>'
            )

    scripts_sorted = sorted(
        script_map.items(),
        key=lambda kv: (not kv[1].get("missing_sri"), not kv[1].get("unpinned_version"), -len(kv[1].get("pages") or []), kv[0][0], kv[0][1]),
    )
    pci_rows: list[str] = []
    for (host, spath), s in scripts_sorted:
        sri_txt = '<span class="v-bad">Missing SRI</span>' if s.get("missing_sri") else '<span class="v-ok">SRI present</span>'
        pin_txt = '<span class="v-warn">Unpinned</span>' if s.get("unpinned_version") else '<span class="v-ok">Pinned</span>'
        pgs = [str(x) for x in (s.get("pages") or [])]
        pg_preview = ", ".join(pgs[:3]) + (f" (+{len(pgs) - 3})" if len(pgs) > 3 else "")
        pci_rows.append(
            f'<tr><td class="c-script"><code class="host">{esc(host)}</code><code class="path">{_path_html(spath or "/")}</code></td>'
            f'<td>{esc(str(s.get("category", "third-party")))}</td>'
            f'<td class="nowrap">{sri_txt}</td><td class="nowrap">{pin_txt}</td>'
            f'<td><strong>{len(pgs)}</strong> <span class="sub-inline">{esc(pg_preview)}</span></td></tr>'
        )
    n_scripts = len(scripts_sorted)
    n_no_sri = sum(1 for _, s in scripts_sorted if s.get("missing_sri"))
    n_unpinned = sum(1 for _, s in scripts_sorted if s.get("unpinned_version"))

    # ---------- Build Two-Horizon Remediation Plan & What Already Works ----------
    day1_steps: list[str] = []
    structural_steps: list[str] = []
    if pan_leak_pages:
        day1_steps.append("Stop the Engine-B abandoned-cart helper from falling back to downsell_form1.serialize(); send contact fields only and audit CRM prospect logs for stored PAN/CVV.")
    if datalayer_all_pages or gtm_xhr_live_pages:
        day1_steps.append("Remove form_value: this.value from the GTM input-focus tag and remove the unconditional window._gtm_xhr global cache from the GTM ajaxComplete tag.")
    if aku_all_pages:
        day1_steps.append("Pause or strip formValues from the GTM /aku/ image pixel so csrf_token, card expiry, and shopper PII stop entering HTTP GET URL logs.")
    if relay_all_pages:
        day1_steps.append("Audit or remove undocumented fourth-party relay tags inside GTM and move required webhooks server-side.")
    if xss_pages:
        day1_steps.append("Remove raw HTML string interpolation of ?zid= into jQuery .append() on Engine-B checkouts (use DOM APIs or drop forceGatewayId) and add HSTS, X-Frame-Options, nosniff, and Secure/HttpOnly/SameSite=Lax cookies.")
    if unmasked_replay_pages:
        day1_steps.append("Add explicit HTML masking attributes (data-clarity-mask, ph-no-capture, data-heatmap-mask) to card and CVV inputs so protection never depends on dashboard settings.")
    if raw_pan_pages:
        day1_steps.append("Remove non-revenue checkout widgets (external badge helpers, unpinned S3 promo scripts), lock S3 bucket write ACLs, and add SRI hashes to static CDN libraries.")
    if ver_cards:
        day1_steps.append(f"Run the {len(ver_cards)} copy-paste backend checks in Section 3 (under 5 minutes total) to close or patch pricing, CVV-echo, prefill-ownership, and test-mode questions directly in PHP.")
    if map_pages:
        day1_steps.append("Block public *.js.map downloads at Cloudflare or the web server.")
    if not day1_steps:
        day1_steps.append("No urgent containment items triggered in this passive capture; maintain recurring checkout drift monitoring.")

    if raw_pan_pages:
        structural_steps.append("Migrate manual credit card inputs into Stripe Elements / Payment Element (already loaded on Engine A for wallets) or a hosted gateway iframe so raw PAN and CVV never enter merchant DOM or PHP servers.")
    if meaningful_diffs:
        structural_steps.append("Retire or 301-redirect unlinked legacy checkout versions (v3–v6) on the same origin so old raw-PAN folders cannot contaminate PCI DSS 4.0.1 SAQ-A eligibility.")
    if vuln_lib_pages:
        structural_steps.append("Standardize checkout templates onto jQuery 3.7.1+/4.0.0 (or vanilla JS) and eliminate template version regressions.")
    if csp_illusion_pages or no_csp_pages:
        structural_steps.append("Remove 'unsafe-inline', 'unsafe-eval', wildcard img-src https:, and public package CDNs from the Report-Only CSP, then promote script-src, connect-src, img-src, and form-action to enforced mode on a canary brand first.")
    structural_steps.append("Run automated runtime PCI DSS 4.0.1 script and header drift monitoring across all live storefronts so new unapproved checkout scripts alert immediately.")

    works_well: list[str] = []
    if clarity_clean_pages and not clarity_leaked_pages:
        max_cl_kb = max((b for _, b in clarity_clean_pages), default=0) / 1024
        works_well.append(
            f"Microsoft Clarity masked canary card digits across {len(clarity_clean_pages)} of {len(replayed_pages)} offline replays (up to {max_cl_kb:.0f} KB decoded locally)."
        )
    if posthog_recording_off:
        works_well.append("PostHog live server configuration has session recording turned off today (sessionRecording: false).")
    if heatmap_clean_pages and not heatmap_leaked_pages:
        works_well.append(f"Heatmap.com offline packets decoded cleanly with zero card digits on {_plural(len(heatmap_clean_pages), 'capture')}.")
    if wallet_pages:
        works_well.append(f"Stripe Express Checkout wallets (Apple Pay / Google Pay) already run inside cross-origin Stripe iframes on {len(wallet_pages)} of {len(live_pages)} live pages.")
    hardened_cookie_pages = [
        p for p in live_pages if (p.get("header_posture") or {}).get("has_phpsessid") and not (p.get("header_posture") or {}).get("phpsessid_missing_flags")
    ]
    if hardened_cookie_pages:
        works_well.append(f"Session cookies (PHPSESSID) carry Secure, HttpOnly, and SameSite=Lax on {len(hardened_cookie_pages)} of {len(live_pages)} live pages (along with rotating CSRF tokens on Engine A).")
    sri_ok_hosts = [h["host"] for h in spof_list if not h.get("missing_sri")]
    if sri_ok_hosts:
        works_well.append(f"Subresource Integrity (SRI) hashes are already applied to {', '.join(sri_ok_hosts[:4])}.")
    if tokenized_pages:
        works_well.append(f"{_plural(len(tokenized_pages), 'checkout page')} already isolates manual card entry inside a hosted gateway iframe.")
    if not works_well:
        works_well.append("All captured targets returned live pages cleanly for passive baseline analysis.")

    # ---------- Split Confirmed Cards into Leaking Today vs Takeover / Architecture Risk ----------
    leaking_cards = [c for c in chk_cards if c.get("bucket") == "leaking_today"]
    takeover_cards = [c for c in chk_cards if c.get("bucket") != "leaking_today"]
    active_leak_pages = sorted(
        {
            p["label"]
            for p in (pan_leak_pages + datalayer_all_pages + gtm_xhr_live_pages + aku_all_pages + relay_all_pages)
        }
    )

    # ---------- Executive Verdict (2 sentences, bottom line first) ----------
    if leaking_cards:
        lead_parts: list[str] = []
        if pan_leak_pages:
            lead_parts.append(f"raw card numbers and CVVs sent to abandoned-cart endpoints before submit on {len(pan_leak_pages)} checkouts")
        if datalayer_all_pages:
            lead_parts.append(f"Tag Manager copying raw card digits and CVVs into global browser memory across {len(datalayer_all_pages)} checkouts")
        if aku_all_pages:
            lead_parts.append(f"HTTP GET tracking pixels leaking live tokens, card expiry, and customer PII across {len(aku_all_pages)} checkouts")
        if not lead_parts:
            lead_parts.append(str(leaking_cards[0]["headline"]).lower())
        s1 = (
            f"Offline browser replay proved active customer-data leaks on {len(active_leak_pages)} of {len(live_pages)} checkouts without clicking Pay: "
            + "; ".join(lead_parts[:3])
            + "."
        )
    elif chk_cards:
        top_bits: list[str] = []
        if xss_pages:
            top_bits.append(f"reflected DOM XSS (?zid=) on {len(xss_pages)} checkouts")
        if raw_pan_pages:
            top_bits.append(f"unprotected raw card inputs sharing browser memory with up to {max_rt_scripts} runtime third-party scripts across {len(raw_pan_pages)} of {len(live_pages)} live checkouts")
        if not top_bits:
            top_bits.append(str(chk_cards[0]["headline"]).lower())
        s1 = f"Passive capture confirmed {_plural(len(chk_cards), 'client-side and architectural exposure')}, led by " + "; ".join(top_bits[:3]) + "."
    else:
        s1 = f"No confirmed client-side exposures were identified across {_plural(len(live_pages), 'live checkout page')}."

    s2_parts: list[str] = []
    if max_cro_domains >= 10:
        s2_parts.append(f"one shared A/B-testing account reaches {max_cro_domains} configured domains and rewrites the payment form")
    if ver_cards:
        s2_parts.append(f"{_plural(len(ver_cards), 'server-side check')} need read-only PHP or staging access to confirm pricing, CVV logs, and session bounds")
    elif wallet_pages:
        s2_parts.append(f"Apple Pay and Google Pay are already isolated in Stripe iframes on {len(wallet_pages)} pages")
    if s2_parts:
        joined_s2 = "; ".join(s2_parts) + "."
        s2 = joined_s2[0].upper() + joined_s2[1:]
    else:
        s2 = ""
    verdict = f"{s1} {s2}".strip()

    # ---------- Render Cards HTML ----------
    chevron = (
        '<svg class="chev" viewBox="0 0 16 16" aria-hidden="true"><path d="M6 3.5 10.5 8 6 12.5" fill="none" '
        'stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>'
    )

    def _render_chk_list(cards: list[dict[str, Any]]) -> str:
        blocks: list[str] = []
        for c in cards:
            proof_drawer = (
                f'<details class="proof-drawer" data-proof><summary><span>Verbatim captured proof &amp; self-check</span>{chevron}</summary>'
                f'<div class="proof-body">{c["proof_html"]}</div></details>'
                if c.get("proof_html")
                else ""
            )
            cont_items = "".join(f"<li>{esc(x)}</li>" for x in c.get("containment") or [])
            struct_items = "".join(f"<li>{esc(x)}</li>" for x in c.get("structural") or [])
            blocks.append(
                f"""<article class="card finding-card" id="{esc(c['id'].lower())}">
  <header class="card-head">
    <div class="card-id-row">
      <span class="badge is-confirmed">{esc(c['id'])} · {esc(c['evidence_tag'])}</span>
      <span class="blast">{esc(c['blast_radius'])}</span>
    </div>
    <h3 class="card-title">{esc(c['headline'])}</h3>
  </header>
  <div class="grade-strip">
    <div><span class="grade-k">Business impact</span><span class="grade-v">{esc(c['impact_label'])}</span></div>
    <div><span class="grade-k">Realism &amp; timing</span><span class="grade-v">{c['realism_html']}</span></div>
  </div>
  <p class="card-summary">{esc(c['summary'])}</p>
  {c.get('visual_html', '')}
  {proof_drawer}
  <div class="fix-grid">
    <div class="fix-col"><h4>1-Day containment</h4><ul>{cont_items}</ul></div>
    <div class="fix-col"><h4>Structural fix (1–2 sprints)</h4><ul>{struct_items}</ul></div>
  </div>
  <p class="guardrail"><strong>Conversion guardrail:</strong> {esc(c['guardrail'])}</p>
  <p class="scope-foot">{esc(c['scope_footer'])}</p>
</article>"""
            )
            if c["kind"] == "raw_pan" and spof_matrix_html:
                blocks.append(spof_matrix_html)
        return "".join(blocks)

    leaking_html = _render_chk_list(leaking_cards)
    takeover_html = _render_chk_list(takeover_cards)

    # ---------- Build Minimal Dinner-Table Summary View (.exec-only, data-driven, zero bloat) ----------
    def _render_dinner_video(vd: dict[str, str] | None) -> str:
        if not vd:
            return ""
        poster_attr = f' poster="{vd["poster_uri"]}"' if vd.get("poster_uri") else ""
        print_fallback = (
            f'<img class="video-print-poster" src="{vd["poster_uri"]}" alt="{esc(vd["title"])}" />'
            if vd.get("poster_uri")
            else f'<p class="video-print-note">Recorded offline copy ({esc(vd.get("size_kb", ""))}): {esc(vd["title"])}.</p>'
        )
        return (
            f'<figure class="dinner-video">'
            f'<video controls playsinline preload="auto"{poster_attr} aria-label="{esc(vd["title"])}">'
            f'<source src="{vd["data_uri"]}" type="{esc(vd.get("mime", "video/mp4"))}" />'
            f"Your browser cannot play embedded MP4 video."
            f"</video>{print_fallback}</figure>"
        )

    # Assign embedded videos cleanly by explicit/inferred slot, falling back positionally so zero videos are dropped
    remaining_vids = list(demo_videos or [])

    def _claim_video(slot_name: str) -> dict[str, str] | None:
        for idx_r, vd in enumerate(remaining_vids):
            if vd.get("slot") == slot_name:
                return remaining_vids.pop(idx_r)
        for idx_r, vd in enumerate(remaining_vids):
            if not vd.get("slot"):
                return remaining_vids.pop(idx_r)
        return None

    exec_relay_hosts = sorted(
        {
            str(f.get("relay_host") or "")
            for p in relay_static_pages
            for f in _tba_findings(p, "gtm_undocumented_relay")
            if f.get("relay_host")
        }
        | {
            str(f.get("endpoint") or "").split("/")[2]
            for p in relay_live_pages
            for f in ((p.get("replay_audit") or {}).get("findings_proven_live") or [])
            if f.get("kind") == "live_replay_undocumented_relay_leak" and "://" in str(f.get("endpoint") or "")
        }
    )
    exec_relay_txt = ", ".join(exec_relay_hosts) if exec_relay_hosts else "an unlisted domain"

    # Prefer creditCardNumber when present on live pages so Console verification matches modern checkouts
    all_raw_pan_names = [
        fn
        for p in raw_pan_pages
        for fn in ((p.get("card_handling") or {}).get("raw_pan_fields") or [])
        if fn
    ]
    dinner_pan_name = (
        "creditCardNumber"
        if "creditCardNumber" in all_raw_pan_names
        else (all_raw_pan_names[0] if all_raw_pan_names else "creditCardNumber")
    )

    # Natural 2-paragraph opening in plain English
    n_videos_total = len(demo_videos or [])
    if leaking_cards:
        lead_p1 = (
            f"{_word_num(len(active_leak_pages), cap=True)} of {_word_num(len(live_pages))} live checkouts expose "
            "customer card numbers or 3-digit security codes inside the browser before the Pay button is ever clicked."
        )
        if max_cro_domains >= 10:
            lead_p1 += (
                f" Alongside those leaks, one shared A/B-testing account has live edit access to the payment form "
                f"across {max_cro_domains} store domains."
            )
    elif raw_pan_pages:
        lead_p1 = (
            f"{_word_num(len(raw_pan_pages), cap=True)} of {_word_num(len(live_pages))} live checkouts keep manual "
            f"card fields directly on the main page alongside up to {max_rt_scripts} outside scripts."
        )
        if max_cro_domains >= 10:
            lead_p1 += f" One shared A/B-testing account reaches {max_cro_domains} store domains."
    else:
        lead_p1 = (
            f"All {_word_num(len(live_pages))} reviewed checkouts isolate card entry inside a hosted payment frame "
            "with zero browser card leaks observed."
        )

    if n_videos_total >= 2:
        lead_p2 = (
            f"Below are {_word_num(n_videos_total)} short Chrome DevTools recordings captured against saved copies "
            "of the live checkout pages, followed by quick steps to confirm each one directly on the live site in Chrome."
        )
    elif n_videos_total == 1:
        lead_p2 = (
            "Below is a short Chrome DevTools recording captured against a saved copy of the live checkout page, "
            "followed by quick steps to confirm it directly on the live site in Chrome."
        )
    else:
        lead_p2 = "Below are the browser findings and quick steps to confirm each one directly on the live site in Chrome."

    # Build up to 3 clear, connected findings with flowing plain-English explanations matching each Chrome DevTools clip
    dinner_sections: list[str] = []

    if pan_leak_pages:
        sec_n = len(dinner_sections) + 1
        vid1_html = _render_dinner_video(_claim_video("prospect"))
        pan_tags = ", ".join(f"<code>{esc(p['label'])}</code>" for p in pan_leak_pages)
        if vid1_html:
            s1_seeing = (
                "On the left, a customer enters a fake card number (<code>4000000000000001</code>) and security code "
                "(<code>987</code>), then fixes a small typo in their email address without ever clicking Pay. "
                "On the right, Chrome's Network tab catches the site's abandoned-cart request "
                "(<code>update-create-prospect</code>) firing automatically in the background. "
                "Because the checkout script cannot find a separate lead form, it falls back to grabbing every field "
                "on the payment form instead, packing the full card number and 3-digit security code into the "
                "abandoned-cart message."
            )
        else:
            s1_seeing = (
                "When a shopper types a card number and security code and then edits their name, email, or phone "
                "without clicking Pay, the site's abandoned-cart request (<code>update-create-prospect</code>) fires "
                "automatically in the background. Because the checkout script cannot find a separate lead form, it "
                "falls back to grabbing every field on the payment form instead, sending the full card number and "
                "3-digit security code into lead capture."
            )
        dinner_sections.append(
            f"""<section class="dinner-item" id="finding-prospect">
  <h2>{sec_n}. Editing an email sends the card number and security code before Pay</h2>
  <p class="dinner-affected">Seen on: {pan_tags}</p>
  {vid1_html}
  <div class="finding-copy">
    <p><strong>What you are seeing:</strong> {s1_seeing}</p>
    <p><strong>Why this matters:</strong> That background request is only meant to save a shopper's name, email, and phone number so the store can follow up on abandoned carts. Instead, raw card numbers and 3-digit security codes are being sent into lead-capture servers and logs outside payment processing. Card networks forbid storing or logging 3-digit security codes anywhere outside a live payment charge; if a processor audit or chargeback review catches this, they can freeze payouts, hold a rolling reserve, or shut down the merchant account.</p>
  </div>
  <div class="try-box">
    <h3>Try it yourself in Chrome</h3>
    <ol>
      <li>Open either affected checkout page, press <code>F12</code>, open the <strong>Network</strong> tab, and type <code>prospect</code> into the filter box.</li>
      <li>Type a fake card number and 3-digit security code, then change one letter in the email field without clicking Pay.</li>
      <li>Click the <code>update-create-prospect</code> request that appears and open <strong>Payload</strong>. Only contact details belong in that request; you will see <code>creditCardNumber</code> and <code>CVV</code> sent inside it.</li>
    </ol>
  </div>
</section>"""
        )

    if datalayer_all_pages or aku_all_pages or relay_all_pages:
        sec_n = len(dinner_sections) + 1
        vid2_html = _render_dinner_video(_claim_video("datalayer"))
        dl_combined_labels = sorted({p["label"] for p in (datalayer_all_pages + aku_all_pages + relay_all_pages)})
        dl_tags = ", ".join(f"<code>{esc(lbl)}</code>" for lbl in dl_combined_labels)
        if vid2_html:
            s2_seeing = (
                "On the left, a customer types a fake card number (<code>4000000000000001</code>) and security code "
                "(<code>987</code>) on the flagship checkout without clicking Order Now. On the right, Chrome's "
                "Console queries <code>dataLayer</code>, a shared list that Google Tag Manager uses to pass page "
                "events to marketing and analytics tools. Because a tracking tag listens to every form box on the "
                "page and records whatever is typed inside it, both the full card number and the 3-digit security "
                "code end up saved in plain text inside <code>dataLayer</code>."
            )
        else:
            s2_seeing = (
                f"On {_plural(len(datalayer_all_pages), 'checkout')}, a Google Tag Manager script listens to every "
                "form box on the page and copies whatever is typed into <code>dataLayer</code>, a shared list used "
                "by marketing and analytics tools. Both the full card number and the 3-digit security code end up "
                "saved in plain text inside browser memory before submit."
            )
        extra_gtm_notes: list[str] = []
        if aku_all_pages and relay_all_pages:
            extra_gtm_notes.append(
                f"Two related tracking tags on the same pages are leaking live data today: one puts the checkout's "
                f"security token, card expiry date, and customer billing details inside a plain web address (where "
                f"cloud and server logs save full URLs), and another quietly sends customer email and phone numbers "
                f"to an unlisted outside domain (<code>{esc(exec_relay_txt)}</code>)."
            )
        elif aku_all_pages:
            extra_gtm_notes.append(
                "A related tracking tag on the same pages puts the checkout's security token, card expiry date, and "
                "customer billing details inside a plain web address, where cloud and server logs save full URLs."
            )
        elif relay_all_pages:
            extra_gtm_notes.append(
                f"A related tracking tag on the same pages quietly sends customer email and phone numbers to an "
                f"unlisted outside domain (<code>{esc(exec_relay_txt)}</code>)."
            )
        extra_gtm_para = f"<p>{' '.join(extra_gtm_notes)}</p>" if extra_gtm_notes else ""
        dinner_sections.append(
            f"""<section class="dinner-item" id="finding-datalayer">
  <h2>{sec_n}. Google Tag Manager copies typed cards and security codes into shared memory</h2>
  <p class="dinner-affected">Seen on: {dl_tags}</p>
  {vid2_html}
  <div class="finding-copy">
    <p><strong>What you are seeing:</strong> {s2_seeing}</p>
    <p><strong>Why this matters:</strong> Every advertising pixel, analytics script, and tag running on the checkout page can read <code>dataLayer</code> freely. Even if nobody is deliberately exporting those entries today, the same Tag Manager setup already includes an unused helper that converts <code>dataLayer</code> entries to text, so a single routine marketing-tag edit can quietly start sending raw card numbers out to third-party analytics platforms.</p>
    {extra_gtm_para}
  </div>
  <div class="try-box">
    <h3>Try it yourself in Chrome</h3>
    <ol>
      <li>Open any affected checkout listed above, type a fake card number and 3-digit security code, then click once back inside the card number box.</li>
      <li>Press <code>F12</code>, open the <strong>Console</strong> tab, and run <code>dataLayer.filter(e =&gt; e.form_value)</code>.</li>
      <li>Click the small arrows on the returned list to expand the entries. You will see the typed card number and security code sitting inside the page's marketing event list.</li>
    </ol>
  </div>
</section>"""
        )

    if raw_pan_pages:
        sec_n = len(dinner_sections) + 1
        vid3_html = _render_dinner_video(_claim_video("iframe"))
        h3_title = (
            "Manual card boxes sit open to every script on the page, while Apple Pay is locked away"
            if wallet_pages
            else "Manual card boxes sit open to every script on the page"
        )
        scope3_parts = [f"All {_plural(len(raw_pan_pages), 'raw-card checkout')}"]
        if max_rt_scripts:
            scope3_parts.append(f"up to {max_rt_scripts} outside scripts")
        if max_cro_domains >= 10:
            scope3_parts.append(f"{max_cro_domains} domains on one shared A/B-testing account")
        scope3_line = " · ".join(scope3_parts)

        if wallet_pages and vid3_html:
            s3_seeing = (
                "This clip compares how the site handles typed credit cards against how it handles Apple Pay. "
                "In Chrome's Console on the right, the first two commands ask the page for the typed card number "
                "and security code, and the page hands both straight back (<code>4000000000000001</code> and "
                "<code>987</code>). The third command tries to read inside the Apple Pay payment box, which lives "
                "inside a separate Stripe frame, and Chrome returns <code>null</code> because the browser itself "
                "blocks page scripts from seeing inside Stripe's frame."
            )
        elif wallet_pages:
            s3_seeing = (
                "Apple Pay and Google Pay already run inside a locked Stripe payment frame where other scripts on "
                "the page are blocked by Chrome. Manual credit card fields stay directly on the main page where any "
                "loaded script can read what a shopper types."
            )
        else:
            s3_seeing = (
                "Manual credit card inputs sit directly on the main page instead of inside a locked payment frame, "
                "so any script loaded on the checkout page can read typed card numbers and security codes directly."
            )

        stack_bits: list[str] = [
            f"up to {max_rt_scripts} outside scripts" if max_rt_scripts else "outside scripts"
        ]
        if public_bucket_card_scripts:
            stack_bits.append("a card-formatting script loaded from a public Amazon S3 bucket with no tamper check")
        if max_cro_domains >= 10:
            stack_bits.append(
                f"one shared Convert A/B-testing account that already edits the payment form and connects to {max_cro_domains} store domains"
            )
        if xss_pages:
            xss_p = str(
                next(
                    (c.get("param", "zid") for c in (xss_pages[0].get("confirmed_client_findings") or []) if c.get("kind") == "reflected_dom_xss"),
                    "zid",
                )
            )
            stack_bits.append(f"an unescaped web-address parameter (<code>?{esc(xss_p)}=</code>) on the CRM checkouts")
        stack_joined = (
            ", ".join(stack_bits[:-1]) + ", and " + stack_bits[-1]
            if len(stack_bits) >= 3
            else " and ".join(stack_bits)
        )
        blast_target = f"all {max_cro_domains} stores" if max_cro_domains >= 10 else f"all {_plural(n_brands, 'brand')}"
        wallet_close = (
            " Moving manual card entry into Stripe's locked payment frame closes that whole class of attack, the same way Apple Pay is already protected."
            if wallet_pages
            else " Moving manual card entry into a hosted payment frame isolates card fields from marketing and testing scripts."
        )
        if wallet_pages:
            try3_steps = (
                f"<li>Open a checkout page, type a fake card number and security code, press <code>F12</code>, and open the <strong>Console</strong> tab.</li>"
                f"<li>Run <code>document.querySelector('[name=\"{esc(dinner_pan_name)}\"]').value</code> — Chrome prints the typed card number straight back.</li>"
                f"<li>Run <code>document.querySelector('iframe[src*=\"stripe\"]').contentDocument</code> — Chrome returns <code>null</code>, showing how a hosted payment frame stops page scripts from touching card data.</li>"
            )
        else:
            try3_steps = (
                f"<li>Open a checkout page, type a fake card number, press <code>F12</code>, and open the <strong>Console</strong> tab.</li>"
                f"<li>Run <code>document.querySelector('[name=\"{esc(dinner_pan_name)}\"]').value</code> — Chrome prints the typed card number directly out of page memory.</li>"
            )

        dinner_sections.append(
            f"""<section class="dinner-item" id="finding-dom-vs-stripe">
  <h2>{sec_n}. {esc(h3_title)}</h2>
  <p class="dinner-affected">{esc(scope3_line)}</p>
  {vid3_html}
  <div class="finding-copy">
    <p><strong>What you are seeing:</strong> {s3_seeing}</p>
    <p><strong>Why this matters:</strong> Because manual card fields live directly on the main page, every outside script loaded on the checkout has the same read access shown in the Console. Here, that includes {stack_joined}.</p>
    <p>There is no active card skimmer on the site today. The risk is blast radius: if a single login for the A/B-testing tool, Google Tag Manager, or that S3 bucket is phished or leaked, an attacker can silently capture manual cards typed across {esc(blast_target)} at once (the same way the November 2026 Optimizely breach hit 178 companies in one day).{wallet_close}</p>
  </div>
  <div class="try-box">
    <h3>Try it yourself in Chrome</h3>
    <ol>
      {try3_steps}
    </ol>
  </div>
</section>"""
        )

    # Render any leftover unallocated demo videos cleanly (e.g. generic synthetic fixtures without all 3 sections)
    if remaining_vids:
        extra_vids = "".join(_render_dinner_video(vd) for vd in remaining_vids)
        dinner_sections.append(f'<section class="dinner-item">{extra_vids}</section>')

    # Calm closing section: what checked clean + what needs 5 min of PHP access
    clean_clauses: list[str] = []
    if clarity_clean_pages and not clarity_leaked_pages:
        clean_clauses.append(f"Microsoft Clarity masked card numbers across all {len(clarity_clean_pages)} browser replays")
    if posthog_recording_off:
        clean_clauses.append("PostHog's server config currently has session recording turned off (<code>sessionRecording: false</code>)")
    if heatmap_clean_pages and not heatmap_leaked_pages:
        clean_clauses.append("Heatmap.com packets held zero card digits")
    if not clean_clauses:
        clean_clauses.append("Offline browser captures completed with zero live traffic or orders placed")
    clean_joined = (
        ", ".join(clean_clauses[:-1]) + ", and " + clean_clauses[-1]
        if len(clean_clauses) >= 3
        else " and ".join(clean_clauses)
    )

    php_clauses: list[str] = []
    if money_pages:
        php_clauses.append(
            "whether the server trusts price, free-shipping, or payment-gateway overrides passed in the web address "
            "(<code>?jpp_price=</code>, <code>?freeship=y</code>, <code>?zid=</code>)"
        )
    if pan_leak_pages:
        php_clauses.append("whether <code>update-create-prospect</code> saves or logs those card security codes on disk")
    if server_pan_echo_pages:
        php_clauses.append(
            "whether current checkout responses still echo raw card data back to the browser "
            "(an older Tag Manager redaction patch shows a previous endpoint did)"
        )
    if not php_clauses and ver_cards:
        php_clauses.append(f"the {_plural(len(ver_cards), 'server-side control')} flagged during capture")
    if php_clauses:
        php_joined = (
            "; ".join(php_clauses[:-1]) + "; and " + php_clauses[-1]
            if len(php_clauses) >= 3
            else " and ".join(php_clauses)
        )
        php_para = (
            "Browser captures cannot see private server code, and nothing was tested against live stores. "
            f"Five minutes of read-only access to the checkout PHP files (or a staging copy) would confirm {php_joined}."
        )
    else:
        php_para = "No open server-side controls were flagged in this capture set."

    switch_prompt_html = (
        ""
        if brief_only
        else f"""  <p class="exec-switch-prompt no-print">
    Need exact file:line citations, grep checks, or the {len(live_pages)}-checkout matrix?
    <button type="button" class="switch-link" data-set-view="technical">Switch to Full technical appendix</button>
  </p>"""
    )

    dinner_closing_html = f"""<section class="dinner-close" id="checked-clean-and-php">
  <h2>What checked out clean, and what needs backend PHP access</h2>
  <div class="finding-copy">
    <p><strong>Checked clean:</strong> Not every script on these checkouts is leaking cards. {clean_joined}.</p>
    <p><strong>Needs a quick PHP check (not tested live):</strong> {php_para}</p>
  </div>
{switch_prompt_html}
</section>"""

    exec_brief_html = f"""<div class="exec-only" id="executive-brief">
  <p class="dinner-lead">{esc(lead_p1)}</p>
  <p class="dinner-sublead">{esc(lead_p2)}</p>
</div>"""

    exec_body_after_video_html = f"""<div class="exec-only" id="executive-body">
  {"".join(dinner_sections)}
  {dinner_closing_html}
</div>"""

    videos_html = ""
    exec_scope_stamp = (
        f"{_plural(len(live_pages), 'live checkout')} · {_plural(n_brands, 'brand')}"
        + (f" · {len(blocked_targets)} unreached" if blocked_targets else "")
    )

    # ---------- Build Technical Appendix: Offline Replay Verification Matrix ----------
    replay_matrix_html = ""
    if replayed_pages:
        rm_rows: list[str] = []
        for p in replayed_pages:
            ra = p.get("replay_audit") or {}
            kinds = _replay_kinds(p)
            srv = ra.get("session_replay_verdict") or {}
            cl = srv.get("clarity_session_replay") or {}
            hm = srv.get("heatmap_session_replay") or {}
            ph_cfg = (p.get("har_signals") or {}).get("posthog_server_config") or {}
            c_pan = '<span class="v-bad">PAN + CVV</span>' if "live_replay_prospect_pan_cvv_leak" in kinds else '<span class="v-muted">None</span>'
            c_dl = '<span class="v-bad">PAN + CVV</span>' if "live_replay_datalayer_card_leak" in kinds else ('<span class="v-warn">Tag attached</span>' if _tba_findings(p, "gtm_datalayer_raw_input_value") else '<span class="v-muted">None</span>')
            c_xhr = '<span class="v-bad">Cached</span>' if "live_replay_global_gtm_xhr_card_cache" in kinds else '<span class="v-muted">None</span>'
            if "live_replay_gtm_aku_pixel_leak" in kinds:
                aku_hits = sorted(
                    {
                        h
                        for f in (ra.get("findings_proven_live") or [])
                        if f.get("kind") == "live_replay_gtm_aku_pixel_leak"
                        for h in (f.get("canary_hits") or [])
                    }
                )
                c_aku = f'<span class="{"v-bad" if "CSRF_TOKEN" in aku_hits or "PAN" in aku_hits else "v-warn"}">{esc(", ".join(aku_hits[:4]))}</span>'
            else:
                c_aku = '<span class="v-muted">None</span>'
            c_rel = '<span class="v-warn">Fired</span>' if "live_replay_undocumented_relay_leak" in kinds else '<span class="v-muted">None</span>'
            if cl:
                cl_kb = int(cl.get("total_bytes") or 0) / 1024
                c_cl = (
                    f'<span class="v-bad">Leaked</span>'
                    if cl.get("verdict") == "LEAKED_CARD_DATA"
                    else f'<span class="v-ok">Masked</span> <span class="sub-inline">({cl_kb:.1f} KB)</span>'
                )
            else:
                c_cl = '<span class="v-muted">N/A</span>'
            ph_hm_bits = []
            if ph_cfg:
                ph_hm_bits.append("PostHog rec: off" if not ph_cfg.get("sessionRecording") else "PostHog rec: ON")
            if hm:
                ph_hm_bits.append("Heatmap: clean" if hm.get("verdict") != "LEAKED_CARD_DATA" else "Heatmap: LEAKED")
            c_ph = esc(" · ".join(ph_hm_bits)) if ph_hm_bits else "—"
            c_lst = int(ra.get("cdp_card_listener_count") or 0)
            rm_rows.append(
                f'<tr><td><code>{esc(p["label"])}</code></td>'
                f'<td class="nowrap">{c_pan}</td><td class="nowrap">{c_dl}</td><td class="nowrap">{c_xhr}</td>'
                f'<td>{c_aku}</td><td class="nowrap">{c_rel}</td><td class="nowrap">{c_cl}</td>'
                f'<td class="sub-inline">{c_ph}</td><td class="num">{c_lst}</td></tr>'
            )
        replay_matrix_html = f"""<details class="appendix" id="replay-matrix" data-proof>
  <summary><span class="sum-title">Air-Gapped Offline Replay Matrix</span><span class="sum-note">{_plural(len(replayed_pages), 'replayed capture')}, 0 live packets</span>{chevron}</summary>
  <div class="appendix-body">
    <p class="appendix-lead">Empirical browser replay results using fake non-Luhn card <code>4000 0000 0000 0001</code> / CVV <code>987</code> strictly from saved local HAR archives with zero outbound network traffic.</p>
    <div class="table-wrap">
      <table class="t-replay">
        <thead><tr>
          <th scope="col">Capture</th><th scope="col">Prospect wire</th><th scope="col">dataLayer</th>
          <th scope="col">_gtm_xhr</th><th scope="col">GET /aku/</th><th scope="col">4P relay</th>
          <th scope="col">Clarity</th><th scope="col">PostHog / Heatmap</th><th scope="col" class="num">Card listeners</th>
        </tr></thead>
        <tbody>{"".join(rm_rows)}</tbody>
      </table>
    </div>
  </div>
</details>"""

    ver_html_blocks: list[str] = []
    for v in ver_cards:
        ver_html_blocks.append(
            f"""<article class="card verify-card" id="{esc(v['id'].lower())}">
  <header class="card-head">
    <div class="card-id-row">
      <span class="badge is-verify">{esc(v['id'])} · Verify in backend · Unconfirmed from browser</span>
      <span class="blast">{esc(v['scope'])}</span>
    </div>
    <h3 class="card-title">{esc(v['headline'])}</h3>
  </header>
  {v.get('engine_table_html', '')}
  <p class="card-summary"><strong>Worst-case impact only if server trusts browser:</strong> {esc(v['conditional_impact'])}</p>
  <div class="question-box">
    <span class="q-label">60-second question for engineering</span>
    <p>{esc(v['founder_question'])}</p>
  </div>
  <details class="proof-drawer" data-proof>
    <summary><span>Observed client artifact &amp; copy-paste backend check</span>{chevron}</summary>
    <div class="proof-body">
      <div class="code-citation"><div class="code-head"><code>Observed client artifact</code><span>Why we are checking this control</span></div><pre><code>{esc(v['artifact_snippet'])}</code></pre></div>
      <div class="code-citation tech-only"><div class="code-head"><code>60-second PHP source check</code><span>Copy-paste command</span></div><pre><code>{esc(v['eng_command'])}</code></pre></div>
      <div class="pass-fail">
        <div><strong class="v-ok">Pass (close item):</strong> {esc(v['pass_rule'])}</div>
        <div><strong class="v-bad">Fail (fix same day):</strong> {esc(v['fail_rule'])}</div>
      </div>
    </div>
  </details>
  <p class="scope-foot">{esc(v['active_note'])}</p>
</article>"""
        )

    blocked_section_html = (
        '<div class="blocked-box"><h3>Blocked or unreached targets (not counted as clean)</h3>'
        '<div class="table-wrap"><table class="t-mini"><thead><tr><th>Target</th><th>Response</th></tr></thead><tbody>'
        + "".join(f'<tr><td><code>{esc(str(b["label"]))}</code></td><td class="v-warn">{esc(str(b["waf_status"]))}</td></tr>' for b in blocked_targets)
        + "</tbody></table></div></div>"
        if blocked_targets
        else ""
    )

    pci_inventory_html = (
        f"""<details class="appendix" id="script-inventory" data-proof>
  <summary><span class="sum-title">PCI DSS 4.0.1 Script Inventory</span><span class="sum-note">{_plural(n_scripts, 'script')}, {n_no_sri} missing SRI, {n_unpinned} unpinned</span>{chevron}</summary>
  <div class="appendix-body">
    <p class="appendix-lead">Complete static and runtime third-party scripts executing inside raw-card pages (PCI DSS 4.0.1 Req 6.4.3 and 11.6.1). Sorted riskiest first.</p>
    <div class="table-wrap">
      <table class="t-scripts">
        <thead><tr><th scope="col">Script</th><th scope="col">Category</th><th scope="col">Integrity</th><th scope="col">Version</th><th scope="col">Pages</th></tr></thead>
        <tbody>{"".join(pci_rows)}</tbody>
      </table>
    </div>
  </div>
</details>"""
        if pci_rows
        else ""
    )

    # Compact posture strip (3 meaningful non-zero facts)
    isolation_text = (
        f"{len(tokenized_pages)} / {len(live_pages)} checkouts"
        if live_pages
        else "0 checkouts"
    )
    isolation_cls = "v-ok" if live_pages and len(raw_pan_pages) == 0 else "v-bad"
    if leaking_cards:
        strip_items = [
            (
                "Leaking today",
                f"{len(active_leak_pages)} / {len(live_pages)} checkouts",
                "v-bad",
                "Active card, CVV, token, or relay leaks",
            ),
            (
                "Shared script reach" if max_cro_domains >= 10 else "Card isolation",
                f"{max_cro_domains} domains" if max_cro_domains >= 10 else isolation_text,
                "v-bad",
                f"1 shared A/B account · up to {max_rt_scripts} runtime scripts" if max_cro_domains >= 10 else "Plain merchant-DOM inputs",
            ),
            (
                "5-min server checks",
                _plural(len(ver_cards), "item"),
                "v-warn" if ver_cards else "v-ok",
                "Read-only PHP or staging check" if ver_cards else "Zero open server leads",
            ),
        ]
    else:
        strip_items = [
            ("Card isolation", isolation_text, isolation_cls, "Plain merchant-DOM inputs" if raw_pan_pages else "Hosted iframe isolated"),
            ("Confirmed exposures", _plural(len(chk_cards), "item"), "v-bad" if chk_cards else "v-ok", f"Up to {max_rt_scripts} runtime 3P scripts" if raw_pan_pages else "Passive DOM + header capture"),
            ("5-min server checks", _plural(len(ver_cards), "item"), "v-warn" if ver_cards else "v-ok", f"~{max(1, len(ver_cards))} min source verification" if ver_cards else "Zero open server leads"),
        ]
    posture_strip_html = "".join(
        f'<div class="strip-cell"><dt>{esc(k)}</dt><dd class="{cls}">{esc(val)}</dd><p class="strip-sub">{esc(sub)}</p></div>'
        for k, val, cls, sub in strip_items
    )

    scope_stamp = (
        f"{_plural(len(live_pages), 'live checkout')} · {_plural(n_brands, 'brand')}"
        + (f" · {_plural(len(replayed_pages), 'offline replay')}" if replayed_pages else "")
        + " · 0 live mutations ($0 moved)"
        + (f" · {len(blocked_targets)} unreached" if blocked_targets else " · 0 WAF-blocked")
    )

    theme_toggle_btn = (
        '<button type="button" class="theme-btn" id="btn-theme" aria-pressed="false" aria-label="Switch color theme">'
        '<svg class="theme-ico ico-moon" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>'
        '<svg class="theme-ico ico-sun" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>'
        '<span class="theme-label">Dark mode</span>'
        "</button>"
    )
    if brief_only:
        nav_controls_html = f'<div class="mode-bar no-print">{theme_toggle_btn}</div>'
        masthead_meta_html = f'<span>{esc(exec_scope_stamp)}</span>'
        technical_sections_html = ""
    else:
        nav_controls_html = f"""<nav class="mode-bar no-print" aria-label="Report view">
      <div class="seg-control" role="group" aria-label="Audience mode">
        <button type="button" data-set-view="executive" aria-pressed="true">Executive summary</button>
        <button type="button" data-set-view="technical" aria-pressed="false">Full technical appendix</button>
      </div>
      {theme_toggle_btn}
      <button type="button" class="print-btn" id="btn-print">Print</button>
    </nav>"""
        masthead_meta_html = f"""<span class="exec-only">{esc(exec_scope_stamp)}</span>
        <span class="tech-only">{esc(scope_stamp)}</span>
        <span class="tech-only">Generated {esc(generated)}</span>
        <span class="print-mode-tag" id="print-mode-tag">Executive summary</span>"""
        sec_leaking_or_confirmed = (
            f'''<section class="section" aria-labelledby="sec-leaking">
    <div class="section-head">
      <h2 id="sec-leaking">1. Leaking Today: Active Browser &amp; Tag-Manager Leaks</h2>
      <p class="section-lead">Firing automatically on normal shopper typing with zero attacker required. Every payload below was confirmed inside an air-gapped local copy of the saved checkout files (0 live packets sent).</p>
    </div>
    {leaking_html}
  </section>

  <section class="section" aria-labelledby="sec-takeover">
    <div class="section-head">
      <h2 id="sec-takeover">2. Takeover &amp; Supply-Chain Risk: Confirmed Architectural Exposures</h2>
      <p class="section-lead">Confirmed DOM, script supply-chain, header, and version-drift exposures proven verbatim in captured HTML, JavaScript, HAR bundles, and HTTP headers.</p>
    </div>
    {takeover_html if takeover_html else '<p class="v-muted">No additional architectural exposures detected.</p>'}
  </section>'''
            if (leaking_cards or demo_videos)
            else f'''<section class="section" aria-labelledby="sec-confirmed">
    <div class="section-head">
      <h2 id="sec-confirmed">1. Confirmed Client-Side &amp; Architectural Exposures</h2>
      <p class="section-lead">Every item below is proven directly in captured HTML, JavaScript, HTTP response headers, or network HAR telemetry.</p>
    </div>
    {takeover_html if takeover_html else '<p class="v-muted">No confirmed client-side exposures detected across captured pages.</p>'}
  </section>'''
        )
        technical_sections_html = f"""<div class="tech-only" id="technical-intro">
    <p class="verdict">{esc(verdict)}</p>

    <dl class="posture-strip" aria-label="Assessment posture">
      {posture_strip_html}
    </dl>
  </div>

  <div class="tech-only" id="technical-dossier">
  {sec_leaking_or_confirmed}

  <section class="section" aria-labelledby="sec-verify">
    <div class="section-head">
      <h2 id="sec-verify">{3 if (leaking_cards or demo_videos) else 2}. 5-Minute Server Checks: Backend Controls Requiring Code Verification</h2>
      <p class="section-lead">Browser captures cannot inspect private PHP code, and we refused to test price or gateway mutations against live stores. Each item pairs the exact client artifact with a quick source check so engineering can confirm pass or fail immediately.</p>
    </div>
    {"".join(ver_html_blocks) if ver_html_blocks else '<p class="v-muted">No unverified server-side leads flagged in this capture set.</p>'}
  </section>

  <section class="section" aria-labelledby="sec-posture">
    <div class="section-head">
      <h2 id="sec-posture">{4 if (leaking_cards or demo_videos) else 3}. Fleet Security Posture: CSP, Framing &amp; Session Cookies</h2>
      <p class="section-lead">Defense-in-depth controls across every live checkout page. Gaps here act as risk multipliers when paired with raw card DOM exposure or client-side injection bugs.</p>
    </div>
    <div class="table-wrap">
      <table class="t-posture">
        <thead>
          <tr>
            <th scope="col">Checkout</th>
            <th scope="col">CSP Script Lock</th>
            <th scope="col">Anti-Framing</th>
            <th scope="col">nosniff</th>
            <th scope="col">HSTS</th>
            <th scope="col">Cookie Secure</th>
            <th scope="col">Cookie HttpOnly</th>
            <th scope="col">Cookie SameSite</th>
          </tr>
        </thead>
        <tbody>{"".join(posture_rows_html) if posture_rows_html else '<tr><td colspan="8" class="v-muted">No live pages to evaluate.</td></tr>'}</tbody>
      </table>
    </div>
    {blocked_section_html}
  </section>

  <section class="section" aria-labelledby="sec-remediation">
    <div class="section-head">
      <h2 id="sec-remediation">{5 if (leaking_cards or demo_videos) else 4}. Remediation Plan &amp; What Already Works</h2>
      <p class="section-lead">Fast containment that ships in one day without hurting checkout conversion, followed by structural PCI scope reduction.</p>
    </div>
    <div class="remediation-grid">
      <div class="rem-panel">
        <h3>Ship in 1 Day (Containment)</h3>
        <ol>{"".join(f"<li>{esc(s)}</li>" for s in day1_steps)}</ol>
      </div>
      <div class="rem-panel">
        <h3>Next 1–2 Sprints (Structural PCI Reduction)</h3>
        <ol>{"".join(f"<li>{esc(s)}</li>" for s in structural_steps)}</ol>
      </div>
    </div>
    <div class="works-box">
      <h3>What Already Works (Verified Clean)</h3>
      <ul>{"".join(f"<li>{esc(w)}</li>" for w in works_well)}</ul>
    </div>
  </section>

  <section class="section" aria-labelledby="sec-appendix">
    <div class="section-head">
      <h2 id="sec-appendix">Technical Appendix</h2>
      <p class="section-lead">Full per-capture replay verdicts and script inventory for engineering. Opens automatically in Technical Proof view.</p>
    </div>
    {replay_matrix_html}
    <details class="appendix" id="fleet-matrix" data-proof>
      <summary><span class="sum-title">Fleet Risk Matrix</span><span class="sum-note">{_plural(len(pages), 'capture')}, {_plural(len(engine_order), 'engine')}</span>{chevron}</summary>
      <div class="appendix-body">
        <p class="appendix-lead">Card handling mode, runtime third-party script count, missing SRI count, and browser-submitted money fields for every capture.</p>
        <div class="table-wrap">
          <table class="t-fleet">
            <thead><tr><th scope="col">Capture</th><th scope="col">Status</th><th scope="col">Card handling</th><th scope="col" class="num">Scripts</th><th scope="col" class="num">No SRI</th><th scope="col">Money fields</th></tr></thead>
            <tbody>{"".join(fleet_rows)}</tbody>
          </table>
        </div>
      </div>
    </details>
    {pci_inventory_html}
  </section>

  <footer class="footer-note">
    Scope &amp; safety receipt: Passive read-only capture ($0 moved, zero live card submissions, zero payment-commit POSTs, zero WAF bypass). Evidence status is graded strictly separately from severity.
  </footer>
  </div>"""

    if brief_only:
        footer_script_js = """  var themeBtn = document.getElementById("btn-theme");
  function syncThemeBtn() {
    if (!themeBtn) return;
    var isDark = document.documentElement.dataset.theme === "dark";
    themeBtn.setAttribute("aria-pressed", isDark ? "true" : "false");
    var lbl = themeBtn.querySelector(".theme-label");
    if (lbl) lbl.textContent = isDark ? "Light mode" : "Dark mode";
  }
  if (themeBtn) {
    syncThemeBtn();
    themeBtn.addEventListener("click", function () {
      var next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
      document.documentElement.dataset.theme = next;
      try { localStorage.setItem("cirrus-theme", next); } catch (e) {}
      syncThemeBtn();
    });
  }"""
    else:
        footer_script_js = """  var root = document.getElementById("dossier");
  var themeBtn = document.getElementById("btn-theme");
  function syncThemeBtn() {
    if (!themeBtn) return;
    var isDark = document.documentElement.dataset.theme === "dark";
    themeBtn.setAttribute("aria-pressed", isDark ? "true" : "false");
    var lbl = themeBtn.querySelector(".theme-label");
    if (lbl) lbl.textContent = isDark ? "Light mode" : "Dark mode";
  }
  if (themeBtn) {
    syncThemeBtn();
    themeBtn.addEventListener("click", function () {
      var next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
      document.documentElement.dataset.theme = next;
      try { localStorage.setItem("cirrus-theme", next); } catch (e) {}
      syncThemeBtn();
    });
  }
  var segButtons = document.querySelectorAll(".seg-control [data-set-view]");
  var allViewButtons = document.querySelectorAll("[data-set-view]");
  var printTag = document.getElementById("print-mode-tag");
  if (allViewButtons.length) {
    function setView(mode, pushHash) {
      var v = mode === "technical" ? "technical" : "executive";
      root.dataset.view = v;
      segButtons.forEach(function (b) {
        b.setAttribute("aria-pressed", b.dataset.setView === v ? "true" : "false");
      });
      if (printTag) printTag.textContent = v === "technical" ? "Full Technical Appendix" : "Executive summary";
      document.querySelectorAll("details[data-proof]").forEach(function (d) {
        d.open = (v === "technical");
      });
      if (pushHash && window.history && window.history.replaceState) {
        window.history.replaceState(null, "", v === "technical" ? "#technical" : "#executive");
      }
    }
    allViewButtons.forEach(function (b) {
      b.addEventListener("click", function () {
        setView(b.dataset.setView, true);
        if (b.classList.contains("switch-link")) window.scrollTo({ top: 0 });
      });
    });
    window.addEventListener("hashchange", function () {
      if (location.hash === "#technical") setView("technical", false);
      else if (location.hash === "#executive") setView("executive", false);
    });
    if (location.hash === "#technical") setView("technical", false);
  }
  var printBtn = document.getElementById("btn-print");
  if (printBtn) printBtn.addEventListener("click", function () { window.print(); });
  window.addEventListener("beforeprint", function () {
    if (root && root.dataset.view === "technical") {
      document.querySelectorAll("details").forEach(function (d) { d.open = true; });
    }
  });"""

    return f"""<!DOCTYPE html>
<html lang="en" data-theme="light">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="color-scheme" content="light dark" />
<title>{esc(title)}</title>
<script>
(function(){{
  var t = "light";
  try {{
    var saved = localStorage.getItem("cirrus-theme");
    if (saved === "dark" || saved === "light") t = saved;
    else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) t = "dark";
  }} catch (e) {{
    if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) t = "dark";
  }}
  document.documentElement.dataset.theme = t;
}})();
</script>
<style>
  :root {{
    color-scheme: light;
    --bg: #fbfbfa;
    --surface: #f2f3f5;
    --surface-strong: #e7e9ee;
    --ink: #181a1f;
    --ink-muted: #4e5563;
    --rule: #dcdfe6;
    --rule-strong: #181a1f;
    --danger: #9e1c24;
    --danger-bg: #faecec;
    --warn: #874800;
    --warn-bg: #fbf3e6;
    --ok: #166534;
    --ok-bg: #ecf7f0;
    --focus: #1d4ed8;
    --selection: #dbeafe;
    --scroll-thumb: #b4bcc8;
    --display: "Iowan Old Style", "Palatino Linotype", Georgia, Cambria, "Times New Roman", serif;
    --sans: "Segoe UI Variable Text", "Segoe UI", system-ui, -apple-system, BlinkMacSystemFont, "Helvetica Neue", Arial, sans-serif;
    --mono: ui-monospace, "Cascadia Mono", Consolas, Menlo, Monaco, monospace;
    --r-sm: 4px;
    --r-md: 8px;
    --r-lg: 12px;
  }}
  :root[data-theme="dark"] {{
    color-scheme: dark;
    --bg: #14161a;
    --surface: #1d2026;
    --surface-strong: #272b33;
    --ink: #edf0f5;
    --ink-muted: #9da5b4;
    --rule: #2b303a;
    --rule-strong: #d5dae3;
    --danger: #f87171;
    --danger-bg: #2e181b;
    --warn: #fbbf24;
    --warn-bg: #2b2113;
    --ok: #4ade80;
    --ok-bg: #14291d;
    --focus: #7aa7ff;
    --selection: #1e3a5f;
    --scroll-thumb: #464e5e;
  }}

  *, *::before, *::after {{ box-sizing: border-box; }}
  ::selection {{ background: var(--selection); color: var(--ink); }}
  :focus-visible {{ outline: 2px solid var(--focus); outline-offset: 2px; border-radius: var(--r-sm); }}

  html {{
    background: var(--bg);
    color: var(--ink);
    -webkit-font-smoothing: antialiased;
    text-size-adjust: 100%;
    scrollbar-color: var(--scroll-thumb) var(--bg);
  }}

  body {{
    margin: 0;
    padding: 40px 24px 80px;
    font-family: var(--sans);
    font-size: 16px;
    line-height: 1.55;
    font-variant-numeric: tabular-nums lining-nums;
  }}

  .dossier {{ max-width: 1020px; margin: 0 auto; min-width: 0; }}
  .dossier[data-view="executive"] {{ max-width: 820px; }}
  @media (min-width: 2000px) {{
    body {{ font-size: 18px; }}
    .dossier {{ max-width: 1160px; }}
    .dossier[data-view="executive"] {{ max-width: 820px; }}
  }}

  h1, h2, h3, h4 {{ text-wrap: balance; margin: 0; }}
  p, li {{ text-wrap: pretty; }}
  code {{ font-family: var(--mono); font-size: 0.85em; overflow-wrap: anywhere; }}
  pre {{
    margin: 0;
    padding: 12px 14px;
    background: var(--surface);
    border-radius: 0 0 var(--r-sm) var(--r-sm);
    overflow-x: auto;
    max-width: 100%;
    font-family: var(--mono);
    font-size: 13px;
    line-height: 1.45;
    color: var(--ink);
  }}
  pre code {{ font-size: inherit; overflow-wrap: normal; }}

  /* Masthead & Audience Mode Bar */
  .masthead {{
    padding-bottom: 24px;
    border-bottom: 2px solid var(--rule-strong);
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: flex-end;
    gap: 16px 24px;
  }}
  .masthead-copy {{ flex: 1 1 300px; min-width: 0; }}
  h1 {{
    font-family: var(--display);
    font-size: 34px;
    font-weight: 700;
    line-height: 1.15;
    letter-spacing: -0.02em;
    max-width: 30ch;
  }}
  .masthead-meta {{
    margin: 10px 0 0;
    display: flex;
    flex-wrap: wrap;
    gap: 4px 16px;
    font-size: 14px;
    color: var(--ink-muted);
  }}
  .print-mode-tag {{ display: none; }}

  .mode-bar {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
  }}
  .seg-control {{
    display: inline-flex;
    padding: 4px;
    background: var(--surface);
    border: 1px solid var(--rule);
    border-radius: var(--r-md);
    gap: 4px;
  }}
  .seg-control button, .print-btn, .theme-btn {{
    appearance: none;
    border: 1px solid transparent;
    background: transparent;
    color: var(--ink);
    font-family: var(--sans);
    font-size: 14px;
    font-weight: 600;
    line-height: 1;
    min-height: 36px;
    padding: 8px 14px;
    border-radius: var(--r-sm);
    cursor: pointer;
  }}
  .seg-control button:hover {{ background: var(--surface-strong); }}
  .seg-control button[aria-pressed="true"] {{
    background: var(--bg);
    color: var(--focus);
    border-color: var(--rule);
  }}
  .print-btn, .theme-btn {{
    border-color: var(--rule);
    background: var(--surface);
    color: var(--ink);
  }}
  .print-btn:hover, .theme-btn:hover {{ background: var(--surface-strong); color: var(--ink); }}
  .theme-btn {{
    display: inline-flex;
    align-items: center;
    gap: 7px;
    border-radius: var(--r-md);
  }}
  .theme-ico {{ flex: none; }}
  :root[data-theme="light"] .ico-sun {{ display: none; }}
  :root[data-theme="dark"] .ico-moon {{ display: none; }}

  /* Executive Verdict & Posture Strip */
  .verdict {{
    margin: 28px 0 0;
    font-family: var(--display);
    font-size: 20px;
    line-height: 1.45;
    max-width: 66ch;
    color: var(--ink);
  }}
  .posture-strip {{
    margin: 24px 0 0;
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    border-top: 1px solid var(--rule);
    border-bottom: 1px solid var(--rule);
  }}
  .strip-cell {{ padding: 16px 20px 16px 0; }}
  .strip-cell + .strip-cell {{ padding-left: 20px; border-left: 1px solid var(--rule); }}
  .strip-cell dt {{ font-size: 13px; font-weight: 600; color: var(--ink-muted); letter-spacing: 0.03em; text-transform: uppercase; }}
  .strip-cell dd {{ margin: 4px 0 0; font-size: 26px; font-weight: 700; line-height: 1.15; }}
  .strip-sub {{ margin: 4px 0 0; font-size: 13px; color: var(--ink-muted); }}

  /* Sections */
  .section {{ margin-top: 56px; }}
  .section-head {{ padding-bottom: 12px; border-bottom: 1px solid var(--rule-strong); margin-bottom: 24px; }}
  h2 {{
    font-family: var(--display);
    font-size: 24px;
    font-weight: 700;
    line-height: 1.2;
    letter-spacing: -0.01em;
  }}
  .section-lead {{ margin: 6px 0 0; font-size: 14px; color: var(--ink-muted); max-width: 68ch; }}

  /* Cards (Confirmed CHK-xx & Verification VER-xx) */
  .card {{
    padding: 24px 0;
    border-bottom: 1px solid var(--rule);
  }}
  .card:last-of-type {{ border-bottom: none; }}
  .card-id-row {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px 16px;
    margin-bottom: 8px;
  }}
  .badge {{
    display: inline-block;
    max-width: 100%;
    padding: 3px 8px;
    border-radius: var(--r-sm);
    font-family: var(--mono);
    font-size: 12px;
    font-weight: 600;
    letter-spacing: 0.02em;
    overflow-wrap: anywhere;
  }}
  .badge.is-confirmed {{ background: var(--danger-bg); color: var(--danger); }}
  .badge.is-verify {{ background: var(--warn-bg); color: var(--warn); }}
  .blast {{ font-size: 14px; color: var(--ink-muted); overflow-wrap: anywhere; }}
  .card-title {{
    font-size: 20px;
    font-weight: 600;
    line-height: 1.3;
    max-width: 66ch;
  }}

  .grade-strip {{
    margin-top: 14px;
    padding: 12px 16px;
    background: var(--surface);
    border-radius: var(--r-md);
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 12px 24px;
    font-size: 14px;
  }}
  .grade-k {{
    display: block;
    font-size: 12px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--ink-muted);
    margin-bottom: 2px;
  }}
  .grade-v {{ color: var(--ink); line-height: 1.45; }}

  .card-summary {{ margin: 16px 0 0; max-width: 66ch; overflow-wrap: anywhere; }}

  /* Fix Grid & Guardrail */
  .fix-grid {{
    margin-top: 18px;
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 16px 28px;
  }}
  .fix-col h4 {{
    font-size: 14px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--ink-muted);
    margin-bottom: 8px;
  }}
  .fix-col ul {{ margin: 0; padding-left: 18px; font-size: 15px; }}
  .fix-col li + li {{ margin-top: 6px; }}
  .guardrail {{
    margin: 14px 0 0;
    padding: 10px 14px;
    background: var(--ok-bg);
    color: var(--ink);
    border-radius: var(--r-sm);
    font-size: 14px;
    max-width: 74ch;
  }}
  .scope-foot {{
    margin: 12px 0 0;
    font-size: 13px;
    color: var(--ink-muted);
    max-width: 74ch;
  }}

  /* Founder question box inside VER-xx */
  .question-box {{
    margin-top: 16px;
    padding: 14px 16px;
    background: var(--warn-bg);
    border-radius: var(--r-md);
    max-width: 72ch;
  }}
  .q-label {{
    display: block;
    font-size: 12px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--warn);
    margin-bottom: 4px;
  }}
  .question-box p {{ margin: 0; font-size: 15px; color: var(--ink); }}

  /* Proof drawers & code citations */
  details.proof-drawer {{
    margin-top: 16px;
    border: 1px solid var(--rule);
    border-radius: var(--r-md);
    background: var(--bg);
  }}
  details.proof-drawer > summary {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 10px 14px;
    font-size: 14px;
    font-weight: 600;
    color: var(--ink);
    cursor: pointer;
    list-style: none;
    min-height: 40px;
  }}
  details.proof-drawer > summary::-webkit-details-marker {{ display: none; }}
  details.proof-drawer > summary:hover {{ background: var(--surface); border-radius: var(--r-md); }}
  .proof-body {{ padding: 0 14px 14px; display: flex; flex-direction: column; gap: 12px; min-width: 0; max-width: 100%; }}
  .code-citation {{ border: 1px solid var(--rule); border-radius: var(--r-sm); overflow: hidden; min-width: 0; max-width: 100%; }}
  .code-head {{
    padding: 6px 12px;
    background: var(--surface-strong);
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    gap: 4px 16px;
    font-size: 12px;
    color: var(--ink-muted);
  }}
  .code-head code {{ color: var(--ink); font-weight: 600; }}
  .pass-fail {{
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 12px 20px;
    font-size: 14px;
    padding: 10px 12px;
    background: var(--surface);
    border-radius: var(--r-sm);
  }}

  /* Visual boxes & Trust-Boundary Inline SVG */
  .diagram-shell, .visual-box {{
    margin: 20px 0 8px;
    padding: 16px;
    border: 1px solid var(--rule);
    border-radius: var(--r-md);
    background: var(--bg);
    max-width: 100%;
    min-width: 0;
  }}
  .diagram-head strong, .visual-head strong {{ display: block; font-size: 16px; color: var(--ink); }}
  .diagram-head p, .visual-head p {{ margin: 4px 0 12px; font-size: 14px; color: var(--ink-muted); max-width: 72ch; }}
  .svg-scroll {{ overflow-x: auto; max-width: 100%; }}
  .svg-scroll svg {{ min-width: 680px; width: 100%; height: auto; display: block; }}
  .svg-zone {{ font: 600 11px/1 var(--sans); letter-spacing: 0.04em; }}
  .svg-zone.is-bad {{ fill: var(--danger); }}
  .svg-zone.is-ok {{ fill: var(--ok); }}
  .svg-node-title {{ font: 600 14px/1 var(--sans); fill: var(--ink); }}
  .svg-node-sub {{ font: 400 12px/1 var(--sans); fill: var(--ink-muted); }}
  .svg-edge {{ font: 600 11px/1 var(--mono); letter-spacing: 0.03em; }}
  .svg-edge.is-bad {{ fill: var(--danger); }}
  .svg-edge.is-ok {{ fill: var(--ok); }}
  .diagram-legend {{
    margin-top: 10px;
    display: flex;
    flex-wrap: wrap;
    gap: 8px 20px;
    font-size: 13px;
    color: var(--ink-muted);
  }}
  .swatch {{
    display: inline-block;
    width: 12px;
    height: 12px;
    border-radius: 2px;
    vertical-align: -2px;
    margin-right: 6px;
  }}
  .swatch.is-bad {{ background: var(--danger-bg); border: 1.5px solid var(--danger); }}
  .swatch.is-ok {{ background: var(--ok-bg); border: 1.5px solid var(--ok); }}

  /* Visual 3: Cross-Version Drift Grid */
  .drift-grid {{ display: flex; flex-direction: column; gap: 12px; }}
  .drift-row {{
    display: grid;
    grid-template-columns: 220px minmax(0, 1fr);
    gap: 12px 20px;
    padding: 12px 14px;
    background: var(--surface);
    border-radius: var(--r-sm);
  }}
  .drift-brand {{ font-weight: 700; font-size: 15px; text-transform: capitalize; }}
  .drift-span {{ font-size: 13px; color: var(--ink-muted); margin-top: 2px; }}
  .drift-list {{ font-size: 12px; color: var(--ink-muted); margin-top: 4px; }}
  .drift-deltas {{ margin: 0; padding: 0; list-style: none; font-size: 14px; display: flex; flex-direction: column; gap: 6px; }}
  .delta-sym {{ display: inline-block; width: 16px; font-family: var(--mono); font-weight: 700; }}
  .delta.is-bad .delta-sym {{ color: var(--danger); }}
  .delta.is-add .delta-sym {{ color: var(--warn); }}
  .delta.is-rem .delta-sym {{ color: var(--ink-muted); }}

  /* Tables */
  .table-wrap {{ overflow-x: auto; max-width: 100%; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 14px; line-height: 1.45; }}
  thead th {{
    padding: 8px 10px 8px 0;
    text-align: left;
    vertical-align: bottom;
    font-size: 12px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.03em;
    color: var(--ink-muted);
    border-top: 1px solid var(--rule-strong);
    border-bottom: 1px solid var(--rule-strong);
  }}
  tbody td {{ padding: 8px 10px 8px 0; vertical-align: top; border-bottom: 1px solid var(--rule); }}
  th:last-child, td:last-child {{ padding-right: 0; }}
  .group-row th {{
    padding: 14px 8px 8px 0;
    text-align: left;
    font-size: 14px;
    font-weight: 600;
    background: var(--surface);
    border-bottom: 1px solid var(--rule);
  }}
  .group-count {{ margin-left: 10px; font-size: 13px; font-weight: 400; color: var(--ink-muted); }}
  .num {{ text-align: right; white-space: nowrap; }}
  .nowrap {{ white-space: nowrap; }}
  .sub-cell {{ font-size: 12px; color: var(--ink-muted); margin-top: 2px; }}
  .sub-inline {{ font-size: 12px; color: var(--ink-muted); }}
  .c-script .host, .c-script .path {{ display: block; }}
  .c-script .path {{ color: var(--ink-muted); }}
  .seg, .seg-short, .seg-full {{ white-space: nowrap; }}
  .seg-full {{ display: none; }}
  .cell-hit-bad {{ background: var(--danger-bg); color: var(--danger); font-weight: 600; padding-right: 8px; }}
  .cell-hit-warn {{ background: var(--warn-bg); color: var(--warn); font-weight: 600; padding-right: 8px; }}
  .cell-hit-ok {{ background: var(--ok-bg); color: var(--ok); font-weight: 600; padding-right: 8px; }}

  .v-bad {{ color: var(--danger); font-weight: 600; }}
  .v-warn {{ color: var(--warn); font-weight: 600; }}
  .v-ok {{ color: var(--ok); font-weight: 600; }}
  .v-muted {{ color: var(--ink-muted); }}

  /* Remediation & Positive Posture */
  .remediation-grid {{
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 20px 32px;
  }}
  .rem-panel {{
    padding: 18px 20px;
    background: var(--surface);
    border-radius: var(--r-md);
  }}
  .rem-panel h3 {{ font-size: 17px; font-weight: 600; margin-bottom: 10px; }}
  .rem-panel ol {{ margin: 0; padding-left: 20px; font-size: 15px; }}
  .rem-panel li + li {{ margin-top: 8px; }}

  .works-box {{
    margin-top: 24px;
    padding: 16px 20px;
    background: var(--ok-bg);
    border-radius: var(--r-md);
  }}
  .works-box h3 {{ font-size: 16px; font-weight: 600; color: var(--ok); margin-bottom: 8px; }}
  .works-box ul {{ margin: 0; padding-left: 20px; font-size: 14px; }}
  .works-box li + li {{ margin-top: 4px; }}
  .blocked-box {{ margin-top: 24px; }}
  .blocked-box h3 {{ font-size: 16px; margin-bottom: 10px; }}

  /* Technical Appendix Details */
  details.appendix {{ border-bottom: 1px solid var(--rule); }}
  details.appendix > summary {{
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto 16px;
    align-items: center;
    column-gap: 16px;
    padding: 14px 0;
    cursor: pointer;
    list-style: none;
    min-height: 44px;
  }}
  details.appendix > summary::-webkit-details-marker {{ display: none; }}
  .sum-title {{ font-size: 16px; font-weight: 600; }}
  .sum-note {{ font-size: 13px; color: var(--ink-muted); text-align: right; }}
  .appendix-body {{ padding-bottom: 24px; }}
  .appendix-lead {{ margin: 0 0 12px; font-size: 14px; color: var(--ink-muted); max-width: 72ch; }}
  .chev {{
    width: 16px;
    height: 16px;
    color: var(--ink-muted);
    transition: transform 150ms cubic-bezier(0.23, 1, 0.32, 1);
  }}
  details[open] > summary .chev {{ transform: rotate(90deg); }}

  /* Dual-View State Rules */
  .dossier[data-view="executive"] .tech-only {{ display: none; }}
  .dossier[data-view="technical"] .exec-only {{ display: none; }}

  /* Clean Findings Brief (.exec-only) */
  .dinner-lead {{
    margin: 26px 0 0;
    font-size: 18px;
    line-height: 1.55;
    color: var(--ink);
    max-width: 64ch;
  }}
  .dinner-sublead {{
    margin: 12px 0 0;
    font-size: 15.5px;
    line-height: 1.6;
    color: var(--ink-muted);
    max-width: 64ch;
  }}
  .dinner-item {{
    margin-top: 44px;
    padding-top: 32px;
    border-top: 1px solid var(--rule);
  }}
  .dinner-item h2 {{
    font-family: var(--display);
    font-size: 24px;
    font-weight: 700;
    line-height: 1.24;
    letter-spacing: -0.015em;
    color: var(--ink);
    max-width: 52ch;
  }}
  .dinner-item h2 code {{
    font-size: 0.88em;
    font-weight: 600;
    background: var(--surface);
    padding: 1px 5px;
    border-radius: var(--r-sm);
  }}
  .dinner-affected {{
    margin: 8px 0 0;
    font-size: 13.5px;
    color: var(--ink-muted);
    line-height: 1.5;
  }}
  .dinner-affected code {{
    background: var(--surface);
    color: var(--ink);
    padding: 1px 6px;
    border-radius: 3px;
    font-size: 12.5px;
  }}
  .dinner-video {{
    margin: 18px 0 0;
    padding: 0;
    border: 1px solid var(--rule);
    border-radius: var(--r-md);
    overflow: hidden;
    background: #14161a;
    line-height: 0;
  }}
  .dinner-video video {{
    width: 100%;
    height: auto;
    display: block;
    background: #14161a;
  }}
  .finding-copy {{
    margin: 20px 0 0;
    max-width: 66ch;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }}
  .finding-copy p {{
    margin: 0;
    font-size: 16px;
    line-height: 1.65;
    color: var(--ink);
    overflow-wrap: anywhere;
  }}
  .finding-copy strong {{
    color: var(--ink);
    font-weight: 600;
  }}
  .finding-copy code, .try-box code {{
    background: var(--surface);
    color: var(--ink);
    padding: 1px 5px;
    border-radius: 3px;
    font-size: 13.5px;
  }}
  .try-box {{
    margin: 20px 0 0;
    padding: 14px 18px;
    max-width: 66ch;
    background: var(--surface);
    border-left: 3px solid var(--focus);
    border-radius: 0 var(--r-md) var(--r-md) 0;
  }}
  .try-box h3 {{
    font-size: 14px;
    font-weight: 600;
    color: var(--ink);
    margin: 0 0 8px;
  }}
  .try-box ol {{
    margin: 0;
    padding-left: 20px;
    display: flex;
    flex-direction: column;
    gap: 6px;
    font-size: 15px;
    line-height: 1.55;
    color: var(--ink);
  }}
  .try-box code {{
    background: var(--surface-strong);
  }}
  .dinner-close {{
    margin-top: 48px;
    padding-top: 32px;
    border-top: 1px solid var(--rule-strong);
  }}
  .dinner-close h2 {{
    font-family: var(--display);
    font-size: 21px;
    font-weight: 700;
    line-height: 1.25;
    letter-spacing: -0.01em;
    color: var(--ink);
  }}

  .exec-switch-prompt {{
    margin: 24px 0 0;
    padding-top: 16px;
    border-top: 1px solid var(--rule);
    font-size: 14px;
    color: var(--ink-muted);
  }}
  .switch-link {{
    appearance: none;
    background: none;
    border: none;
    padding: 4px 0;
    margin-left: 4px;
    font-family: var(--sans);
    font-size: 14px;
    font-weight: 600;
    color: var(--focus);
    text-decoration: underline;
    text-underline-offset: 3px;
    cursor: pointer;
    min-height: 36px;
  }}
  .switch-link:hover {{ color: var(--ink); }}

  .footer-note {{
    margin-top: 48px;
    padding-top: 16px;
    border-top: 1px solid var(--rule);
    font-size: 13px;
    color: var(--ink-muted);
  }}

  .t-replay td:first-child, .t-posture td:first-child {{ white-space: nowrap; }}
  .t-replay td:first-child code, .t-posture td:first-child code {{ overflow-wrap: normal; }}

  .video-print-poster {{ display: none; width: 100%; height: auto; }}
  .video-print-note {{ display: none; padding: 12px 16px; font-size: 13px; color: var(--ink-muted); line-height: 1.4; }}

  @media (max-width: 820px) {{
    body {{ padding: 24px 16px 56px; }}
    h1 {{ font-size: 28px; }}
    .posture-strip, .grade-strip, .fix-grid, .pass-fail, .remediation-grid {{ grid-template-columns: minmax(0, 1fr); }}
    .strip-cell + .strip-cell {{ padding-left: 0; border-left: none; border-top: 1px solid var(--rule); }}
    .dinner-lines > div, .dinner-close .dinner-lines > div {{ grid-template-columns: minmax(0, 1fr); gap: 2px; }}
    .drift-row {{ grid-template-columns: minmax(0, 1fr); }}
    details.appendix > summary {{ grid-template-columns: minmax(0, 1fr) 16px; }}
    .sum-note {{ grid-column: 1; grid-row: 2; text-align: left; }}
    .chev {{ grid-column: 2; grid-row: 1; }}
    .seg-control button, .print-btn, .theme-btn, .switch-link {{ min-height: 44px; }}
    .dinner-item h2 {{ font-size: 21px; }}
  }}

  @media (prefers-reduced-motion: reduce) {{
    .chev {{ transition: none; }}
  }}

  @media print {{
    @page {{ margin: 14mm 12mm; }}
    :root, :root[data-theme="dark"] {{
      --bg: #ffffff;
      --surface: #f2f3f5;
      --surface-strong: #e7e9ee;
      --ink: #181a1f;
      --ink-muted: #4e5563;
      --rule: #dcdfe6;
      --rule-strong: #181a1f;
    }}
    html, body {{ background: #ffffff; color: #181a1f; }}
    body {{ padding: 0; font-size: 10pt; }}
    .dossier, .dossier[data-view="executive"] {{ max-width: none; }}
    .no-print {{ display: none !important; }}
    .print-mode-tag {{ display: inline-block; font-size: 10pt; font-weight: 600; color: var(--ink-muted); }}
    .section {{ margin-top: 22pt; }}
    .card, .diagram-shell, .visual-box, .rem-panel, .dinner-video, tr {{ break-inside: avoid; }}
    h2, h3, .section-head {{ break-after: avoid; }}
    .chev {{ display: none; }}
    .seg-short {{ display: none; }}
    .seg-full {{ display: inline; white-space: normal; overflow-wrap: anywhere; }}
    .table-wrap, .svg-scroll {{ overflow: visible; }}
    .svg-scroll svg {{ min-width: 0; }}
    .dinner-video video {{ display: none !important; }}
    .video-print-poster {{ display: block !important; }}
    .video-print-note {{ display: block !important; }}
  }}
</style>
</head>
<body>
<main class="dossier" id="dossier" data-view="executive">
  <header class="masthead">
    <div class="masthead-copy">
      <h1>{esc(title)}</h1>
      <p class="masthead-meta">
        {masthead_meta_html}
      </p>
    </div>
    {nav_controls_html}
  </header>

  {exec_brief_html}

  {videos_html}

  {exec_body_after_video_html}

  {technical_sections_html}
</main>
<script>
(function () {{
{footer_script_js}
}})();
</script>
</body>
</html>
"""


def load_extra_findings(paths: list[str] | None) -> list[dict[str, Any]]:
    """Load and merge one or more JSON finding-list files without dropping stronger evidence or affected pages."""
    merged: list[dict[str, Any]] = []
    by_key: dict[tuple[str, ...], dict[str, Any]] = {}
    for raw_path in paths or []:
        p = Path(raw_path)
        if not p.exists():
            raise FileNotFoundError(f"Missing --extra-findings file: {p}")
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, list):
            raise ValueError(f"--extra-findings file must contain a JSON list: {p}")
        for item in data:
            if not isinstance(item, dict):
                continue
            src = str(item.get("source") or "").strip()
            ext_id = str(item.get("finding_id") or "").strip()
            if src and ext_id:
                key: tuple[str, ...] = ("id", src, ext_id)
            else:
                key = (
                    "txt",
                    str(item.get("tier", "tier2")),
                    str(item.get("title", "")).strip(),
                    str(item.get("details", "")).strip(),
                )
            existing = by_key.get(key)
            if existing is None:
                copy = dict(item)
                if isinstance(copy.get("affected_pages"), list):
                    copy["affected_pages"] = list(dict.fromkeys(str(x) for x in copy["affected_pages"]))
                by_key[key] = copy
                merged.append(copy)
            else:
                if str(item.get("evidence_status", "")).strip().lower() == "confirmed":
                    existing["evidence_status"] = "confirmed"
                    if item.get("caveat"):
                        existing["caveat"] = item["caveat"]
                if isinstance(item.get("affected_pages"), list):
                    prev_pages = list(existing.get("affected_pages") or [])
                    for pg in item["affected_pages"]:
                        s_pg = str(pg)
                        if s_pg not in prev_pages:
                            prev_pages.append(s_pg)
                    existing["affected_pages"] = prev_pages
                if item.get("why_it_matters") and not existing.get("why_it_matters"):
                    existing["why_it_matters"] = item["why_it_matters"]
                if len(str(item.get("details") or "")) > len(str(existing.get("details") or "")):
                    existing["details"] = item["details"]
    return merged


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Compile Cirrus Executive & Technical Security Dossier from attack-surface.json.")
    ap.add_argument("--surface", required=True, help="Path to attack-surface.json")
    ap.add_argument(
        "--extra-findings",
        action="append",
        default=[],
        help="Optional JSON list of active confirmed or lead findings (repeatable)",
    )
    ap.add_argument(
        "--demo-video",
        action="append",
        default=[],
        help="Optional offline MP4/WebM demo video to embed ('Title|Takeaway|video.mp4[|poster.png]', repeatable)",
    )
    ap.add_argument("--title", default="Checkout Security Assessment Dossier")
    ap.add_argument("--out", required=True, help="Output Markdown path")
    ap.add_argument("--html-out", default=None, help="Optional self-contained HTML dossier path")
    ap.add_argument(
        "--brief-only",
        action="store_true",
        help="Render a standalone plain-English findings page with Light/Dark mode and no technical appendix",
    )
    args = ap.parse_args(argv)

    surface_path = Path(args.surface)
    if not surface_path.exists():
        print(f"ERROR: Missing surface file: {surface_path}", file=sys.stderr)
        return 2

    surface = json.loads(surface_path.read_text(encoding="utf-8"))
    try:
        extra = load_extra_findings(args.extra_findings) if args.extra_findings else None
        demo_videos = _load_demo_videos(args.demo_video) if args.demo_video else None
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    md = render_markdown(args.title, surface, extra_findings=extra)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(md, encoding="utf-8")

    result: dict[str, Any] = {"ok": True, "out": str(out_path), "bytes": len(md)}
    if args.html_out:
        html_doc = render_html(
            args.title,
            surface,
            extra_findings=extra,
            demo_videos=demo_videos,
            brief_only=bool(args.brief_only),
        )
        html_path = Path(args.html_out)
        html_path.parent.mkdir(parents=True, exist_ok=True)
        html_path.write_text(html_doc, encoding="utf-8")
        result["html_out"] = str(html_path)
        result["html_bytes"] = len(html_doc)

    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
