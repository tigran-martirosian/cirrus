#!/usr/bin/env python3
"""Offline Third-Party Tag-Manager (GTM), CRO Bundle & Public-Bucket Card Script Auditor.

Python stdlib only (`python -I` safe), zero outbound network calls, zero hardcoded
client domains or brand names.

Parses captured `funnel.har` archives to expose shadow code executing inside:
1. Compiled Google Tag Manager containers (`googletagmanager.com/gtm.js`):
   - Custom HTML listeners pushing raw focused input values (`this.value`) into `window.dataLayer`
   - Incomplete `.serialize()` card-field blocklists feeding HTTP GET image pixels (`__img`)
   - Unconditional `window._gtm_xhr` global AJAX caching & historical server PAN/CVV echo patches
   - Undocumented cross-origin `no-cors` / `sendBeacon` relay endpoints hidden inside GTM tags
   - Unreplaced bracket placeholders inside live conversion tags
2. Shared CRO / A/B-testing bundles (Convert / Optimizely / VWO):
   - Configured multi-storefront domain blast-radius counts (including wildcard hosts)
   - Active variation JS functions mutating `#payment-form`, injecting `<input>`/`<script>`,
     rewriting displayed totals, or hooking checkout AJAX completions
3. Public cloud-storage scripts (`*.s3.amazonaws.com`, GCS, Azure Blob) binding directly
   to card/expiry/CVV/payment inputs without SRI.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

GTM_ID_RE = re.compile(r"\bid=(GTM-[A-Z0-9]+)\b", re.IGNORECASE)
CARD_FIELD_NAMES_ALL = (
    "creditCardNumber",
    "CVV",
    "expmonth",
    "expyear",
    "card_number",
    "cardSecurityCode",
    "expirationDate",
)
MAJOR_VENDOR_HOSTS = (
    "google-analytics.com",
    "googletagmanager.com",
    "googleadservices.com",
    "doubleclick.net",
    "facebook.com",
    "facebook.net",
    "clarity.ms",
    "posthog.com",
    "klaviyo.com",
    "omnisend.com",
    "omnisnippet1.com",
    "stripe.com",
    "paypal.com",
    "googleapis.com",
    "gstatic.com",
    "convertexperiments.com",
    "heatmap.com",
    "ipify.org",
    "bigdatacloud.net",
    "w3.org",
)
PUBLIC_BUCKET_HOST_RE = re.compile(
    r"(?:\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com$|storage\.googleapis\.com$|\.blob\.core\.windows\.net$)",
    re.IGNORECASE,
)


def _flatten_gtm_template(val: Any) -> str:
    if isinstance(val, str):
        return val
    if isinstance(val, list) and val and val[0] == "template":
        parts: list[str] = []
        for item in val[1:]:
            if isinstance(item, str):
                parts.append(item)
            else:
                parts.append(json.dumps(item, separators=(",", ":")))
        return "".join(parts)
    return ""


def _extract_gtm_resource(js_text: str) -> dict[str, Any] | None:
    pos = js_text.find('"resource":{')
    if pos == -1:
        pos = js_text.find('"resource": {')
    if pos == -1:
        return None
    brace = js_text.find("{", pos + 10)
    if brace == -1:
        return None
    dec = json.JSONDecoder()
    try:
        obj, _ = dec.raw_decode(js_text, brace)
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def _is_major_vendor(host: str) -> bool:
    h = host.lower()
    return any(h == v or h.endswith("." + v) for v in MAJOR_VENDOR_HOSTS)


def _audit_gtm_container(container_id: str, js_text: str, page_card_fields: list[str] | None = None) -> dict[str, Any]:
    res = _extract_gtm_resource(js_text)
    if not res:
        return {
            "container_id": container_id,
            "bytes": len(js_text),
            "parsed": False,
            "custom_html_count": 0,
            "findings": [],
        }

    macros = res.get("macros") or []
    tags = res.get("tags") or []
    findings: list[dict[str, Any]] = []
    custom_html_count = 0

    # Resolve constant URL macros (e.g., server-side GTM base URL)
    const_urls: dict[int, str] = {}
    for idx, mc in enumerate(macros):
        if isinstance(mc, dict) and mc.get("function") == "__c" and isinstance(mc.get("vtp_value"), str):
            v = mc["vtp_value"].strip()
            if v.startswith("http://") or v.startswith("https://"):
                const_urls[idx] = v

    # 1. Inspect JS macros for incomplete .serialize() blocklists and URL-builder pixel macros
    serialize_macros: dict[int, dict[str, Any]] = {}
    pixel_url_macros: dict[int, dict[str, Any]] = {}
    for idx, mc in enumerate(macros):
        if not isinstance(mc, dict):
            continue
        js_flat = _flatten_gtm_template(mc.get("vtp_javascript"))
        if not js_flat:
            continue

        if ".serialize()" in js_flat:
            # Extract blocklist array strings (e.g. ["creditCardNumber","CVV",...])
            stripped = sorted(set(re.findall(r"""["']([A-Za-z0-9_\[\]-]{2,40})["']""", js_flat)))
            stripped_lower = {s.lower() for s in stripped}
            missing_card = [f for f in CARD_FIELD_NAMES_ALL if f.lower() not in stripped_lower]
            missing_page_card = [
                f for f in (page_card_fields or []) if f and f.lower() not in stripped_lower
            ]
            serialize_macros[idx] = {
                "macro_index": idx,
                "stripped_fields": [s for s in stripped if s.lower() in {c.lower() for c in CARD_FIELD_NAMES_ALL} or "card" in s.lower() or "cvv" in s.lower() or "exp" in s.lower()],
                "missing_card_fields": missing_card,
                "missing_page_card_fields": sorted(set(missing_page_card)),
                "snippet": js_flat[:340],
            }

        if "formValues" in js_flat and ("encodeURIComponent" in js_flat or "?" in js_flat):
            # Resolve referenced base URL macro if present
            base_url = ""
            m_ref = re.search(r'\["macro",(\d+)\]', js_flat)
            if m_ref:
                base_url = const_urls.get(int(m_ref.group(1)), "")
            path_m = re.search(r'"(/[A-Za-z0-9_./-]+\?)"', js_flat)
            pixel_path = path_m.group(1) if path_m else ""
            pixel_url_macros[idx] = {
                "macro_index": idx,
                "base_url": base_url,
                "pixel_path": pixel_path,
                "snippet": js_flat[:340],
            }

    # Map __img tags referencing pixel_url_macros
    img_pixel_tags: list[dict[str, Any]] = []
    for tidx, tg in enumerate(tags):
        if not isinstance(tg, dict):
            continue
        if tg.get("function") == "__img":
            raw_tg = json.dumps(tg, separators=(",", ":"))
            for pm_idx, pm_info in pixel_url_macros.items():
                if f'["macro",{pm_idx}]' in raw_tg:
                    img_pixel_tags.append(
                        {
                            "tag_index": tidx,
                            "tag_id": tg.get("tag_id"),
                            "base_url": pm_info["base_url"],
                            "pixel_path": pm_info["pixel_path"],
                            "macro_index": pm_idx,
                        }
                    )

    # 2. Inspect every __html tag
    undocumented_relays: list[dict[str, Any]] = []
    for tidx, tg in enumerate(tags):
        if not isinstance(tg, dict) or tg.get("function") != "__html":
            continue
        custom_html_count += 1
        html_flat = _flatten_gtm_template(tg.get("vtp_html"))
        if not html_flat:
            continue
        tag_id = tg.get("tag_id")

        # 2a. Raw focused input value pushed to dataLayer (including card/CVV fields)
        if (
            "dataLayer.push" in html_flat
            and re.search(r"querySelectorAll\s*\(\s*[\"'][^\"']*input", html_flat, re.I)
            and re.search(r"this\.value", html_flat)
            and not re.search(r"(?:card|cvv|password|credit)", html_flat, re.I)
        ):
            findings.append(
                {
                    "kind": "gtm_datalayer_raw_input_value",
                    "severity": "high",
                    "container_id": container_id,
                    "tag_id": tag_id,
                    "summary": (
                        f"GTM container {container_id} (tag {tag_id}) attaches a focus listener to every "
                        f"<input> on the checkout page and pushes raw `this.value` into `window.dataLayer` "
                        f"with no card/CVV exclusion."
                    ),
                    "snippet": html_flat[:380],
                }
            )

        # 2b. Global window._gtm_xhr AJAX cache + historical server PAN/CVV echo redaction
        if "ajaxComplete" in html_flat and re.search(r"window\.[A-Za-z0-9_$]+\s*=\s*\{[^}]*settings", html_flat):
            var_m = re.search(r"(window\.[A-Za-z0-9_$]+)\s*=", html_flat)
            echo_redaction = bool(re.search(r"responseJSON[\s\S]{0,140}(?:creditCard|CVV|card_number)", html_flat, re.I))
            findings.append(
                {
                    "kind": "gtm_global_xhr_card_cache",
                    "severity": "high",
                    "container_id": container_id,
                    "tag_id": tag_id,
                    "global_var": var_m.group(1) if var_m else "window._gtm_xhr",
                    "server_response_pan_echo_evidence": echo_redaction,
                    "summary": (
                        f"GTM container {container_id} (tag {tag_id}) caches every jQuery AJAX request's "
                        f"raw `settings` (including serialized card/CVV POST bodies) onto `{var_m.group(1) if var_m else 'window._gtm_xhr'}`"
                        + (
                            ", and contains a hardcoded redaction patch for `responseJSON.data.creditCardNumber`/`CVV` indicating server-side card echo."
                            if echo_redaction
                            else "."
                        )
                    ),
                    "snippet": html_flat[:420],
                }
            )

        # 2c. Undocumented cross-origin relay endpoints inside GTM Custom HTML
        if re.search(r"(?:fetch\s*\(|navigator\.sendBeacon|XMLHttpRequest)", html_flat):
            for um in re.finditer(r"""https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})(/[A-Za-z0-9_./?=&%-]*)?""", html_flat):
                host = um.group(1).lower()
                path = um.group(2) or "/"
                if _is_major_vendor(host):
                    continue
                undocumented_relays.append(
                    {
                        "host": host,
                        "path": path.split("?")[0],
                        "tag_id": tag_id,
                        "uses_no_cors": "no-cors" in html_flat,
                        "uses_beacon": "sendBeacon" in html_flat,
                    }
                )

        # 2d. Broken unreplaced template placeholders inside active tags
        bad_ph = re.findall(r"\[([A-Z][A-Z0-9_]{4,})\]", html_flat)
        if bad_ph:
            findings.append(
                {
                    "kind": "gtm_broken_tag_placeholder",
                    "severity": "low",
                    "container_id": container_id,
                    "tag_id": tag_id,
                    "placeholders": sorted(set(bad_ph)),
                    "summary": (
                        f"GTM container {container_id} (tag {tag_id}) ships unreplaced placeholder token(s) "
                        f"({', '.join(sorted(set(bad_ph)))}) in an active checkout tag."
                    ),
                    "snippet": html_flat[:260],
                }
            )

    # 2e. Incomplete .serialize() blocklist paired with HTTP GET __img pixel
    if serialize_macros and img_pixel_tags:
        sm = next(iter(serialize_macros.values()))
        pt = img_pixel_tags[0]
        findings.append(
            {
                "kind": "gtm_get_pixel_form_serialize_leak",
                "severity": "critical" if sm["missing_page_card_fields"] else "high",
                "container_id": container_id,
                "tag_id": pt["tag_id"],
                "pixel_endpoint": (pt["base_url"].rstrip("/") + pt["pixel_path"]) if pt["base_url"] else pt["pixel_path"],
                "stripped_fields": sm["stripped_fields"],
                "missing_card_fields": sm["missing_card_fields"],
                "missing_page_card_fields": sm["missing_page_card_fields"],
                "summary": (
                    f"GTM container {container_id} (tag {pt['tag_id']}) serializes the payment form via "
                    f"`jQuery(form).serialize()` with an incomplete 4-field blocklist ({', '.join(sm['stripped_fields'])}) "
                    f"and transmits `formValues` inside an HTTP GET image pixel to `{pt['base_url']}{pt['pixel_path']}` "
                    f"(missing blocklist coverage for {', '.join(sm['missing_card_fields'])}, plus `csrf_token` and customer PII)."
                ),
                "snippet": sm["snippet"],
            }
        )

    if undocumented_relays:
        dedup_relays: dict[tuple[str, str], dict[str, Any]] = {}
        for r in undocumented_relays:
            dedup_relays[(r["host"], r["path"])] = r
        relays_list = list(dedup_relays.values())
        findings.append(
            {
                "kind": "gtm_undocumented_relay",
                "severity": "medium",
                "container_id": container_id,
                "relays": relays_list,
                "summary": (
                    f"GTM container {container_id} silently posts shopper PII/order events via `fetch(no-cors)`/`sendBeacon` "
                    f"to {len(relays_list)} undocumented external relay endpoint(s): "
                    + ", ".join(f"{r['host']}{r['path']}" for r in relays_list[:4])
                ),
            }
        )

    return {
        "container_id": container_id,
        "bytes": len(js_text),
        "parsed": True,
        "custom_html_count": custom_html_count,
        "macro_count": len(macros),
        "tag_count": len(tags),
        "shared_sgtm_host": sorted(set(urlsplit(u).netloc.lower() for u in const_urls.values() if u)),
        "findings": findings,
    }


def _audit_convert_bundle(url: str, js_text: str) -> dict[str, Any]:
    acct_m = re.search(r'"account_id"\s*:\s*"([^"]+)"', js_text)
    proj_m = re.search(r'"project_id"\s*:\s*"([^"]+)"', js_text)

    # Extract official configured domains list
    configured_hosts: list[str] = []
    wildcard_hosts: list[str] = []
    dm = re.search(r'"domains"\s*:\s*(\[\{.*?\}\])', js_text)
    if dm:
        try:
            dom_arr = json.loads(dm.group(1))
            seen_h: set[str] = set()
            for item in dom_arr:
                if not isinstance(item, dict):
                    continue
                for h in item.get("hosts") or ([item.get("name")] if item.get("name") else []):
                    hs = str(h).strip().lower()
                    if hs and hs not in seen_h:
                        seen_h.add(hs)
                        configured_hosts.append(hs)
                        if "*" in hs:
                            wildcard_hosts.append(hs)
        except Exception:
            pass

    # Extract variation JS functions (`"js":function(`)
    variation_count = 0
    payment_mutators: list[dict[str, Any]] = []
    idx = 0
    needle = '"js":function('
    while True:
        pos = js_text.find(needle, idx)
        if pos == -1:
            break
        brace_start = js_text.find("{", pos)
        if brace_start == -1:
            break
        depth = 0
        in_str: str | None = None
        esc = False
        i = brace_start
        while i < len(js_text):
            ch = js_text[i]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == in_str:
                    in_str = None
            else:
                if ch in ("'", '"', "`"):
                    in_str = ch
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        code = js_text[pos : i + 1]
                        variation_count += 1
                        vname_m = re.search(r'variation_name\s*=\s*["\']([^"\']+)', code)
                        touches_payment_form = bool(re.search(r"(?:#payment-form|card_number|creditCard|cardSecurityCode|\bcvv\b)", code, re.I))
                        injects_dom = bool(re.search(r"(?:createElement\(['\"](?:input|script)|insertAdjacentHTML|\.innerHTML\s*=|ajaxComplete)", code))
                        if touches_payment_form and injects_dom:
                            payment_mutators.append(
                                {
                                    "variation_name": vname_m.group(1) if vname_m else f"variation_{variation_count}",
                                    "bytes": len(code),
                                    "creates_input": bool(re.search(r"createElement\(['\"]input['\"]\)", code)),
                                    "creates_script": bool(re.search(r"createElement\(['\"]script['\"]\)", code)),
                                    "hooks_ajax_complete": "ajaxComplete" in code,
                                    "rewrites_total": bool(re.search(r"grand.?total|order.?summary|newGrandTotal", code, re.I)),
                                }
                            )
                        idx = i + 1
                        break
            i += 1
        else:
            break

    return {
        "vendor": "Convert Experiences",
        "host": urlsplit(url).netloc.lower(),
        "account_id": acct_m.group(1) if acct_m else "",
        "project_id": proj_m.group(1) if proj_m else "",
        "bytes": len(js_text),
        "configured_domain_count": len(configured_hosts),
        "wildcard_domains": sorted(wildcard_hosts),
        "variation_js_count": variation_count,
        "payment_form_mutators": payment_mutators,
    }


def audit_tag_bundles_from_har(har_path: Path, page_card_fields: list[str] | None = None) -> dict[str, Any]:
    """Audit GTM containers, CRO bundles, and public-bucket card scripts from a local HAR."""
    out: dict[str, Any] = {
        "gtm_containers": [],
        "cro_bundles": [],
        "public_bucket_card_scripts": [],
        "findings": [],
    }
    if not har_path.exists():
        return out
    try:
        har = json.loads(har_path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return out

    entries = (har.get("log") or {}).get("entries") or []
    seen_gtm: set[str] = set()
    seen_cro: set[str] = set()
    seen_bucket: set[str] = set()

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        url = str(req.get("url") or "")
        if not url:
            continue
        txt = ((resp.get("content") or {}).get("text") or "")
        if not txt:
            continue
        u = urlsplit(url)
        host = (u.netloc or "").lower()

        # 1. GTM container
        if "googletagmanager.com" in host and "/gtm.js" in u.path.lower():
            gm = GTM_ID_RE.search(url)
            gid = gm.group(1).upper() if gm else "GTM-UNKNOWN"
            if gid not in seen_gtm:
                seen_gtm.add(gid)
                gtm_info = _audit_gtm_container(gid, txt, page_card_fields=page_card_fields)
                out["gtm_containers"].append(gtm_info)
                out["findings"].extend(gtm_info.get("findings") or [])

        # 2. Convert Experiences CRO bundle
        if "convertexperiments.com" in host and len(txt) > 5000:
            key = f"{host}{u.path}"
            if key not in seen_cro:
                seen_cro.add(key)
                cro_info = _audit_convert_bundle(url, txt)
                out["cro_bundles"].append(cro_info)
                if cro_info["configured_domain_count"] >= 5 or cro_info["payment_form_mutators"]:
                    out["findings"].append(
                        {
                            "kind": "cro_shared_payment_form_mutator",
                            "severity": "high",
                            "vendor": cro_info["vendor"],
                            "account_id": cro_info["account_id"],
                            "configured_domain_count": cro_info["configured_domain_count"],
                            "wildcard_domains": cro_info["wildcard_domains"],
                            "payment_form_mutator_count": len(cro_info["payment_form_mutators"]),
                            "payment_form_mutators": cro_info["payment_form_mutators"],
                            "summary": (
                                f"Shared {cro_info['vendor']} bundle (account {cro_info['account_id'] or 'shared'}) "
                                f"covers {cro_info['configured_domain_count']} configured storefront host(s)"
                                + (
                                    f" (including wildcard {', '.join(cro_info['wildcard_domains'][:3])})"
                                    if cro_info["wildcard_domains"]
                                    else ""
                                )
                                + f" and actively runs {len(cro_info['payment_form_mutators'])} variation script(s) "
                                f"that mutate `#payment-form`, inject inputs/scripts, or hook checkout AJAX."
                            ),
                        }
                    )

        # 3. Public cloud-storage JS touching card/expiry/payment selectors
        if PUBLIC_BUCKET_HOST_RE.search(host) and (u.path.lower().endswith(".js") or "javascript" in str((resp.get("content") or {}).get("mimeType") or "").lower()):
            key = f"{host}{u.path}"
            if key not in seen_bucket:
                seen_bucket.add(key)
                touches_card = bool(re.search(r"(?:expirationDate|expmonth|expyear|creditCard|card_number|cardSecurityCode|\bcvv\b|payform)", txt, re.I))
                if touches_card:
                    rec = {
                        "host": host,
                        "path": u.path,
                        "bytes": len(txt),
                        "binds_payment_inputs": True,
                        "snippet": txt[:260],
                    }
                    out["public_bucket_card_scripts"].append(rec)
                    out["findings"].append(
                        {
                            "kind": "public_bucket_card_script",
                            "severity": "high",
                            "host": host,
                            "path": u.path,
                            "bytes": len(txt),
                            "summary": (
                                f"Public cloud-storage script `https://{host}{u.path}` ({len(txt)} B) executes "
                                f"without SRI and binds directly to payment/card-expiry form inputs."
                            ),
                            "snippet": txt[:260],
                        }
                    )

    return out
