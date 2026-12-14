"""SARIF 2.1.0 emitter for Cirrus offline surface audits (stdlib only)."""
from __future__ import annotations

from typing import Any

from . import __version__

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

RULES: list[dict[str, Any]] = [
    {
        "id": "CIRRUS-001",
        "name": "ThirdPartyScriptsOnCardForm",
        "shortDescription": {"text": "Third-party scripts execute in the same DOM as raw card inputs"},
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["security", "pci-dss-4.0.1", "supply-chain"]},
    },
    {
        "id": "CIRRUS-002",
        "name": "MissingSubresourceIntegrity",
        "shortDescription": {"text": "Third-party script loaded without Subresource Integrity (SRI)"},
        "defaultConfiguration": {"level": "warning"},
        "properties": {"tags": ["security", "pci-dss-4.0.1", "sri"]},
    },
    {
        "id": "CIRRUS-003",
        "name": "WeakContentSecurityPolicy",
        "shortDescription": {"text": "Missing, report-only, or weak Content-Security-Policy header"},
        "defaultConfiguration": {"level": "warning"},
        "properties": {"tags": ["security", "csp", "headers"]},
    },
    {
        "id": "CIRRUS-004",
        "name": "UnmaskedSessionReplayOnSensitiveForm",
        "shortDescription": {"text": "Session replay vendor active alongside payment inputs without masking attributes"},
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["security", "privacy", "session-replay"]},
    },
    {
        "id": "CIRRUS-005",
        "name": "ShadowTagManagerOrCloudBucketRisk",
        "shortDescription": {"text": "Compiled tag-manager listener, CRO mutation, or public bucket script on sensitive form"},
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["security", "tag-manager", "supply-chain"]},
    },
    {
        "id": "CIRRUS-006",
        "name": "InsecureCookieOrClientFinding",
        "shortDescription": {"text": "Missing session cookie security flags, exposed source map, or confirmed client-side sink"},
        "defaultConfiguration": {"level": "warning"},
        "properties": {"tags": ["security", "cookies", "client-side"]},
    },
]


def _result(rule_id: str, level: str, message: str, uri: str, line: int = 1) -> dict[str, Any]:
    return {
        "ruleId": rule_id,
        "level": level,
        "message": {"text": message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": max(1, int(line))},
                }
            }
        ],
    }


def surface_to_sarif(surface: dict[str, Any]) -> dict[str, Any]:
    """Convert a Cirrus `attack-surface.json` dict into a valid SARIF 2.1.0 report."""
    results: list[dict[str, Any]] = []

    for page in surface.get("pages") or []:
        if not isinstance(page, dict) or page.get("page_status") != "live":
            continue
        label = str(page.get("label") or "page")
        html_uri = f"{label}.body.html"
        hdr_uri = f"{label}.headers.txt"

        ch = page.get("card_handling") or {}
        if ch.get("pci_dom_skimmer_exposure"):
            ev = ch.get("raw_pan_evidence") or {}
            line = int(ev.get("pan_line") or ev.get("form_line") or 1)
            n_3p = int(ch.get("third_party_scripts_on_dom_count") or 0)
            results.append(
                _result(
                    "CIRRUS-001",
                    "error",
                    f"{n_3p} third-party script(s) execute in the same DOM as raw card fields on '{label}'.",
                    html_uri,
                    line,
                )
            )

        for script in ch.get("pci_script_inventory") or []:
            if not isinstance(script, dict) or not script.get("missing_sri"):
                continue
            host = str(script.get("host") or "unknown")
            path = str(script.get("path") or "/")
            flags = [str(f) for f in (script.get("hosting_flags") or [])]
            suffix = f" [{', '.join(flags)}]" if flags else ""
            results.append(
                _result(
                    "CIRRUS-002",
                    "warning",
                    f"Third-party script 'https://{host}{path}' is loaded without an integrity attribute{suffix}.",
                    html_uri,
                    1,
                )
            )

        hp = page.get("header_posture") or {}
        csp = hp.get("csp_analysis") or {}
        missing_hdrs = [str(h).lower() for h in (hp.get("missing_security_headers") or [])]
        if not csp.get("has_enforced") and csp.get("has_report_only"):
            weak = ", ".join(str(w) for w in (csp.get("report_only_weaknesses") or [])[:3])
            detail = f" (report-only policy also has: {weak})" if weak else ""
            results.append(
                _result(
                    "CIRRUS-003",
                    "warning",
                    f"Only Content-Security-Policy-Report-Only is set on '{label}'; no enforced CSP header is active{detail}.",
                    hdr_uri,
                    1,
                )
            )
        elif "content-security-policy" in missing_hdrs:
            results.append(
                _result(
                    "CIRRUS-003",
                    "warning",
                    f"Response headers for '{label}' do not include an enforced Content-Security-Policy.",
                    hdr_uri,
                    1,
                )
            )
        elif csp.get("enforced_illusion") or csp.get("enforced_weaknesses"):
            weak = ", ".join(str(w) for w in (csp.get("enforced_weaknesses") or [])[:4])
            results.append(
                _result(
                    "CIRRUS-003",
                    "warning",
                    f"Enforced Content-Security-Policy on '{label}' has weaknesses: {weak or 'permissive policy'}.",
                    hdr_uri,
                    1,
                )
            )

        sr = page.get("session_replay") or {}
        if int(sr.get("vendor_count") or 0) > 0 and not sr.get("card_inputs_replay_masked", True):
            vendors = [str(v.get("vendor") or v.get("host") or "replay") for v in (sr.get("vendors") or []) if isinstance(v, dict)]
            missing_attrs = [str(a) for a in (sr.get("missing_mask_attributes") or [])]
            attr_note = f" (missing {', '.join(missing_attrs)})" if missing_attrs else ""
            results.append(
                _result(
                    "CIRRUS-004",
                    "error",
                    f"Session replay ({', '.join(vendors)}) executes alongside card inputs on '{label}' without input masking{attr_note}.",
                    html_uri,
                    1,
                )
            )

        tba = page.get("tag_bundle_audit") or {}
        for f_item in tba.get("findings") or []:
            if not isinstance(f_item, dict):
                continue
            sev = str(f_item.get("severity") or "high").lower()
            level = "error" if sev in ("critical", "high") else "warning"
            summary = str(f_item.get("summary") or f_item.get("kind") or "Tag bundle or cloud-bucket script risk")
            results.append(_result("CIRRUS-005", level, summary, "funnel.har", 1))

        missing_cookie_flags = hp.get("phpsessid_missing_flags") or []
        if hp.get("has_phpsessid") and missing_cookie_flags:
            results.append(
                _result(
                    "CIRRUS-006",
                    "warning",
                    f"Session cookie on '{label}' is missing security flags: {', '.join(str(f) for f in missing_cookie_flags)}.",
                    hdr_uri,
                    1,
                )
            )

        for sm in page.get("exposed_source_maps") or []:
            results.append(
                _result("CIRRUS-006", "warning", f"Publicly accessible JavaScript source map detected: {sm}", html_uri, 1)
            )

        for cf in page.get("confirmed_client_findings") or []:
            if isinstance(cf, dict):
                title = str(cf.get("title") or cf.get("kind") or "Client-side finding")
                line = int(cf.get("line") or 1)
                uri = str(cf.get("file") or html_uri)
                results.append(_result("CIRRUS-006", "warning", title, uri, line))

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Cirrus",
                        "version": __version__,
                        "informationUri": "https://github.com/tigran-martirosian/cirrus",
                        "rules": RULES,
                    }
                },
                "results": results,
            }
        ],
    }
