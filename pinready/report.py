"""Render a Report as plain text, JSON, SARIF, or a share summary."""

from __future__ import annotations

import json

from . import HELP_FOOTER, __version__
from .engine import CRITICAL, HIGH, INFO, Report

SARIF_NAME = "pinready (NG Development)"
SARIF_URI = "https://pinready.ngdev.org"
SEV_LABEL = {CRITICAL: "CRITICAL", HIGH: "HIGH", INFO: "INFO"}


class _Refs:
    """Numbered source footnotes, so every date in the text links to its source."""

    def __init__(self):
        self.items: list[dict] = []

    def mark(self, refs: list[dict]) -> str:
        nums = []
        for r in refs:
            key = (r["key"])
            for i, it in enumerate(self.items):
                if it["key"] == key:
                    nums.append(i + 1)
                    break
            else:
                self.items.append(r)
                nums.append(len(self.items))
        return (" " + "".join(f"[{n}]" for n in sorted(set(nums)))) if nums else ""

    def lines(self) -> list[str]:
        out = []
        for i, r in enumerate(self.items, 1):
            url = r["url"] or "source pending"
            out.append(f"  [{i}] {r['label']}: {r['what']} — {url}")
        return out


KIND_LABEL = {"domain": "Website", "repo": "Repository", "dir": "Folder", "apk": "App", "aab": "App",
              "ipa": "App", "xml": "Config file", "pem": "Certificate file"}


def render_text(r: Report, verbose: bool = False) -> str:
    refs = _Refs()
    L: list[str] = []
    label = r.target + (f" ({r.app_id} {r.app_version or ''})".rstrip() if r.app_id else "")
    kind = KIND_LABEL.get(r.input_type)
    if kind:
        label = f"{kind}: {label}"
    L.append(f"\n{label}")
    dated = any(ref["label"].split(",")[0] in r.headline for ref in r.headline_refs)
    L.append(f"{r.icon} {r.headline}{refs.mark(r.headline_refs) if dated else ''}")
    if r.fix:
        L.append(f"   Fix: {r.fix}")
    if r.also:
        L.append(f"   ⚠️ {r.also} Check your app: pinready your-app.apk (or .aab / .ipa)")
    shown = [f for f in r.findings if verbose or f.severity != INFO or r.verdict == "pass"]
    if shown:
        L.append("\nDetails:")
    for f in shown:
        L.append(f"  [{SEV_LABEL[f.severity]}] {f.title}{refs.mark(f.refs)}")
        L.append(f"      {f.detail}")
        if f.severity != INFO:
            L.append(f"      Fix: {f.fix}")
        for c in f.cas[:5]:
            bits = [c.get("name") or "?"]
            if c.get("owner"):
                bits.append(c["owner"])
            if c.get("status") and c["status"] != "active":
                bits.append(c["status"])
            L.append(f"      CA: {' — '.join(bits)}  (SPKI sha256 {c.get('spki_sha256_b64')})")
        if f.location and (verbose or f.severity != INFO):
            L.append(f"      Where: {f.location}")
    if r.live_checks:
        L.append("\nServers checked live:")
        for lc in r.live_checks:
            if lc["ok"]:
                p = ", ".join(lc["p256_ca_in_chain"]) or "none"
                L.append(f"  {lc['host']}: {lc['chain']}  (P-256 CA in chain: {p}"
                         f"{', Cloudflare' if lc['cloudflare'] else ''})")
            else:
                L.append(f"  {lc['host']}: could not connect ({lc['error']})")
    for n in r.notes:
        L.append(f"Note: {n}")
    for e in r.errors:
        L.append(f"Error: {e}")
    if r.limits:
        L.append("\nLimits:")
        L.extend(f"  - {x}" for x in dict.fromkeys(r.limits))
    if refs.items:
        L.append("\nSources:")
        L.extend(refs.lines())
    return "\n".join(L)


def render_json(reports: list[Report]) -> str:
    return json.dumps({"tool": SARIF_NAME, "version": __version__,
                       "results": [r.to_dict() for r in reports]}, indent=2, ensure_ascii=False)


def render_sarif(reports: list[Report]) -> str:
    rules: dict[str, dict] = {}
    results = []
    level = {CRITICAL: "error", HIGH: "warning", INFO: "note"}
    for r in reports:
        for f in r.findings:
            if f.code not in rules:
                rules[f.code] = {
                    "id": f.code,
                    "shortDescription": {"text": f.title},
                    "help": {"text": f.fix},
                    "helpUri": SARIF_URI,
                    "properties": {"security-severity": {CRITICAL: "9.0", HIGH: "7.0", INFO: "1.0"}[f.severity]},
                }
            loc = f.location or r.target
            uri = loc.split(",")[0].strip()
            msg = f"{f.title} {f.detail} Fix: {f.fix}"
            srcs = [x["url"] for x in f.refs if x.get("url")]
            if srcs:
                msg += " Sources: " + " ".join(dict.fromkeys(srcs))
            results.append({
                "ruleId": f.code,
                "level": level[f.severity],
                "message": {"text": msg},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
                "properties": {"target": r.target, "domains": f.domains, "pins": f.pins},
            })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": SARIF_NAME, "informationUri": SARIF_URI,
                                "version": __version__, "rules": list(rules.values())}},
            "results": results,
        }],
    }, indent=2, ensure_ascii=False)


SHAREABLE_TYPES = ("domain", "apk", "aab", "ipa", "xml")


def can_share(r: Report) -> bool:
    return r.input_type in SHAREABLE_TYPES and r.verdict in ("pass", "warn", "fail")


def share_payload(r: Report, source: str = "cli_share", opted_in: bool = True) -> dict:
    """Result summary sent to the pinready API. Never includes file contents or
    file names: apps are identified only by package id, and only when opted in."""
    if not can_share(r):
        raise ValueError(f"{r.input_type} results with verdict {r.verdict} are not shared")
    input_type = r.input_type
    verdict = r.verdict
    if input_type == "domain":
        target = r.target
    else:
        target = r.app_id if opted_in else None
    return {
        "source": source,
        "input_type": input_type,
        "target": target,
        "app_version": r.app_version if opted_in and input_type != "domain" else None,
        "verdict": verdict,
        "critical_count": r.critical_count,
        "high_count": r.high_count,
        "ca_names": r.ca_names[:20],
        "opted_in": opted_in,
        "tool_version": __version__,
    }


FOOTER = HELP_FOOTER
