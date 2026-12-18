"""Dates shown to users, each with the source it comes from.

Every date that appears in output must come from here, with its link.
URLs below were opened and checked against the claim on 2026-12-18.
A source whose url is None has not been verified yet: output shows the
date without a link and marks it "source pending". Never guess a URL.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Source:
    key: str
    date: str          # ISO date
    label: str         # human date, e.g. "March 15, 2027"
    what: str
    url: str | None


SOURCES: dict[str, Source] = {s.key: s for s in (
    Source("cloudflare", "2027-01-15", "January 15, 2027",
           "Cloudflare finishes reissuing managed certificates: CA chain and leaf key move from P-256 to P-384",
           "https://blog.cloudflare.com/pq-your-domain/"),
    Source("apple_policy", "2027-01-15", "January 15, 2027",
           "Apple Root Program 2.1: CAs may no longer sign subscriber certificates with P-256 CA keys",
           "https://github.com/apple/apple-root-program/blob/main/policy.md#171-ecdsa-p-256-keys-in-ca-certificates"),
    Source("windows_roots", "2027-02-23", "February 23, 2027",
           "Windows removes trust in ECDSA P-256 root certificates",
           None),  # TODO: no official Microsoft announcement found yet. Cloudflare's post
                   # (https://blog.cloudflare.com/pq-your-domain/) cites this date, but describes it as
                   # "P-256 CA certificates", not roots only. Add the Microsoft URL once found.
    Source("chrome", "2027-03-15", "March 15, 2027",
           "Chrome 164+ rejects chains containing a P-256 CA key",
           "https://blog.google/security/keeping-https-connections-safe-in-chrome/"),
    Source("edge", "2027-03-15", "March 15, 2027",
           "Microsoft Edge and WebView2 reject chains containing a P-256 CA key",
           "https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/"),
    Source("firefox", "2027-03-15", "March 15, 2027",
           "Firefox rejects chains containing a P-256 CA key",
           "https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/Hz2eddjL68c"),
    Source("apple_trust", "2027-03-15", "March 15, 2027",
           "Apple platforms reject chains containing a P-256 CA key, for all trust purposes",
           "https://github.com/apple/apple-root-program/blob/main/policy.md#171-ecdsa-p-256-keys-in-ca-certificates"),
)}

BROWSER_KEYS = ("chrome", "edge", "firefox", "apple_trust")


def refs(*keys: str) -> list[dict]:
    return [{"key": k, "date": SOURCES[k].date, "label": SOURCES[k].label,
             "what": SOURCES[k].what, "url": SOURCES[k].url} for k in keys]
