"""Plain data produced by the scanners and consumed by the evaluator."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Pin:
    value: str                    # base64 SHA-256 (SPKI), or hex cert SHA-256 when kind == "cert_hex"
    kind: str = "spki"            # spki | cert_hex | cert_b64
    locations: list[str] = field(default_factory=list)

    def add_location(self, loc: str) -> None:
        if loc not in self.locations and len(self.locations) < 20:
            self.locations.append(loc)


@dataclass
class PinSet:
    """Pins that apply together. Domains are known for declarative configs
    (network_security_config, NSPinnedDomains, TrustKit); for pins found as
    strings in code the domains are unknown and the set covers the whole app."""

    domains: list[str]
    pins: list[Pin]
    source: str                   # nsc | ios_ats | trustkit | code | file
    location: str
    expiration: str | None = None   # NSC pin-set expiration attribute
    include_subdomains: bool = False


@dataclass
class BundledCert:
    location: str
    info: dict                    # pinready.certinfo.describe()
    trust_anchor: bool = False    # referenced from a trust-anchors config


@dataclass
class LiveChain:
    host: str
    ok: bool
    error: str | None = None
    leaf: dict | None = None
    cas: list[dict] = field(default_factory=list)       # describe() of each CA cert, leaf excluded
    verified: bool = False
    cloudflare: bool = False
    notes: list[str] = field(default_factory=list)


@dataclass
class ScanInput:
    input_type: str               # domain | apk | aab | ipa | xml | pem | dir
    target: str
    app_id: str | None = None
    app_version: str | None = None
    pin_sets: list[PinSet] = field(default_factory=list)
    bundled_certs: list[BundledCert] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)      # hosts the app talks to (from pin configs)
    custom_trust_anchors: bool = False
    chain: LiveChain | None = None
    alt_chain: LiveChain | None = None  # the www / no-www counterpart of a website
    limits: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def live_chain_from_dict(d: dict) -> LiveChain:
    """Rebuild a LiveChain from its JSON form (as returned by the pinready API)."""
    return LiveChain(host=str(d.get("host", "")), ok=bool(d.get("ok")), error=d.get("error"),
                     leaf=d.get("leaf"), cas=list(d.get("cas") or []), verified=bool(d.get("verified")),
                     cloudflare=bool(d.get("cloudflare")), notes=list(d.get("notes") or []))
