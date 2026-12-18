"""network_security_config → pin sets and trust anchors."""

from __future__ import annotations

from ..model import Pin, PinSet
from .xmltree import Node


def is_nsc(root: Node) -> bool:
    return root.tag == "network-security-config"


def parse_nsc(root: Node, location: str) -> tuple[list[PinSet], list[str], list[str]]:
    """Return (pin_sets, trust_anchor_srcs, all_domains).

    Pins are BARE base64 SHA-256 digests of the SPKI (no "sha256/" prefix).
    Nested domain-configs inherit their parent's pin-set when they have none.
    """
    pin_sets: list[PinSet] = []
    anchors: list[str] = []
    all_domains: list[str] = []

    # Trust anchors in base-config / domain-config (debug-overrides only apply to debug builds).
    for section in root.children:
        if section.tag == "debug-overrides":
            continue
        for ta in section.iter("certificates"):
            src = ta.attr("src")
            if src and src not in ("system", "user"):
                anchors.append(src)

    def walk(dc: Node, inherited: PinSet | None) -> None:
        domains = [d.text.strip().lower() for d in dc.find_all("domain") if d.text.strip()]
        include_sub = any((d.attr("includeSubdomains") or "").lower() == "true" for d in dc.find_all("domain"))
        all_domains.extend(domains)
        own = None
        for ps in dc.find_all("pin-set"):
            pins = []
            for p in ps.find_all("pin"):
                algo = (p.attr("digest") or "SHA-256").upper().replace("_", "-")
                if algo != "SHA-256" or not p.text:
                    continue
                pin = Pin(value=p.text.strip().removeprefix("sha256/"), kind="spki")
                pin.add_location(location)
                pins.append(pin)
            own = PinSet(domains=domains, pins=pins, source="nsc", location=location,
                         expiration=ps.attr("expiration"), include_subdomains=include_sub)
        effective = own or (PinSet(domains=domains, pins=inherited.pins, source="nsc", location=location,
                                   expiration=inherited.expiration, include_subdomains=include_sub)
                            if inherited and domains else None)
        if effective and effective.pins:
            pin_sets.append(effective)
        for child in dc.find_all("domain-config"):
            walk(child, effective or inherited)

    for dc in root.find_all("domain-config"):
        walk(dc, None)
    return pin_sets, anchors, sorted(set(all_domains))
