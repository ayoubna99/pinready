"""Find certificate pins in raw bytes (dex, native libraries, JS bundles, binaries).

Forms recognised:
  * "sha256/<base64>"  (OkHttp, many HTTP clients)  — always reported as a pin
  * bare 44-char base64 (network_security_config style, TrustKit, Flutter code)
    — reported only when it matches a known CA key or CA certificate, since
    random base64 strings are common in binaries
  * SHA-256 certificate fingerprints in hex (with or without colons)
    — reported only when they match a known CA certificate
Both ASCII/UTF-8 and UTF-16LE encodings are searched.
"""

from __future__ import annotations

import re

from ..index import CAIndex
from ..model import Pin

SHA256_PREFIXED = re.compile(rb"sha256/([A-Za-z0-9+/]{43}=)")
SHA256_PREFIXED_U16 = re.compile(rb"s\x00h\x00a\x002\x005\x006\x00/\x00((?:[A-Za-z0-9+/]\x00){43}=\x00)")
BARE_B64 = re.compile(rb"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{43}=)(?![A-Za-z0-9+/=])")
BARE_B64_U16 = re.compile(rb"(?<![A-Za-z0-9+/]\x00)((?:[A-Za-z0-9+/]\x00){43}=\x00)")
HEX_COLON = re.compile(rb"(?<![0-9A-Fa-f:])((?:[0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2})(?![0-9A-Fa-f:])")
HEX_PLAIN = re.compile(rb"(?<![0-9A-Fa-f])([0-9A-Fa-f]{64})(?![0-9A-Fa-f])")
SHA1_PREFIXED = re.compile(rb"sha1/[A-Za-z0-9+/]{27}=")


class PinCollector:
    """Accumulates pins found across many files, de-duplicated by value."""

    def __init__(self, index: CAIndex):
        self.index = index
        self.pins: dict[tuple[str, str], Pin] = {}
        self.sha1_pins = 0

    def _add(self, value: str, kind: str, loc: str) -> None:
        key = (kind, value)
        pin = self.pins.get(key)
        if pin is None:
            pin = self.pins[key] = Pin(value=value, kind=kind)
        pin.add_location(loc)

    def scan(self, data: bytes, loc: str) -> None:
        prefixed: set[str] = set()
        for m in SHA256_PREFIXED.finditer(data):
            v = m.group(1).decode()
            prefixed.add(v)
            self._add(v, "spki", loc)
        for m in SHA256_PREFIXED_U16.finditer(data):
            v = m.group(1).decode("utf-16-le")
            prefixed.add(v)
            self._add(v, "spki", loc)
        for rx, enc in ((BARE_B64, "ascii"), (BARE_B64_U16, "utf-16-le")):
            for m in rx.finditer(data):
                v = m.group(1).decode(enc)
                if v in prefixed:
                    continue
                if self.index.by_spki(v):
                    self._add(v, "spki", loc)
                elif self.index.by_cert_b64(v):
                    self._add(v, "cert_b64", loc)
        for rx in (HEX_COLON, HEX_PLAIN):
            for m in rx.finditer(data):
                v = re.sub(r"[^0-9a-f]", "", m.group(1).decode().lower())
                if self.index.by_cert_hex(v):
                    self._add(v, "cert_hex", loc)
        self.sha1_pins += len(SHA1_PREFIXED.findall(data))

    def merge(self, other: "PinCollector") -> None:
        for (kind, value), pin in other.pins.items():
            for loc in pin.locations:
                self._add(value, kind, loc)
        self.sha1_pins += other.sha1_pins

    def result(self) -> list[Pin]:
        return list(self.pins.values())
