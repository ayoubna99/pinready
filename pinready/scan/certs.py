"""Bundled certificate detection."""

from __future__ import annotations

from ..certinfo import describe, load_any_certs
from ..model import BundledCert

CERT_EXT = (".pem", ".crt", ".cer", ".der", ".cert", ".p7b")
MAX_CERT_FILE = 1024 * 1024


def certs_from_bytes(data: bytes, location: str) -> list[BundledCert]:
    if len(data) > MAX_CERT_FILE:
        return []
    out = []
    for c in load_any_certs(data):
        try:
            out.append(BundledCert(location=location, info=describe(c)))
        except Exception:
            continue
    return out
