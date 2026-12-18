"""Load data/index.json and look CAs up by SPKI hash or certificate hash."""

from __future__ import annotations

import base64
import json
import re
from pathlib import Path

DEFAULT_INDEX = Path(__file__).resolve().parents[2] / "data" / "index.json"


class CAIndex:
    def __init__(self, data: dict):
        if data.get("format") != "pinready-index":
            raise ValueError("not a pinready index")
        self.data = data
        self.cas: list[dict] = data["cas"]
        self._spki: dict[str, list[int]] = data["by_spki_sha256_b64"]
        self._cert: dict[str, int] = data["by_cert_sha256_hex"]
        # Some apps pin the certificate hash in base64 instead of hex.
        self._cert_b64 = {base64.b64encode(bytes.fromhex(h)).decode(): i for h, i in self._cert.items()}

    @property
    def generated_at(self) -> str:
        return self.data.get("generated_at", "")

    def by_spki(self, b64: str) -> list[dict]:
        b64 = b64.removeprefix("sha256/")
        return [self.cas[i] for i in self._spki.get(b64, [])]

    def by_cert_hex(self, h: str) -> dict | None:
        h = re.sub(r"[^0-9a-fA-F]", "", h).lower()
        i = self._cert.get(h)
        return self.cas[i] if i is not None else None

    def by_cert_b64(self, b64: str) -> dict | None:
        i = self._cert_b64.get(b64)
        return self.cas[i] if i is not None else None


def load_index(path: str | Path | None = None) -> CAIndex:
    with open(path or DEFAULT_INDEX, "rb") as f:
        return CAIndex(json.load(f))
