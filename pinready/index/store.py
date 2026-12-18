"""Load the CA index and look CAs up by SPKI hash or certificate hash."""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_INDEX = Path(__file__).resolve().parents[1] / "data" / "index.json"

_STATUS_RANK = {"active": 0, "expired": 1, "revoked": 2}


@dataclass(frozen=True)
class KeyMatch:
    """A CA key (SPKI) as seen across every CCADB certificate that carries it.

    A key is only "dead" when every certificate with that key is expired or
    revoked: a re-issued or cross-signed certificate keeps the key alive.
    """

    spki_sha256_b64: str
    name: str
    owner: str | None
    ca_type: str
    curve: str | None
    key_type: str | None
    status: str            # best status across certs: active | expired | revoked
    is_p256: bool
    cert_count: int
    cert_sha256_hex: tuple[str, ...]

    @property
    def dead(self) -> bool:
        return self.status != "active"

    def to_dict(self) -> dict:
        return {
            "spki_sha256_b64": self.spki_sha256_b64,
            "name": self.name,
            "owner": self.owner,
            "ca_type": self.ca_type,
            "curve": self.curve,
            "key_type": self.key_type,
            "status": self.status,
            "is_p256_ca": self.is_p256,
            "certs": list(self.cert_sha256_hex),
        }


class CAIndex:
    def __init__(self, data: dict, origin: str = "bundled"):
        if data.get("format") != "pinready-index":
            raise ValueError("not a pinready index")
        self.data = data
        self.origin = origin
        self.cas: list[dict] = data["cas"]
        self._spki: dict[str, list[int]] = data["by_spki_sha256_b64"]
        self._cert: dict[str, int] = data["by_cert_sha256_hex"]
        # Some apps pin the certificate hash in base64 instead of hex.
        self._cert_b64 = {base64.b64encode(bytes.fromhex(h)).decode(): i for h, i in self._cert.items()}

    @property
    def generated_at(self) -> str:
        return self.data.get("generated_at", "")

    def age_days(self, now: datetime | None = None) -> int | None:
        try:
            gen = datetime.strptime(self.generated_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except ValueError:
            return None
        return ((now or datetime.now(timezone.utc)) - gen).days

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

    def key(self, spki_b64: str) -> KeyMatch | None:
        """Aggregate view of a CA key, or None if the key is not a known CA."""
        entries = self.by_spki(spki_b64)
        if not entries:
            return None
        return _aggregate(spki_b64.removeprefix("sha256/"), entries)

    def key_for_cert(self, cert_entry: dict) -> KeyMatch:
        spki = cert_entry.get("spki_sha256_b64")
        if spki:
            km = self.key(spki)
            if km:
                return km
        return _aggregate(spki or "", [cert_entry])


def _aggregate(spki: str, entries: list[dict]) -> KeyMatch:
    lead = sorted(entries, key=lambda e: (_STATUS_RANK.get(e["status"], 9), e["ca_type"] != "root"))[0]
    return KeyMatch(
        spki_sha256_b64=spki,
        name=lead.get("subject_cn") or "unknown CA",
        owner=lead.get("ca_owner"),
        ca_type=lead.get("ca_type") or "intermediate",
        curve=lead.get("curve"),
        key_type=lead.get("key_type"),
        status=lead["status"],
        is_p256=any(e.get("is_p256_ca") for e in entries),
        cert_count=len(entries),
        cert_sha256_hex=tuple(e["cert_sha256_hex"] for e in entries),
    )


def load_index(path: str | Path | None = None) -> CAIndex:
    p = Path(path) if path else DEFAULT_INDEX
    with open(p, "rb") as f:
        return CAIndex(json.load(f), origin="bundled" if path is None else str(p))
