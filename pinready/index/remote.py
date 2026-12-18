"""Fetch the signed CA index from ngdev.org, verify it, fall back to the bundled copy.

Signature format (produced by the signing script in the private API repo):
  index.json.sig = base64( Ed25519_sign(private_key, raw bytes of index.json) )

The index is only used if the signature verifies against one of the public
keys embedded below. Otherwise pinready uses its bundled copy and says how
old that copy is.
"""

from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .store import CAIndex, load_index

INDEX_URL = "https://pinready.ngdev.org/index.json"
SIG_URL = INDEX_URL + ".sig"

# Raw 32-byte Ed25519 public keys, base64. More than one allows key rotation.
# TODO(ngdev): add the public key that matches PINREADY_INDEX_SIGNING_KEY in the
# private pinready-api repo before the first signed index is published. Until
# then pinready always uses its bundled index.
INDEX_PUBLIC_KEYS: tuple[str, ...] = ()

STALE_DAYS = 30
MAX_INDEX_BYTES = 64 * 1024 * 1024


@dataclass
class IndexChoice:
    index: CAIndex
    notes: list[str]


def verify(blob: bytes, sig_b64: bytes | str, public_keys: tuple[str, ...] = INDEX_PUBLIC_KEYS) -> bool:
    try:
        sig = base64.b64decode(sig_b64.strip() if isinstance(sig_b64, (bytes, str)) else sig_b64, validate=True)
    except Exception:
        return False
    for pk in public_keys:
        try:
            Ed25519PublicKey.from_public_bytes(base64.b64decode(pk)).verify(sig, blob)
            return True
        except (InvalidSignature, ValueError):
            continue
    return False


def _cache_dir() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    return Path(base) / "pinready"


def _get(url: str, limit: int, timeout: float) -> bytes:
    import urllib.request

    req = urllib.request.Request(url, headers={"User-Agent": "pinready"})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (fixed https URL)
        data = r.read(limit + 1)
    if len(data) > limit:
        raise ValueError("response too large")
    return data


def choose_index(path: str | None = None, offline: bool = False, timeout: float = 10.0,
                 public_keys: tuple[str, ...] = INDEX_PUBLIC_KEYS) -> IndexChoice:
    """Pick the CA index to use: explicit path > fresh signed download > signed
    cache > bundled copy. Never uses an unsigned download."""
    notes: list[str] = []
    if path:
        idx = load_index(path)
        notes.append(f"Using CA index from {path} (not signature-checked), built {idx.generated_at[:10]}.")
        return IndexChoice(idx, notes)

    if public_keys and not offline:
        cache = _cache_dir()
        try:
            blob = _get(INDEX_URL, MAX_INDEX_BYTES, timeout)
            sig = _get(SIG_URL, 1024, timeout)
            if verify(blob, sig, public_keys):
                try:
                    cache.mkdir(parents=True, exist_ok=True)
                    (cache / "index.json").write_bytes(blob)
                    (cache / "index.json.sig").write_bytes(sig)
                except OSError:
                    pass
                return IndexChoice(CAIndex(json.loads(blob), origin=INDEX_URL), notes)
            notes.append("Downloaded CA index failed its signature check and was ignored.")
        except Exception as e:  # network errors, timeouts
            notes.append(f"Could not download the latest CA index ({type(e).__name__}).")
        try:
            blob = (cache / "index.json").read_bytes()
            sig = (cache / "index.json.sig").read_bytes()
            if verify(blob, sig, public_keys):
                idx = CAIndex(json.loads(blob), origin="cache")
                notes.append(f"Using cached signed CA index from {idx.generated_at[:10]}.")
                return IndexChoice(idx, notes)
        except OSError:
            pass

    idx = load_index()
    age = idx.age_days()
    if age is not None and (age > STALE_DAYS or notes):
        notes.append(f"Using the CA index bundled with pinready, built {idx.generated_at[:10]} ({age} days old).")
    return IndexChoice(idx, notes)
