"""Certificate helpers: hashes, key type and curve, parsed with `cryptography`.

Pure Python on top of `cryptography`, so it also runs in Pyodide.
"""

from __future__ import annotations

import base64
import hashlib
import re
from datetime import datetime, timezone
from typing import Iterator

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import NameOID

PEM_RE = re.compile(
    rb"-----BEGIN CERTIFICATE-----[\sA-Za-z0-9+/=\\n]+?-----END CERTIFICATE-----"
)

P256 = "secp256r1"


def iter_pem_certs(data: bytes | str) -> Iterator[x509.Certificate]:
    """Yield every certificate found in PEM text (tolerates quotes, CRLF, literal \\n)."""
    if isinstance(data, str):
        data = data.encode("utf-8", "replace")
    for m in PEM_RE.finditer(data):
        block = m.group(0).replace(b"\\n", b"\n")
        body = block[len(b"-----BEGIN CERTIFICATE-----") : -len(b"-----END CERTIFICATE-----")]
        der = base64.b64decode(re.sub(rb"[^A-Za-z0-9+/=]", b"", body))
        yield x509.load_der_x509_certificate(der)


def load_any_certs(data: bytes) -> list[x509.Certificate]:
    """Parse PEM (one or many) or a single DER certificate. Returns [] if neither."""
    certs: list[x509.Certificate] = []
    if b"-----BEGIN CERTIFICATE-----" in data:
        for c in _safe_iter(data):
            certs.append(c)
        return certs
    try:
        return [x509.load_der_x509_certificate(data)]
    except Exception:
        return []


def _safe_iter(data: bytes) -> Iterator[x509.Certificate]:
    it = iter_pem_certs(data)
    while True:
        try:
            yield next(it)
        except StopIteration:
            return
        except Exception:
            continue


def spki_der(cert: x509.Certificate) -> bytes:
    return cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def spki_sha256_b64(cert: x509.Certificate) -> str:
    return base64.b64encode(hashlib.sha256(spki_der(cert)).digest()).decode()


def cert_sha256_hex(cert: x509.Certificate) -> str:
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def key_info(cert: x509.Certificate) -> tuple[str, str | None, int | None]:
    """Return (key_type, curve, key_size)."""
    try:
        pk = cert.public_key()
    except Exception:
        return ("unknown", None, None)
    if isinstance(pk, ec.EllipticCurvePublicKey):
        return ("EC", pk.curve.name, pk.curve.key_size)
    if isinstance(pk, rsa.RSAPublicKey):
        return ("RSA", None, pk.key_size)
    if isinstance(pk, ed25519.Ed25519PublicKey):
        return ("Ed25519", None, 256)
    if isinstance(pk, ed448.Ed448PublicKey):
        return ("Ed448", None, 456)
    if isinstance(pk, dsa.DSAPublicKey):
        return ("DSA", None, pk.key_size)
    return (type(pk).__name__, None, None)


def _name_attr(name: x509.Name, oid) -> str | None:
    try:
        vals = name.get_attributes_for_oid(oid)
    except Exception:
        return None
    return str(vals[0].value) if vals else None


def _rfc4514(name: x509.Name) -> str:
    try:
        return name.rfc4514_string()
    except Exception:
        return ""


def _utc(dt_attr_new: str, dt_attr_old: str, cert: x509.Certificate) -> datetime:
    dt = getattr(cert, dt_attr_new, None)
    if dt is None:
        dt = getattr(cert, dt_attr_old).replace(tzinfo=timezone.utc)
    return dt


def not_after(cert: x509.Certificate) -> datetime:
    return _utc("not_valid_after_utc", "not_valid_after", cert)


def not_before(cert: x509.Certificate) -> datetime:
    return _utc("not_valid_before_utc", "not_valid_before", cert)


def is_ca(cert: x509.Certificate) -> bool | None:
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        return bool(bc.ca)
    except x509.ExtensionNotFound:
        return None
    except Exception:
        return None


def describe(cert: x509.Certificate) -> dict:
    """Everything the index and scanners need about one certificate."""
    kt, curve, size = key_info(cert)
    subj, iss = cert.subject, cert.issuer
    return {
        "cert_sha256_hex": cert_sha256_hex(cert),
        "spki_sha256_b64": spki_sha256_b64(cert),
        "key_type": kt,
        "curve": curve,
        "key_size": size,
        "subject_cn": _name_attr(subj, NameOID.COMMON_NAME),
        "subject_o": _name_attr(subj, NameOID.ORGANIZATION_NAME),
        "subject": _rfc4514(subj),
        "issuer_cn": _name_attr(iss, NameOID.COMMON_NAME),
        "issuer": _rfc4514(iss),
        "self_signed": subj == iss,
        "is_ca": is_ca(cert),
        "not_before": not_before(cert).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "not_after": not_after(cert).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
