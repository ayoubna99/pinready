"""Test helpers: fixture certs, a fixture CA index, and encoders for binary XML."""

from __future__ import annotations

import io
import struct
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from pinready.certinfo import describe
from pinready.index import CAIndex
from pinready.index.ccadb import Table, build_index
from pinready.model import LiveChain

FIX = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 12, 18, tzinfo=timezone.utc)


def cert(name: str) -> x509.Certificate:
    return x509.load_pem_x509_certificate((FIX / f"{name}.pem").read_bytes())


def info(name: str) -> dict:
    return describe(cert(name))


def spki(name: str) -> str:
    return info(name)["spki_sha256_b64"]


CA_FIXTURES = {
    # name: (record type, parent, revocation)
    "root_p384": ("Root Certificate", None, "Not Revoked"),
    "root_p256": ("Root Certificate", None, "Not Revoked"),
    "int_p256": ("Intermediate Certificate", "root_p384", "Not Revoked"),
    "int_p384": ("Intermediate Certificate", "root_p384", "Not Revoked"),
    "expired_ca_p384": ("Root Certificate", None, "Not Revoked"),
}


def fixture_index() -> CAIndex:
    fp = lambda n: cert(n).fingerprint(hashes.SHA256()).hex().upper()  # noqa: E731
    rec_h = ["CA Owner", "Certificate Name", "Certificate Record Type", "Chrome Status", "Revocation Status",
             "SHA-256 Fingerprint", "Parent SHA-256 Fingerprint", "Valid To (GMT)", "Derived Trust Bits"]
    rows, pems = [], []
    for n, (rt, parent, rev) in CA_FIXTURES.items():
        rows.append(dict(zip(rec_h, ["NG Development Test", info(n)["subject_cn"], rt, "Trusted", rev, fp(n),
                                     fp(parent) if parent else "", "", "Server Authentication"])))
        pems.append({"SHA-256 Fingerprint": fp(n),
                     "X.509 Certificate (PEM)": cert(n).public_bytes(serialization.Encoding.PEM).decode()})
    records = Table("records", rec_h, rows)
    pem_t = Table("pems", ["SHA-256 Fingerprint", "X.509 Certificate (PEM)"], pems)
    return CAIndex(build_index(records, pem_t, None, now=NOW), origin="fixture")


def live_chain(host: str, leaf: str, *cas: str, cloudflare: bool = False) -> LiveChain:
    lc = LiveChain(host=host, ok=True, verified=True, cloudflare=cloudflare, leaf=info(leaf))
    for c in cas:
        d = info(c)
        d["in_verified_path"] = True
        d["served"] = True
        lc.cas.append(d)
    return lc


# ------------------------------------------------------------ NSC documents

def nsc_xml(domain: str, pins: list[str], expiration: str | None = None) -> str:
    exp = f' expiration="{expiration}"' if expiration else ""
    body = "".join(f'<pin digest="SHA-256">{p}</pin>' for p in pins)
    return (f'<?xml version="1.0" encoding="utf-8"?><network-security-config><domain-config>'
            f'<domain includeSubdomains="true">{domain}</domain><pin-set{exp}>{body}</pin-set>'
            f'</domain-config></network-security-config>')


# ------------------------------------------------------- AXML encoder (APK)

class _Strings:
    def __init__(self):
        self.items: list[str] = []

    def idx(self, s: str) -> int:
        if s not in self.items:
            self.items.append(s)
        return self.items.index(s)


def _pool(strings: list[str], utf8: bool) -> bytes:
    data = b""
    offsets = []
    for s in strings:
        offsets.append(len(data))
        if utf8:
            b = s.encode()
            data += bytes([len(s), len(b)]) + b + b"\x00"
        else:
            data += struct.pack("<H", len(s)) + s.encode("utf-16-le") + b"\x00\x00"
    while len(data) % 4:
        data += b"\x00"
    hsize = 28
    strings_start = hsize + 4 * len(strings)
    body = struct.pack(f"<{len(strings)}I", *offsets) + data
    return struct.pack("<HHIIIIII", 0x0001, hsize, hsize + len(body), len(strings), 0,
                       0x100 if utf8 else 0, strings_start, 0) + body


def axml(elements, utf8: bool = True) -> bytes:
    """elements: nested tuples (tag, {attr: value}, [children], text)."""
    st = _Strings()
    chunks: list[bytes] = []
    NO = 0xFFFFFFFF

    def emit(el):
        tag, attrs, children, text = el
        attr_bytes = b"".join(
            struct.pack("<IIIHBBI", NO, st.idx(k), st.idx(v), 8, 0, 0x03, st.idx(v)) for k, v in attrs.items())
        ext = struct.pack("<IIHHHHHH", NO, st.idx(tag), 20, 20, len(attrs), 0, 0, 0) + attr_bytes
        chunks.append(struct.pack("<HHIII", 0x0102, 16, 16 + len(ext), 1, NO) + ext)
        if text:
            ext = struct.pack("<IHBBI", st.idx(text), 8, 0, 0, 0)
            chunks.append(struct.pack("<HHIII", 0x0104, 16, 16 + len(ext), 1, NO) + ext)
        for c in children:
            emit(c)
        ext = struct.pack("<II", NO, st.idx(tag))
        chunks.append(struct.pack("<HHIII", 0x0103, 16, 16 + len(ext), 1, NO) + ext)

    emit(elements)
    body = _pool(st.items, utf8) + b"".join(chunks)
    return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body


def nsc_tree(domain: str, pins: list[str]):
    return ("network-security-config", {}, [
        ("domain-config", {}, [
            ("domain", {"includeSubdomains": "true"}, [], domain),
            ("pin-set", {}, [("pin", {"digest": "SHA-256"}, [], p) for p in pins], ""),
        ], ""),
    ], "")


def manifest_tree(package="com.ngdev.test", version="1.2.3"):
    return ("manifest", {"package": package, "versionName": version}, [
        ("application", {"networkSecurityConfig": "@0x7f150000"}, [], ""),
    ], "")


# --------------------------------------------------- protobuf encoder (AAB)

def _vint(n: int) -> bytes:
    out = b""
    while True:
        b = n & 0x7F
        n >>= 7
        out += bytes([b | (0x80 if n else 0)])
        if not n:
            return out


def _ld(fn: int, payload: bytes) -> bytes:
    return _vint(fn << 3 | 2) + _vint(len(payload)) + payload


def proto_xml(el) -> bytes:
    tag, attrs, children, text = el
    e = _ld(3, tag.encode())
    for k, v in attrs.items():
        e += _ld(4, _ld(2, k.encode()) + _ld(3, v.encode()))
    if text:
        e += _ld(5, _ld(2, text.encode()))
    for c in children:
        e += _ld(5, proto_xml(c))
    return _ld(1, e)


# -------------------------------------------------------------- archives

def make_zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for n, d in files.items():
            z.writestr(n, d)
    return buf.getvalue()
