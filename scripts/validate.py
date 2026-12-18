#!/usr/bin/env python3
"""Phase 0 validation: how often do real targets touch a P-256 CA?

    python scripts/validate.py --domains domains.txt --apks apks/ [--json-out results.json]

domains.txt : one host (or URL) per line, '#' comments allowed.
apks/       : .apk / .aab / .xapk / .apks files.

Domain check: live TLS chain (served chain, plus the chain your local trust
store verifies). Needs a direct connection to port 443: behind a TLS-inspecting
proxy you would see the proxy's chain, not the site's.

App check: pin strings (sha256/<b64>, bare base64, hex fingerprints) in dex,
native libs, React Native bundles and XML resources, plus bundled certificates,
matched against data/index.json. Obfuscated or encrypted strings can hide pins.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import socket
import ssl
import subprocess
import sys
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cryptography import x509  # noqa: E402

from pinready import BANNER, HELP_FOOTER  # noqa: E402
from pinready.certinfo import P256, describe, load_any_certs  # noqa: E402
from pinready.index import CAIndex, load_index  # noqa: E402

# ---- zip safety limits
MAX_UNCOMPRESSED = 500 * 1024 * 1024
MAX_ENTRIES = 50_000
MAX_ENTRY = 200 * 1024 * 1024
MAX_RATIO = 200

SHA256_PREFIXED = re.compile(rb"sha256/([A-Za-z0-9+/]{43}=)")
BARE_B64 = re.compile(rb"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{43}=)(?![A-Za-z0-9+/=])")
BARE_B64_U16 = re.compile(rb"((?:[A-Za-z0-9+/]\x00){43}=\x00)")
HEX_COLON = re.compile(rb"(?<![0-9A-Fa-f:])((?:[0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2})(?![0-9A-Fa-f:])")
HEX_PLAIN = re.compile(rb"(?<![0-9A-Fa-f])([0-9A-Fa-f]{64})(?![0-9A-Fa-f])")

CERT_EXT = (".pem", ".crt", ".cer", ".der")


def is_target_entry(name: str) -> str | None:
    """Return the scan kind for zip entries we read; None to skip. Handles
    APK paths and AAB module paths (base/dex/classes.dex, base/lib/...)."""
    n = name.lower()
    base = n.rsplit("/", 1)[-1]
    if re.fullmatch(r"classes\d*\.dex", base):
        return "dex"
    if base.endswith(".so") and "/lib/" in f"/{n}":
        return "native"
    if base.endswith(".bundle") or base.endswith(".hbc") or base == "index.android.bundle":
        return "js"
    if base.endswith(CERT_EXT) or ("/raw/" in f"/{n}" and "/res/" in f"/{n}"):
        return "cert?"
    if base.endswith(".xml") or base.endswith(".pb") or "/res/" in f"/{n}":
        return "xml"
    if "/assets/" in f"/{n}" and base.endswith((".json", ".js", ".txt", ".cfg", ".properties")):
        return "js"
    return None


@dataclass
class Hit:
    value: str
    form: str       # sha256/ | bare | hex | cert
    where: str
    name: str | None
    owner: str | None
    status: str | None
    is_p256_ca: bool | None
    ca_type: str | None = None


@dataclass
class Result:
    target: str
    kind: str
    ok: bool = True
    error: str | None = None
    pin_strings: int = 0            # sha256/... strings seen (known or not)
    unknown_pins: int = 0           # sha256/... not in index (leaf / private keys)
    hits: list[Hit] = field(default_factory=list)
    bundled_certs: list[dict] = field(default_factory=list)
    chain: list[dict] = field(default_factory=list)
    leaf: dict | None = None
    notes: list[str] = field(default_factory=list)

    @property
    def p256_hits(self) -> list[Hit]:
        return [h for h in self.hits if h.is_p256_ca]

    @property
    def safe_hits(self) -> list[Hit]:
        return [h for h in self.hits if h.is_p256_ca is False]


# ------------------------------------------------------------------- domains


def parse_host(line: str) -> str | None:
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    if "://" not in line:
        line = "https://" + line
    return urlparse(line).hostname


def fetch_chain(host: str, timeout: float = 15.0) -> tuple[list[bytes], list[bytes], str | None]:
    """Return (served_chain_der, verified_chain_der, verify_error)."""
    served: list[bytes] = []
    verified: list[bytes] = []
    verr = None
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as s:
                if hasattr(s, "get_verified_chain"):
                    verified = [_der(c) for c in s.get_verified_chain()]
                    served = [_der(c) for c in s.get_unverified_chain()]
                else:
                    served = [s.getpeercert(binary_form=True)]
    except ssl.SSLCertVerificationError as e:
        verr = str(e.verify_message or e)
    if not served:
        nctx = ssl.create_default_context()
        nctx.check_hostname = False
        nctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            with nctx.wrap_socket(sock, server_hostname=host) as s:
                if hasattr(s, "get_unverified_chain"):
                    served = [_der(c) for c in s.get_unverified_chain()]
                else:
                    served = [s.getpeercert(binary_form=True)]
    if len(served) <= 1 and shutil.which("openssl"):
        served = _openssl_chain(host, timeout) or served
    return served, verified, verr


def _der(c) -> bytes:
    if isinstance(c, bytes):
        return c
    if hasattr(c, "public_bytes"):
        return c.public_bytes(ssl._ssl.ENCODING_DER) if hasattr(ssl, "_ssl") else c.public_bytes()
    return bytes(c)


def _openssl_chain(host: str, timeout: float) -> list[bytes]:
    try:
        out = subprocess.run(
            ["openssl", "s_client", "-connect", f"{host}:443", "-servername", host, "-showcerts"],
            input=b"", capture_output=True, timeout=timeout,
        ).stdout
    except Exception:
        return []
    from cryptography.hazmat.primitives.serialization import Encoding
    return [c.public_bytes(Encoding.DER) for c in load_any_certs(out)]


def check_domain(host: str, idx: CAIndex) -> Result:
    r = Result(target=host, kind="domain")
    try:
        served, verified, verr = fetch_chain(host)
    except Exception as e:
        r.ok, r.error = False, f"{type(e).__name__}: {e}"
        return r
    if verr:
        r.notes.append(f"chain did not verify locally: {verr}")
    chain = verified or served
    if verified and len(verified) != len(served):
        r.notes.append(f"served {len(served)} certs, verified path {len(verified)}")
    for pos, der in enumerate(chain):
        try:
            info = describe(x509.load_der_x509_certificate(der))
        except Exception as e:
            r.notes.append(f"cert {pos} unparsable: {e}")
            continue
        if pos == 0:
            r.leaf = info
            continue
        known = idx.by_cert_hex(info["cert_sha256_hex"]) or next(iter(idx.by_spki(info["spki_sha256_b64"])), None)
        info["in_ccadb"] = bool(known)
        info["ca_owner"] = known["ca_owner"] if known else None
        r.chain.append(info)
        if info["curve"] == P256:
            r.hits.append(Hit(info["spki_sha256_b64"], "chain", f"chain[{pos}]", info["subject_cn"],
                              info["ca_owner"], known["status"] if known else None, True,
                              known["ca_type"] if known else None))
        else:
            r.hits.append(Hit(info["spki_sha256_b64"], "chain", f"chain[{pos}]", info["subject_cn"],
                              info["ca_owner"], known["status"] if known else None, False,
                              known["ca_type"] if known else None))
    return r


# ---------------------------------------------------------------------- apps


def _safe_infos(z: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
    infos = z.infolist()
    if len(infos) > MAX_ENTRIES:
        raise ValueError(f"too many entries ({len(infos)})")
    total = sum(i.file_size for i in infos)
    if total > MAX_UNCOMPRESSED:
        raise ValueError(f"uncompressed size {total:,} exceeds limit")
    return infos


def _read_entry(z: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes:
    if info.file_size > MAX_ENTRY:
        raise ValueError(f"{info.filename} too large")
    if info.compress_size and info.file_size / max(info.compress_size, 1) > MAX_RATIO:
        raise ValueError(f"{info.filename} compression ratio too high")
    with z.open(info) as f:
        data = f.read(MAX_ENTRY + 1)
    if len(data) > MAX_ENTRY:
        raise ValueError(f"{info.filename} too large")
    return data


def _record(r: Result, idx: CAIndex, seen: set, value: str, form: str, where: str) -> None:
    key = (value, form)
    if form == "sha256/":
        r.pin_strings += 1
    cas = idx.by_spki(value) if form in ("sha256/", "bare") else []
    ca = cas[0] if cas else None
    if ca is None and form == "bare":
        ca = idx.by_cert_b64(value)
    if ca is None and form == "hex":
        ca = idx.by_cert_hex(value)
    if ca is None:
        if form == "sha256/" and key not in seen:
            r.unknown_pins += 1
            seen.add(key)
        return
    if key in seen:
        return
    seen.add(key)
    p256 = any(c["is_p256_ca"] for c in cas) if cas else ca["is_p256_ca"]
    r.hits.append(Hit(value, form, where, ca["subject_cn"], ca["ca_owner"], ca["status"], p256, ca["ca_type"]))


def scan_bytes(r: Result, idx: CAIndex, seen: set, data: bytes, where: str) -> None:
    for m in SHA256_PREFIXED.finditer(data):
        _record(r, idx, seen, m.group(1).decode(), "sha256/", where)
    for m in BARE_B64.finditer(data):
        _record(r, idx, seen, m.group(1).decode(), "bare", where)
    for m in BARE_B64_U16.finditer(data):
        v = m.group(1).decode("utf-16-le")
        _record(r, idx, seen, v, "bare", where)
    for m in HEX_COLON.finditer(data):
        _record(r, idx, seen, m.group(1).decode(), "hex", where)
    for m in HEX_PLAIN.finditer(data):
        _record(r, idx, seen, m.group(1).decode(), "hex", where)


def scan_certs(r: Result, idx: CAIndex, data: bytes, where: str) -> None:
    for c in load_any_certs(data):
        info = describe(c)
        known = idx.by_cert_hex(info["cert_sha256_hex"]) or next(iter(idx.by_spki(info["spki_sha256_b64"])), None)
        info["where"] = where
        info["in_ccadb"] = bool(known)
        info["status"] = known["status"] if known else None
        r.bundled_certs.append(info)
        if info["is_ca"] or known:
            r.hits.append(Hit(info["spki_sha256_b64"], "cert", where, info["subject_cn"],
                              known["ca_owner"] if known else info["subject_o"],
                              known["status"] if known else None, info["curve"] == P256,
                              known["ca_type"] if known else None))


def scan_zip(r: Result, idx: CAIndex, z: zipfile.ZipFile, prefix: str = "", depth: int = 0) -> None:
    seen: set = set()
    for info in _safe_infos(z):
        if info.is_dir():
            continue
        name = info.filename
        low = name.lower()
        if depth == 0 and low.endswith(".apk"):  # split APK bundles (.xapk/.apks)
            import io
            data = _read_entry(z, info)
            with zipfile.ZipFile(io.BytesIO(data)) as inner:
                scan_zip(r, idx, inner, prefix=f"{name}!", depth=1)
            continue
        kind = is_target_entry(name)
        if not kind:
            continue
        data = _read_entry(z, info)
        where = prefix + name
        if kind == "cert?":
            scan_certs(r, idx, data, where)
            if not low.endswith(CERT_EXT):
                scan_bytes(r, idx, seen, data, where)
            continue
        scan_bytes(r, idx, seen, data, where)


def check_app(path: Path, idx: CAIndex) -> Result:
    r = Result(target=path.name, kind=path.suffix.lower().lstrip("."))
    try:
        with zipfile.ZipFile(path) as z:
            scan_zip(r, idx, z)
    except Exception as e:
        r.ok, r.error = False, f"{type(e).__name__}: {e}"
    if r.kind == "aab":
        r.notes.append("AAB XML is protobuf; strings still scanned as bytes")
    return r


# --------------------------------------------------------------------- report


def verdict(r: Result) -> str:
    if not r.ok:
        return "ERROR"
    if r.kind == "domain":
        return "P256-CHAIN" if r.p256_hits else "clean"
    if r.p256_hits:
        bad = [h for h in r.p256_hits if h.form != "cert"] or r.p256_hits
        if any(h.status in ("expired", "revoked") for h in bad):
            return "P256+DEAD"
        return "P256-PIN" if not r.safe_hits else "P256+backup"
    if any(h.status in ("expired", "revoked") for h in r.hits if h.form != "cert"):
        return "DEAD-CA-PIN"
    if r.hits or r.pin_strings:
        return "pins-other"
    return "no-pins"


def short(h: Hit) -> str:
    tag = "P256" if h.is_p256_ca else "ok"
    st = f",{h.status}" if h.status and h.status != "active" else ""
    return f"{h.name or '?'}[{tag}{st}]"


def print_table(results: list[Result]) -> None:
    rows = [("target", "type", "verdict", "pins", "unk", "P-256 CA hits", "other CA hits")]
    for r in results:
        p = sorted({short(h) for h in r.p256_hits})
        o = sorted({short(h) for h in r.safe_hits})
        rows.append((r.target[:40], r.kind, verdict(r), str(r.pin_strings), str(r.unknown_pins),
                     ("; ".join(p) or "-")[:60] if r.ok else (r.error or "")[:60],
                     ("; ".join(o) or "-")[:50]))
    w = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    for i, row in enumerate(rows):
        print("  ".join(c.ljust(w[j]) for j, c in enumerate(row)))
        if i == 0:
            print("  ".join("-" * x for x in w))


def summary(results: list[Result]) -> None:
    def pct(a, b):
        return f"{a}/{b} ({100 * a / b:.0f}%)" if b else "0/0"

    doms = [r for r in results if r.kind == "domain" and r.ok]
    apps = [r for r in results if r.kind != "domain" and r.ok]
    errs = [r for r in results if not r.ok]
    print("\n=== Hit rate ===")
    if doms:
        print(f"Domains with a P-256 CA in the chain     : {pct(sum(1 for r in doms if r.p256_hits), len(doms))}")
        print(f"Domains with a P-256 leaf key            : {pct(sum(1 for r in doms if r.leaf and r.leaf['curve'] == P256), len(doms))}")
    if apps:
        pinning = [r for r in apps if r.pin_strings or r.hits]
        print(f"Apps with any pin / CA reference          : {pct(len(pinning), len(apps))}")
        print(f"Apps pinning or bundling a P-256 CA       : {pct(sum(1 for r in apps if r.p256_hits), len(apps))}")
        print(f"  …with no non-P-256 backup               : {pct(sum(1 for r in apps if r.p256_hits and not r.safe_hits), len(apps))}")
        print(f"Apps pinning an expired/revoked CA        : "
              f"{pct(sum(1 for r in apps if any(h.status in ('expired', 'revoked') for h in r.hits if h.form != 'cert')), len(apps))}")
        print(f"Apps with unknown sha256/ pins (leaf?)    : {pct(sum(1 for r in apps if r.unknown_pins), len(apps))}")
    if errs:
        print(f"Errors                                    : {len(errs)} (see table)")
    print("Limits: obfuscated or encrypted strings can hide pins; a miss is not proof of no pinning.")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--domains", type=Path)
    ap.add_argument("--apks", type=Path)
    ap.add_argument("--index", type=Path)
    ap.add_argument("--json-out", type=Path)
    args = ap.parse_args()
    print(BANNER)
    if not args.domains and not args.apks:
        ap.error("give --domains and/or --apks")
    idx = load_index(args.index)
    print(f"index: {len(idx.cas):,} CA entries, built {idx.generated_at}\n")

    results: list[Result] = []
    if args.domains:
        for line in args.domains.read_text().splitlines():
            host = parse_host(line)
            if host:
                print(f"  domain {host} …", file=sys.stderr)
                results.append(check_domain(host, idx))
    if args.apks:
        for p in sorted(args.apks.iterdir()):
            if p.suffix.lower() in (".apk", ".aab", ".xapk", ".apks"):
                print(f"  app    {p.name} …", file=sys.stderr)
                results.append(check_app(p, idx))

    print_table(results)
    summary(results)
    if args.json_out:
        out = []
        for r in results:
            d = asdict(r)
            d["verdict"] = verdict(r)
            out.append(d)
        args.json_out.write_text(json.dumps(out, indent=2))
        print(f"\nDetails written to {args.json_out}")
    print(f"\n{HELP_FOOTER}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
