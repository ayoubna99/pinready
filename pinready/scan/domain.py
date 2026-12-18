"""Live TLS chain of a domain (CLI and private API only; not available in the browser)."""

from __future__ import annotations

import shutil
import socket
import ssl
import subprocess
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from ..certinfo import describe, load_any_certs
from ..model import LiveChain


def parse_host(target: str) -> str | None:
    t = target.strip()
    if not t or t.startswith("#"):
        return None
    if "://" not in t:
        t = "https://" + t
    host = urlparse(t).hostname
    return host.rstrip(".").lower() if host else None


def _der(c) -> bytes:
    if isinstance(c, (bytes, bytearray)):
        return bytes(c)
    return c.public_bytes(ssl._ssl.ENCODING_DER)  # 3.13+: ssl Certificate objects


def _handshake(host: str, port: int, timeout: float, verify: bool):
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as s:
            served = verified = []
            if hasattr(s, "get_unverified_chain"):
                served = [_der(c) for c in s.get_unverified_chain() or []]
                if verify:
                    verified = [_der(c) for c in s.get_verified_chain() or []]
            if not served:
                served = [s.getpeercert(binary_form=True)]
            cloudflare = False
            try:
                s.sendall(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: pinready\r\nConnection: close\r\n\r\n".encode())
                head = s.recv(4096).lower()
                cloudflare = b"\nserver: cloudflare" in head or b"\ncf-ray:" in head
            except OSError:
                pass
            return served, verified, cloudflare


def _openssl_chain(host: str, port: int, timeout: float) -> list[bytes]:
    if not shutil.which("openssl"):
        return []
    try:
        out = subprocess.run(["openssl", "s_client", "-connect", f"{host}:{port}", "-servername", host,
                              "-showcerts"], input=b"", capture_output=True, timeout=timeout).stdout
    except Exception:
        return []
    return [c.public_bytes(Encoding.DER) for c in load_any_certs(out)]


def fetch_chain(host: str, port: int = 443, timeout: float = 15.0) -> LiveChain:
    lc = LiveChain(host=host, ok=False)
    served: list[bytes] = []
    verified: list[bytes] = []
    try:
        served, verified, lc.cloudflare = _handshake(host, port, timeout, verify=True)
        lc.verified = True
    except ssl.SSLCertVerificationError as e:
        lc.notes.append(f"Certificate did not verify: {e.verify_message or e}")
        try:
            served, _, lc.cloudflare = _handshake(host, port, timeout, verify=False)
        except Exception as e2:
            lc.error = f"{type(e2).__name__}: {e2}"
            return lc
    except Exception as e:
        lc.error = f"{type(e).__name__}: {e}"
        return lc
    if len(served) <= 1:
        served = _openssl_chain(host, port, timeout) or served
    # The verified path is what clients build; served extras (e.g. cross-certs) also matter
    # to clients that build different paths, so consider the union of CA certs.
    seen = set()
    chain = verified or served
    for i, der in enumerate(chain + [d for d in served if d not in chain]):
        if der in seen:
            continue
        seen.add(der)
        try:
            info = describe(x509.load_der_x509_certificate(der))
        except Exception as e:
            lc.notes.append(f"Unparsable certificate in chain: {e}")
            continue
        info["in_verified_path"] = der in verified if verified else None
        info["served"] = der in served
        if i == 0:
            lc.leaf = info
        else:
            lc.cas.append(info)
    lc.ok = lc.leaf is not None
    return lc
