"""Live TLS chain of a domain (CLI and private API only; not available in the browser)."""

from __future__ import annotations

import ipaddress
import shutil
import socket
import ssl
import subprocess
import time
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from ..certinfo import describe, load_any_certs
from ..model import LiveChain

MAX_HOST_LEN = 253

# Cloudflare's published edge ranges (https://www.cloudflare.com/ips/). A server is
# treated as Cloudflare if it answers from one of these, or its HTTP response says
# "server: cloudflare" / carries a cf-ray header.
CLOUDFLARE_NETS = tuple(ipaddress.ip_network(n) for n in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
    "2a06:98c0::/29", "2c0f:f248::/32",
))


def is_cloudflare_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return False
    return any(addr.version == n.version and addr in n for n in CLOUDFLARE_NETS)


# Second-level labels under country codes where the registrable domain has three labels (example.co.uk).
_SLD = {"co", "com", "net", "org", "gov", "ac", "edu", "or", "ne", "go", "gob", "nic"}


def alt_host(host: str) -> str | None:
    """The www / no-www counterpart of a website's host, or None (subdomains, IP addresses)."""
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    labels = host.split(".")
    if labels[0] == "www":
        return host[4:] if len(labels) >= 3 else None
    if len(labels) == 2 or (len(labels) == 3 and labels[1] in _SLD and len(labels[2]) == 2):
        return "www." + host
    return None


def parse_host(target: str) -> str | None:
    """Hostname from a domain or URL, lowercased, IDNA-encoded. None if invalid."""
    t = target.strip()
    if not t or t.startswith("#") or len(t) > 2048:
        return None
    if "://" not in t:
        t = "https://" + t
    try:
        host = urlparse(t).hostname
    except ValueError:
        return None
    if not host:
        return None
    host = host.rstrip(".").lower()
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    if len(host) > MAX_HOST_LEN or not all(c.isalnum() or c in "-._:" for c in host):
        return None
    return host


def _der(c) -> bytes:
    if isinstance(c, (bytes, bytearray)):
        return bytes(c)
    return c.public_bytes(ssl._ssl.ENCODING_DER)  # 3.13+: ssl Certificate objects


def _addr(host: str, connect_ip: str | None, port: int) -> tuple[str, int]:
    return (connect_ip or host, port)


def _handshake(host: str, port: int, timeout: float, verify: bool, connect_ip: str | None):
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection(_addr(host, connect_ip, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        with ctx.wrap_socket(sock, server_hostname=host) as s:
            served: list[bytes] = []
            verified: list[bytes] = []
            if hasattr(s, "get_unverified_chain"):
                served = [_der(c) for c in s.get_unverified_chain() or []]
                if verify:
                    verified = [_der(c) for c in s.get_verified_chain() or []]
            if not served:
                served = [s.getpeercert(binary_form=True)]
            try:
                cloudflare = is_cloudflare_ip(sock.getpeername()[0])
            except OSError:
                cloudflare = False
            try:
                s.sendall(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: pinready\r\n"
                          f"Connection: close\r\n\r\n".encode())
                head = s.recv(4096).lower()
                cloudflare = cloudflare or b"\nserver: cloudflare" in head or b"\ncf-ray:" in head
            except OSError:
                pass
            return served, verified, cloudflare


def _openssl_chain(host: str, port: int, timeout: float, connect_ip: str | None) -> list[bytes]:
    """Fallback for Python < 3.13, which cannot return the served chain."""
    if not shutil.which("openssl") or timeout <= 1:
        return []
    target = connect_ip or host
    if ":" in target:
        target = f"[{target}]"
    try:
        out = subprocess.run(["openssl", "s_client", "-connect", f"{target}:{port}", "-servername", host,
                              "-showcerts"], input=b"", capture_output=True, timeout=timeout).stdout
    except Exception:
        return []
    return [c.public_bytes(Encoding.DER) for c in load_any_certs(out)]


def fetch_chain(host: str, port: int = 443, timeout: float = 15.0, connect_ip: str | None = None) -> LiveChain:
    """Fetch and describe the TLS chain of `host`.

    `connect_ip` connects to that address (still sending `host` as SNI), so a
    caller that already resolved and vetted the address is not exposed to DNS
    rebinding. `timeout` bounds the whole call, not each step.
    """
    if connect_ip is not None:
        ipaddress.ip_address(connect_ip)  # raises on garbage
    deadline = time.monotonic() + timeout
    left = lambda: max(0.5, deadline - time.monotonic())  # noqa: E731
    lc = LiveChain(host=host, ok=False)
    served: list[bytes] = []
    verified: list[bytes] = []
    try:
        served, verified, lc.cloudflare = _handshake(host, port, left(), True, connect_ip)
        lc.verified = True
    except ssl.SSLCertVerificationError as e:
        lc.notes.append(f"Certificate did not verify: {e.verify_message or e}")
        try:
            served, _, lc.cloudflare = _handshake(host, port, left(), False, connect_ip)
        except Exception as e2:
            lc.error = f"{type(e2).__name__}: {e2}"
            return lc
    except Exception as e:
        lc.error = f"{type(e).__name__}: {e}"
        return lc
    if len(served) <= 1:
        served = _openssl_chain(host, port, deadline - time.monotonic(), connect_ip) or served
    # The verified path is what clients build; extra served certs (e.g. cross-certs)
    # matter to clients that build other paths, so keep them too, marked as such.
    seen: set[bytes] = set()
    ordered = (verified or served) + [d for d in served if d not in verified]
    for i, der in enumerate(ordered):
        if der in seen:
            continue
        seen.add(der)
        try:
            info = describe(x509.load_der_x509_certificate(der))
        except Exception as e:
            lc.notes.append(f"Unparsable certificate in chain: {e}")
            continue
        info["in_verified_path"] = (der in verified) if verified else None
        info["served"] = der in served
        if i == 0:
            lc.leaf = info
        else:
            lc.cas.append(info)
    lc.ok = lc.leaf is not None
    return lc

