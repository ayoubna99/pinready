"""fetch_chain against a local TLS server serving leaf + P-256 intermediate."""

import datetime as dt
import socket
import ssl
import threading

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from helpers import NOW

from pinready.engine import evaluate
from pinready.model import ScanInput
from pinready.scan.domain import fetch_chain


def _cert(cn, key, issuer_name, issuer_key, ca):
    name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "NG Development Test"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer_name or name)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), True))
    if not ca:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
    return b.sign(issuer_key or key, hashes.SHA256()), name


def test_fetch_chain_local_server(tmp_path, index):
    rk, ik, lk = ec.generate_private_key(ec.SECP384R1()), ec.generate_private_key(ec.SECP256R1()), \
        ec.generate_private_key(ec.SECP256R1())
    root, rname = _cert("Local Root", rk, None, None, True)
    inter, iname = _cert("Local P256 Intermediate", ik, rname, rk, True)
    leaf, _ = _cert("localhost", lk, iname, ik, False)
    chain = tmp_path / "chain.pem"
    chain.write_bytes(b"".join(c.public_bytes(serialization.Encoding.PEM) for c in (leaf, inter)))
    keyf = tmp_path / "key.pem"
    keyf.write_bytes(lk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(chain, keyf)
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]

    def serve():
        for _ in range(4):
            try:
                c, _ = srv.accept()
                with ctx.wrap_socket(c, server_side=True) as s:
                    s.recv(1024)
                    s.sendall(b"HTTP/1.1 200 OK\r\nServer: cloudflare\r\n\r\n")
            except Exception:
                pass

    threading.Thread(target=serve, daemon=True).start()
    lc = fetch_chain("localhost", port, timeout=5)
    srv.close()
    assert lc.ok, lc.error
    assert lc.leaf["subject_cn"] == "localhost"
    assert [c["subject_cn"] for c in lc.cas] == ["Local P256 Intermediate"]
    assert lc.cloudflare
    r = evaluate(ScanInput(input_type="domain", target="localhost", chain=lc), index, now=NOW)
    # Served by "Cloudflare": its managed certificates are replaced automatically.
    assert r.verdict == "warn" and r.icon == "⏳" and r.also
    lc.cloudflare = False
    r = evaluate(ScanInput(input_type="domain", target="localhost", chain=lc), index, now=NOW)
    assert r.verdict == "fail"
