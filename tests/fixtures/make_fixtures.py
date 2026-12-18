#!/usr/bin/env python3
"""Regenerate the test certificates in this folder. Private keys are thrown away.

All fixture certificates carry O=NG Development Test.
"""

import datetime as dt
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

HERE = Path(__file__).parent
UTC = dt.timezone.utc
LONG = (dt.datetime(2024, 1, 1, tzinfo=UTC), dt.datetime(2045, 1, 1, tzinfo=UTC))


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "NG Development Test"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make(cn, curve, issuer=None, ca=True, validity=LONG, dns=None):
    key = ec.generate_private_key(curve)
    subj = name(cn)
    b = (x509.CertificateBuilder().subject_name(subj)
         .issuer_name(issuer[0].subject if issuer else subj)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(validity[0]).not_valid_after(validity[1])
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if dns:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(dns)]), critical=False)
    cert = b.sign(issuer[1] if issuer else key, hashes.SHA384() if isinstance(curve, ec.SECP384R1) else hashes.SHA256())
    return cert, key


def main():
    root384 = make("NGD Test Root P384", ec.SECP384R1())
    root256 = make("NGD Test Root P256", ec.SECP256R1())
    int256 = make("NGD Test Intermediate P256", ec.SECP256R1(), issuer=root384)
    int384 = make("NGD Test Intermediate P384", ec.SECP384R1(), issuer=root384)
    expired = make("NGD Test Expired CA P384", ec.SECP384R1(),
                   validity=(dt.datetime(2015, 1, 1, tzinfo=UTC), dt.datetime(2020, 1, 1, tzinfo=UTC)))
    leaf_safe = make("good.test", ec.SECP256R1(), issuer=int384, ca=False, dns="good.test")
    leaf_bad = make("bad.test", ec.SECP256R1(), issuer=int256, ca=False, dns="bad.test")
    certs = {
        "root_p384": root384, "root_p256": root256, "int_p256": int256, "int_p384": int384,
        "expired_ca_p384": expired, "leaf_p256_under_p384": leaf_safe, "leaf_p256_under_p256": leaf_bad,
    }
    for fn, (c, _k) in certs.items():
        (HERE / f"{fn}.pem").write_bytes(c.public_bytes(serialization.Encoding.PEM))
        print("wrote", fn)


if __name__ == "__main__":
    main()
