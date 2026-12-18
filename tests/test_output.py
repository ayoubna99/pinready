import base64
import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from helpers import NOW, spki

from pinready import BANNER
from pinready.engine import evaluate
from pinready.index.remote import choose_index, verify
from pinready.model import Pin, PinSet, ScanInput
from pinready.report import render_sarif, render_text, share_payload


def _report(index):
    ps = PinSet(["api.test"], [Pin(spki("int_p256"))], "nsc", "res/xml/nsc.xml")
    return evaluate(ScanInput("apk", "t.apk", app_id="com.x", app_version="1.0", pin_sets=[ps]), index, now=NOW)


def test_signature_verification():
    key = Ed25519PrivateKey.generate()
    pub = base64.b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()
    blob = b'{"format":"pinready-index"}'
    sig = base64.b64encode(key.sign(blob))
    assert verify(blob, sig, (pub,))
    assert not verify(blob + b" ", sig, (pub,))
    assert not verify(blob, b"garbage", (pub,))
    assert not verify(blob, sig, ())


def test_bundled_index_without_keys():
    choice = choose_index(offline=True)
    assert choice.index.origin == "bundled" and len(choice.index.cas) > 1000


def test_sarif_driver(index):
    d = json.loads(render_sarif([_report(index)]))
    drv = d["runs"][0]["tool"]["driver"]
    assert drv["name"] == "pinready (NG Development)"
    assert drv["informationUri"] == "https://pinready.ngdev.org"
    assert d["runs"][0]["results"][0]["level"] == "error"


def test_share_payload_schema(index):
    p = share_payload(_report(index), "cli_share", opted_in=True)
    assert set(p) >= {"source", "input_type", "target", "app_version", "verdict", "critical_count",
                      "high_count", "ca_names", "opted_in"}
    assert p["verdict"] == "fail" and p["target"] == "com.x"
    anon = share_payload(_report(index), "web", opted_in=False)
    assert anon["target"] is None and anon["app_version"] is None


def test_text_has_sources_and_banner_constant(index):
    out = render_text(_report(index))
    assert "https://blog.google/" in out and "Sources:" in out
    assert BANNER.startswith("pinready v") and BANNER.endswith("— NG Development (ngdev.org)")
