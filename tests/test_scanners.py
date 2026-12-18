"""Parsers and scanners: AXML, protobuf XML, APK/AAB/IPA, text files, strings."""

import plistlib

from helpers import (NOW, axml, cert, make_zip, manifest_tree, nsc_tree, nsc_xml, proto_xml, spki)

from cryptography.hazmat.primitives import serialization

from pinready.engine import evaluate
from pinready.scan import scan_bytes
from pinready.scan.axml import parse_axml
from pinready.scan.ios import macho_encrypted
from pinready.scan.protoxml import parse_proto_xml
from pinready.scan.zipsafe import SafeZip, UnsafeArchive

import pytest


def pem(name):
    return cert(name).public_bytes(serialization.Encoding.PEM)


def test_axml_utf8_and_utf16():
    for utf8 in (True, False):
        root = parse_axml(axml(nsc_tree("api.test", ["abc="]), utf8=utf8))
        assert root.tag == "network-security-config"
        pin = next(root.iter("pin"))
        assert pin.text == "abc=" and pin.attr("digest") == "SHA-256"


def test_proto_xml():
    root = parse_proto_xml(proto_xml(nsc_tree("api.test", ["abc="])))
    assert next(root.iter("domain")).text == "api.test"
    assert next(root.iter("pin")).text == "abc="


def test_apk_nsc_bare_pins(index):
    apk = make_zip({
        "AndroidManifest.xml": axml(manifest_tree()),
        "res/xml/network_security_config.xml": axml(nsc_tree("api.test", [spki("int_p256")])),
        "classes.dex": b"dex\n035\x00 nothing",
    })
    scan = scan_bytes(apk, "app.apk", index)
    assert scan.app_id == "com.ngdev.test" and scan.app_version == "1.2.3"
    assert scan.pin_sets[0].domains == ["api.test"]
    assert scan.pin_sets[0].pins[0].value == spki("int_p256")
    r = evaluate(scan, index, now=NOW)
    assert r.verdict == "fail"


def test_apk_obfuscated_resource_path(index):
    apk = make_zip({"res/Xy.xml": axml(nsc_tree("api.test", [spki("int_p256"), spki("root_p384")]))})
    r = evaluate(scan_bytes(apk, "app.apk", index), index, now=NOW)
    assert r.verdict == "pass"


def test_apk_code_pins_okhttp_and_flutter(index):
    apk = make_zip({
        "classes2.dex": b"\x00sha256/" + spki("int_p256").encode() + b"\x00",
        "lib/arm64-v8a/libapp.so": b"\x00" + spki("root_p384").encode() + b"\x00",
    })
    scan = scan_bytes(apk, "app.apk", index)
    code = next(s for s in scan.pin_sets if s.source == "code")
    assert {p.value for p in code.pins} == {spki("int_p256"), spki("root_p384")}
    assert evaluate(scan, index, now=NOW).verdict == "pass"


def test_bare_base64_not_in_index_is_ignored(index):
    apk = make_zip({"classes.dex": b"\x00" + b"Q" * 43 + b"=\x00"})
    scan = scan_bytes(apk, "app.apk", index)
    assert not scan.pin_sets


def test_utf16_pins_in_react_native_bundle(index):
    apk = make_zip({"assets/index.android.bundle": ("sha256/" + spki("int_p256")).encode("utf-16-le")})
    scan = scan_bytes(apk, "app.apk", index)
    assert scan.pin_sets[0].pins[0].value == spki("int_p256")


def test_apk_bundled_cert(index):
    apk = make_zip({"res/raw/my_ca.pem": pem("root_p256"), "assets/ca.crt": pem("root_p384")})
    scan = scan_bytes(apk, "app.apk", index)
    assert len(scan.bundled_certs) == 2
    assert evaluate(scan, index, now=NOW).verdict == "warn"


def test_aab(index):
    aab = make_zip({
        "base/manifest/AndroidManifest.xml": proto_xml(manifest_tree("com.ngdev.aab", "9")),
        "base/res/xml/network_security_config.xml": proto_xml(nsc_tree("api.test", [spki("int_p256")])),
        "base/dex/classes.dex": b"",
    })
    scan = scan_bytes(aab, "app.aab", index)
    assert scan.input_type == "aab" and scan.app_id == "com.ngdev.aab"
    assert evaluate(scan, index, now=NOW).verdict == "fail"


def test_xapk_split_bundle(index):
    inner = make_zip({"res/xml/n.xml": axml(nsc_tree("api.test", [spki("int_p256")]))})
    xapk = make_zip({"base.apk": inner, "manifest.json": b"{}"})
    assert evaluate(scan_bytes(xapk, "app.xapk", index), index, now=NOW).verdict == "fail"


def test_raw_nsc_xml(index):
    scan = scan_bytes(nsc_xml("api.test", [spki("int_p256"), spki("root_p384")]).encode(),
                      "network_security_config.xml", index)
    assert scan.input_type == "xml" and len(scan.pin_sets[0].pins) == 2
    assert evaluate(scan, index, now=NOW).verdict == "pass"


def test_xml_with_dtd_rejected(index):
    scan = scan_bytes(b'<!DOCTYPE x [<!ENTITY a "b">]><network-security-config/>', "n.xml", index)
    assert scan.errors


def test_pem_file(index):
    scan = scan_bytes(pem("int_p256"), "ca.pem", index)
    assert scan.input_type == "pem"
    assert evaluate(scan, index, now=NOW).verdict == "warn"


def test_ipa(index):
    plist = plistlib.dumps({
        "CFBundleIdentifier": "com.ngdev.ios", "CFBundleShortVersionString": "2.0", "CFBundleExecutable": "App",
        "NSAppTransportSecurity": {"NSPinnedDomains": {"api.test": {
            "NSPinnedCAIdentities": [{"SPKI-SHA256-BASE64": spki("int_p256")}]}}},
    })
    macho = (0xFEEDFACF).to_bytes(4, "little") + b"\x00" * 12 + (0).to_bytes(4, "little") + b"\x00" * 12
    ipa = make_zip({"Payload/App.app/Info.plist": plist, "Payload/App.app/App": macho})
    scan = scan_bytes(ipa, "app.ipa", index)
    assert scan.app_id == "com.ngdev.ios" and scan.pin_sets[0].domains == ["api.test"]
    assert evaluate(scan, index, now=NOW).verdict == "fail"


def test_fairplay_detection():
    import struct
    cmd = struct.pack("<IIIII", 0x2C, 24, 0, 0, 1) + b"\x00" * 4
    macho = struct.pack("<IIIIIIII", 0xFEEDFACF, 0, 0, 2, 1, len(cmd), 0, 0) + cmd
    assert macho_encrypted(macho) is True
    assert macho_encrypted(b"not a binary") is None


def test_zip_limits():
    with pytest.raises(UnsafeArchive):
        SafeZip(b"not a zip")


def test_compiled_nsc_xml_file(index):
    scan = scan_bytes(axml(nsc_tree("api.test", [spki("int_p256")])), "network_security_config.xml", index)
    assert scan.input_type == "xml" and scan.pin_sets
    assert evaluate(scan, index, now=NOW).verdict == "fail"


def test_debug_overrides_anchors_ignored(index):
    xml = (b'<network-security-config><debug-overrides><trust-anchors><certificates src="@raw/dbg"/>'
           b'</trust-anchors></debug-overrides></network-security-config>')
    scan = scan_bytes(xml, "n.xml", index)
    assert not scan.custom_trust_anchors


def test_bad_entry_is_a_limit_not_an_error(index):
    apk = make_zip({"res/raw/blob": b"\x00" * 10, "classes.dex": b"nothing"})
    scan = scan_bytes(apk, "app.apk", index)
    assert not scan.errors
    assert evaluate(scan, index, now=NOW).verdict == "pass"


def test_not_a_zip_is_an_error(index):
    r = evaluate(scan_bytes(b"PK\x03\x04garbage", "app.apk", index), index, now=NOW)
    assert r.verdict == "error" and r.headline == "We couldn't read this file."


def test_nested_bundle_limit(index):
    inner = make_zip({"classes.dex": b"x"})
    xapk = make_zip({f"split{i}.apk": inner for i in range(70)})
    scan = scan_bytes(xapk, "app.xapk", index)
    assert scan.errors and "too many" in scan.errors[0]


@pytest.mark.parametrize("host,alt", [
    ("godaddy.com", "www.godaddy.com"), ("www.godaddy.com", "godaddy.com"),
    ("bbc.co.uk", "www.bbc.co.uk"), ("www.bbc.co.uk", "bbc.co.uk"),
    ("api.example.com", None), ("www.com", None), ("1.2.3.4", None), ("localhost", None),
])
def test_alt_host(host, alt):
    from pinready.scan.domain import alt_host
    assert alt_host(host) == alt


def test_domain_scan_checks_counterpart(index, monkeypatch):
    from pinready.model import LiveChain
    from pinready.scan import domain, scan_target
    seen = []

    def fake(host, *a, **k):
        seen.append(host)
        return LiveChain(host=host, ok=False, error="no route")
    monkeypatch.setattr(domain, "fetch_chain", fake)
    scan = scan_target("godaddy.com", index)
    assert sorted(seen) == ["godaddy.com", "www.godaddy.com"] and scan.alt_chain is None and scan.errors
