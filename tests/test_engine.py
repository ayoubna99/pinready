"""Evaluator rules: FAIL and PASS fixtures from the build spec, plus edge cases."""

from helpers import NOW, live_chain, nsc_xml, spki

from pinready.engine import evaluate
from pinready.model import BundledCert, Pin, PinSet, ScanInput
from pinready.certinfo import describe
from helpers import cert


def app_with(pins, domains=("api.test",), source="nsc", expiration=None):
    ps = PinSet(domains=list(domains), pins=[Pin(p) for p in pins], source=source, location="res/xml/nsc.xml",
                expiration=expiration)
    return ScanInput(input_type="apk", target="t.apk", pin_sets=[ps], domains=list(domains))


def codes(r):
    return {f.code: f.severity for f in r.findings}


# ---------------------------------------------------------------- FAIL

def test_fail_single_p256_ca_pin(index):
    r = evaluate(app_with([spki("int_p256")]), index, now=NOW)
    assert r.verdict == "fail"
    assert codes(r)["P256_CA_PIN_NO_BACKUP"] == "critical"
    assert r.headline == "Your app will stop connecting when your server switches certificates."
    assert r.fix == "Ship an app update with the new pin before your server changes its certificate."
    assert "SINGLE_PIN" not in codes(r)  # covered by the critical finding


def test_fail_p256_intermediate_chain(index):
    scan = ScanInput(input_type="domain", target="bad.test",
                     chain=live_chain("bad.test", "leaf_p256_under_p256", "int_p256", "root_p384"))
    r = evaluate(scan, index, now=NOW)
    assert r.verdict == "fail"
    assert codes(r)["P256_CA_CHAIN"] == "critical"
    assert r.headline == "Your website will show a security warning starting March 15, 2027."
    assert r.fix == "Get a new certificate before March 15."
    assert all(ref["url"] or ref["key"] in ("firefox", "windows_roots") for ref in r.headline_refs)


def test_fail_p256_root_mentions_windows(index):
    scan = ScanInput(input_type="domain", target="bad.test",
                     chain=live_chain("bad.test", "leaf_p256_under_p256", "root_p256"))
    r = evaluate(scan, index, now=NOW)
    assert r.verdict == "fail"
    assert "Windows on February 23, 2027" in r.headline
    assert any(ref["key"] == "windows_roots" for ref in r.headline_refs)


def test_fail_expired_ca_pin(index):
    r = evaluate(app_with([spki("expired_ca_p384")]), index, now=NOW)
    assert r.verdict == "fail"
    assert codes(r)["DEAD_CA_PIN"] == "critical"
    assert r.headline == "Your app may already be broken for some users."


# ---------------------------------------------------------------- PASS

def test_pass_p256_leaf_under_p384_ca(index):
    scan = ScanInput(input_type="domain", target="good.test",
                     chain=live_chain("good.test", "leaf_p256_under_p384", "int_p384", "root_p384"))
    r = evaluate(scan, index, now=NOW)
    assert r.verdict == "pass", r.findings
    assert r.headline == "Your website is good to go."
    assert codes(r) == {"P256_LEAF_OK": "info"}


def test_pass_dual_pin_with_p384_backup(index):
    r = evaluate(app_with([spki("int_p256"), spki("root_p384")]), index, now=NOW)
    assert r.verdict == "pass", [f.code for f in r.findings]
    assert r.critical_count == 0 and r.high_count == 0
    assert r.headline == "Your app is good to go."


def test_pass_no_pins(index):
    r = evaluate(ScanInput(input_type="apk", target="t.apk"), index, now=NOW)
    assert r.verdict == "pass"
    assert any("No certificate pins" in n for n in r.notes)


# ------------------------------------------------------------- others

def test_single_non_p256_pin_is_high(index):
    r = evaluate(app_with([spki("root_p384")]), index, now=NOW)
    assert r.verdict == "warn"
    assert codes(r) == {"SINGLE_PIN": "high"}
    assert r.headline == "Your app could stop connecting when your server's certificate is renewed."
    assert r.fix == "Add a backup pin in your next app update."


def test_expired_pin_with_live_backup_is_high(index):
    r = evaluate(app_with([spki("expired_ca_p384"), spki("root_p384")]), index, now=NOW)
    assert codes(r)["DEAD_CA_PIN"] == "high"
    assert r.verdict == "warn"


def test_unknown_pins_do_not_count_as_backup(index):
    r = evaluate(app_with([spki("int_p256"), "A" * 43 + "="]), index, now=NOW)
    f = next(f for f in r.findings if f.code == "P256_CA_PIN_NO_BACKUP")
    assert "could not be identified" in f.detail


def test_expired_pinset_not_enforced(index):
    r = evaluate(app_with([spki("int_p256")], expiration="2020-01-01"), index, now=NOW)
    assert r.verdict == "pass"
    assert codes(r) == {"PINSET_EXPIRED": "info"}


def test_website_fixed_but_app_isnt(index):
    scan = app_with([spki("int_p256")], domains=("good.test",))
    live = {"good.test": live_chain("good.test", "leaf_p256_under_p384", "int_p384", "root_p384")}
    r = evaluate(scan, index, live=live, now=NOW)
    assert r.verdict == "fail"
    assert r.headline == "Your website is fixed, but your app isn't."


def test_cloudflare_leaf_pin(index):
    leaf = spki("leaf_p256_under_p384")
    scan = app_with([leaf, spki("root_p384")], domains=("cf.test",))
    live = {"cf.test": live_chain("cf.test", "leaf_p256_under_p384", "int_p384", "root_p384", cloudflare=True)}
    r = evaluate(scan, index, live=live, now=NOW)
    assert codes(r)["CLOUDFLARE_LEAF_PIN"] == "high"


def test_pins_dont_match_live_chain(index):
    scan = app_with([spki("int_p256"), spki("root_p256")], domains=("good.test",))
    live = {"good.test": live_chain("good.test", "leaf_p256_under_p384", "int_p384", "root_p384")}
    r = evaluate(scan, index, live=live, now=NOW)
    assert "PINS_DONT_MATCH_LIVE" in codes(r)


def test_bundled_p256_ca(index):
    scan = ScanInput(input_type="apk", target="t.apk",
                     bundled_certs=[BundledCert("res/raw/ca.pem", describe(cert("root_p256")))])
    r = evaluate(scan, index, now=NOW)
    assert codes(r)["BUNDLED_P256_CA"] == "high"


def test_bundled_expiring_cert(index):
    scan = ScanInput(input_type="apk", target="t.apk",
                     bundled_certs=[BundledCert("assets/old.pem", describe(cert("expired_ca_p384")))])
    r = evaluate(scan, index, now=NOW)
    assert codes(r)["BUNDLED_CERT_EXPIRING"] == "high"


def test_never_says_expire_for_distrust(index):
    for pins in ([spki("int_p256")], [spki("root_p384")]):
        r = evaluate(app_with(pins), index, now=NOW)
        for f in r.findings:
            if f.code.startswith("P256"):
                assert "expire" not in (f.title + f.detail + f.fix).lower()


def test_nsc_helper_roundtrip():
    assert "<pin digest" in nsc_xml("a.test", ["x"])


def test_private_p256_ca_bundle_is_info(index):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    import datetime as dt
    k = ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "NG Development Test"),
                   x509.NameAttribute(NameOID.COMMON_NAME, "Private P256 CA")])
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key())
         .serial_number(1).not_valid_before(dt.datetime(2024, 1, 1)).not_valid_after(dt.datetime(2040, 1, 1))
         .add_extension(x509.BasicConstraints(ca=True, path_length=None), True).sign(k, hashes.SHA256()))
    scan = ScanInput(input_type="apk", target="t.apk", bundled_certs=[BundledCert("res/raw/p.pem", describe(c))])
    r = evaluate(scan, index, now=NOW)
    assert r.verdict == "pass" and codes(r) == {"BUNDLED_PRIVATE_P256_CA": "info"}


def test_ca_names_never_contain_hosts(index):
    leaf = spki("leaf_p256_under_p384")
    scan = app_with([leaf], domains=("cf.test",))
    live = {"cf.test": live_chain("cf.test", "leaf_p256_under_p384", "int_p384", "root_p384", cloudflare=True)}
    r = evaluate(scan, index, live=live, now=NOW)
    assert r.high_count >= 1
    assert all("cf.test" not in n for n in r.ca_names)


def test_evaluate_does_not_mutate_scan(index):
    scan = ScanInput(input_type="apk", target="t.apk")
    evaluate(scan, index, now=NOW)
    evaluate(scan, index, now=NOW)
    assert scan.notes == []


def test_critical_dead_pin_wins_headline(index):
    covered = PinSet(["a.test"], [Pin(spki("expired_ca_p384")), Pin(spki("root_p384"))], "nsc", "x")
    uncovered = PinSet(["b.test"], [Pin(spki("expired_ca_p384"))], "nsc", "y")
    r = evaluate(ScanInput(input_type="apk", target="t.apk", pin_sets=[covered, uncovered]), index, now=NOW)
    assert r.headline == "Your app may already be broken for some users."


def test_www_and_apex_differ(index):
    scan = ScanInput(input_type="domain", target="shop.test",
                     chain=live_chain("shop.test", "leaf_p256_under_p384", "int_p256", "root_p384"),
                     alt_chain=live_chain("www.shop.test", "leaf_p256_under_p384", "int_p384", "root_p384"))
    r = evaluate(scan, index, now=NOW)
    assert r.verdict == "fail"
    assert r.headline.startswith("www.shop.test is fine, but shop.test will show a security warning")
    assert "shop.test" in r.fix and {c["host"] for c in r.live_checks} == {"shop.test", "www.shop.test"}
    assert any("Checked both" in n for n in r.notes)


def test_www_and_apex_both_fine(index):
    scan = ScanInput(input_type="domain", target="shop.test",
                     chain=live_chain("shop.test", "leaf_p256_under_p384", "int_p384", "root_p384"),
                     alt_chain=live_chain("www.shop.test", "leaf_p256_under_p384", "int_p384", "root_p384"))
    r = evaluate(scan, index, now=NOW)
    assert r.verdict == "pass" and r.headline == "Your website is good to go."


def test_only_counterpart_answers(index):
    from pinready.model import LiveChain
    from pinready.scan import finish_domain_scan
    scan = finish_domain_scan(ScanInput(input_type="domain", target="shop.test",
                                        chain=LiveChain(host="shop.test", ok=False, error="refused")),
                              live_chain("www.shop.test", "leaf_p256_under_p384", "int_p256", "root_p384"))
    r = evaluate(scan, index, now=NOW)
    assert r.verdict == "fail" and not r.errors
    assert any("Could not connect to shop.test" in n for n in r.notes)


def test_cloudflare_site_fixes_itself(index):
    scan = ScanInput(input_type="domain", target="cf.test",
                     chain=live_chain("cf.test", "leaf_p256_under_p384", "int_p256", "root_p384", cloudflare=True))
    r = evaluate(scan, index, now=NOW)
    assert r.verdict == "warn" and r.icon == "⏳" and r.critical_count == 0
    assert r.headline == ("Your website is on a certificate that browsers will block, but Cloudflare is "
                          "replacing it automatically by January 15, 2027.")
    assert r.fix.startswith("Nothing to do if you use Cloudflare's managed certificates.")
    assert "January 15, 2027" in r.fix and any(x["key"] == "cloudflare" for x in r.headline_refs)
    assert r.also.startswith("If your app pins this certificate")


def test_non_cloudflare_site_still_fails(index):
    scan = ScanInput(input_type="domain", target="x.test",
                     chain=live_chain("x.test", "leaf_p256_under_p384", "int_p256", "root_p384"))
    r = evaluate(scan, index, now=NOW)
    assert r.verdict == "fail" and r.also is None and "Get a new certificate" in r.fix


def test_cloudflare_apex_plain_www(index):
    scan = ScanInput(input_type="domain", target="shop.test",
                     chain=live_chain("shop.test", "leaf_p256_under_p384", "int_p256", "root_p384", cloudflare=True),
                     alt_chain=live_chain("www.shop.test", "leaf_p256_under_p384", "int_p384", "root_p384"))
    r = evaluate(scan, index, now=NOW)
    assert r.icon == "⏳" and r.headline.startswith("shop.test is on a certificate")


def test_app_server_on_cloudflare_is_not_critical(index):
    scan = ScanInput(input_type="apk", target="a.apk", domains=["api.cf.test"])
    live = {"api.cf.test": live_chain("api.cf.test", "leaf_p256_under_p384", "int_p256", "root_p384", cloudflare=True)}
    r = evaluate(scan, index, live=live, now=NOW)
    assert r.critical_count == 0 and "P256_CA_CHAIN_CLOUDFLARE" in {f.code for f in r.findings}


def test_cloudflare_ip_ranges():
    from pinready.scan.domain import is_cloudflare_ip
    assert is_cloudflare_ip("104.16.132.229") and is_cloudflare_ip("2606:4700::6810:84e5")
    assert not is_cloudflare_ip("93.184.215.14") and not is_cloudflare_ip("garbage")
