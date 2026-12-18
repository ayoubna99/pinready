"""Deterministic evaluator: scan results in, findings + plain-language verdict out.

Pure Python with no network access, so the same code runs in the CLI, the
private API and the browser (Pyodide). Live chains are passed in by the caller.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone

from . import BANNER, __version__
from .certinfo import P256
from .index import CAIndex
from .index.store import KeyMatch
from .model import LiveChain, Pin, PinSet, ScanInput
from .sources import BROWSER_KEYS, SOURCES, refs

CRITICAL, HIGH, INFO = "critical", "high", "info"
APP_TYPES = ("apk", "aab", "ipa", "xml", "dir", "repo")


@dataclass
class Finding:
    severity: str
    code: str
    title: str
    detail: str
    fix: str
    location: str | None = None
    domains: list[str] = field(default_factory=list)
    cas: list[dict] = field(default_factory=list)
    pins: list[str] = field(default_factory=list)
    refs: list[dict] = field(default_factory=list)


@dataclass
class Report:
    tool: str
    version: str
    input_type: str
    target: str
    app_id: str | None
    app_version: str | None
    verdict: str                  # pass | warn | fail | error
    icon: str
    headline: str
    fix: str | None
    headline_refs: list[dict]
    findings: list[Finding]
    critical_count: int
    high_count: int
    ca_names: list[str]
    live_checks: list[dict]
    limits: list[str]
    notes: list[str]
    errors: list[str]
    index: dict
    also: str | None = None       # one extra line under the fix (e.g. "check your app")

    def to_dict(self) -> dict:
        return asdict(self)


# --------------------------------------------------------------------- pins


@dataclass
class PinClass:
    pin: Pin
    role: str                     # p256_ca | ca | live_leaf | live_ca | unknown
    key: KeyMatch | None = None
    curve: str | None = None
    live_host: str | None = None

    @property
    def is_p256_ca(self) -> bool:
        return self.role == "p256_ca"

    @property
    def is_safe_backup(self) -> bool:
        """A pin to a key that is known not to be P-256 and still usable."""
        if self.role == "ca":
            return not self.key.dead
        if self.role in ("live_leaf", "live_ca"):
            return self.curve != P256
        return False

    def label(self) -> str:
        if self.key:
            return self.key.name
        if self.role == "live_leaf":
            return f"leaf key of {self.live_host}"
        if self.role == "live_ca":
            return f"CA key in the chain of {self.live_host}"
        return "unidentified key"


def classify(pin: Pin, index: CAIndex, live: list[LiveChain]) -> PinClass:
    key: KeyMatch | None = None
    if pin.kind == "spki":
        key = index.key(pin.value)
    elif pin.kind == "cert_hex":
        e = index.by_cert_hex(pin.value)
        key = index.key_for_cert(e) if e else None
    elif pin.kind == "cert_b64":
        e = index.by_cert_b64(pin.value)
        key = index.key_for_cert(e) if e else None
    if key:
        return PinClass(pin, "p256_ca" if key.is_p256 else "ca", key, key.curve)
    for lc in live:
        if lc.leaf and pin.value in (lc.leaf["spki_sha256_b64"], lc.leaf["cert_sha256_hex"]):
            return PinClass(pin, "live_leaf", None, lc.leaf["curve"], lc.host)
        for ca in lc.cas:
            if pin.value in (ca["spki_sha256_b64"], ca["cert_sha256_hex"]):
                # Not in CCADB: a private CA, which browsers and OSes do not distrust.
                return PinClass(pin, "live_ca", None, ca["curve"], lc.host)
    return PinClass(pin, "unknown")


def _ca_dict(pc: PinClass) -> dict:
    if pc.key:
        return {**pc.key.to_dict(), "known": True}
    return {"name": pc.label(), "curve": pc.curve, "spki_sha256_b64": pc.pin.value, "known": False}


def _set_label(ps: PinSet) -> str:
    if ps.domains:
        d = ", ".join(ps.domains[:3]) + (" …" if len(ps.domains) > 3 else "")
        return d
    return "pins found in the app's code (domain unknown)"


def _expired(ps: PinSet, now: datetime) -> bool:
    if not ps.expiration:
        return False
    try:
        return datetime.strptime(ps.expiration[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc) < now
    except ValueError:
        return False


def _hosts_for(ps: PinSet, live: dict[str, LiveChain]) -> list[LiveChain]:
    return [live[d] for d in ps.domains if d in live and live[d].ok]


# ----------------------------------------------------------------- evaluate


def evaluate(scan: ScanInput, index: CAIndex, live: dict[str, LiveChain] | None = None,
             now: datetime | None = None, index_notes: list[str] | None = None) -> Report:
    now = now or datetime.now(timezone.utc)
    live = live or {}
    findings: list[Finding] = []
    browser_refs = refs(*BROWSER_KEYS)

    site_chains = [lc for lc in (scan.chain, scan.alt_chain) if lc and lc.ok] if scan.input_type == "domain" else []
    both = len(site_chains) == 2
    for lc in site_chains:
        findings += _chain_findings(lc, index, app=False, name=lc.host if both else None)

    for ps in scan.pin_sets:
        findings += _pinset_findings(ps, index, _hosts_for(ps, live), live, now)

    findings += _bundled_findings(scan, index, now)

    # App domains checked live: the server side matters to the app too.
    if scan.input_type != "domain":
        for host, lc in sorted(live.items()):
            if lc.ok:
                findings += _chain_findings(lc, index, app=True)

    findings = _dedupe(findings)
    order = {CRITICAL: 0, HIGH: 1, INFO: 2}
    findings.sort(key=lambda f: order[f.severity])
    crit = sum(1 for f in findings if f.severity == CRITICAL)
    high = sum(1 for f in findings if f.severity == HIGH)
    if scan.errors and not scan.pin_sets and not scan.bundled_certs and not site_chains:
        verdict = "error"
    else:
        verdict = "fail" if crit else "warn" if high else "pass"
    icon, headline, fix, hrefs = _headline(scan, findings, verdict, live, browser_refs)
    also = None
    if scan.input_type == "domain" and any(f.code == "P256_CA_CHAIN_CLOUDFLARE" for f in findings):
        also = "If your app pins this certificate, it will break when Cloudflare swaps it."

    ca_names = sorted({c["name"][:128] for f in findings if f.severity in (CRITICAL, HIGH)
                       for c in f.cas if c.get("known") and c.get("name")})[:20]
    limits = list(scan.limits)
    notes = list(scan.notes)
    if verdict != "error" and scan.input_type in APP_TYPES and not any(ps.pins for ps in scan.pin_sets):
        notes.append("No certificate pins found: the app trusts the system's certificate store and "
                     "follows the operating system's trust updates.")
    if both:
        notes.append(f"Checked both {site_chains[0].host} and {site_chains[1].host}: they are separate "
                     f"servers and can have different certificates.")
    if any(ps.source == "code" and len(ps.pins) > 1 for ps in scan.pin_sets):
        limits.append("Pins found in code are checked as one group because the server each pin belongs to "
                      "can't be read; a backup pin may belong to a different server.")
    return Report(
        tool=BANNER, version=__version__, input_type=scan.input_type, target=scan.target,
        app_id=scan.app_id, app_version=scan.app_version, verdict=verdict, icon=icon,
        headline=headline, fix=fix, headline_refs=hrefs, findings=findings,
        critical_count=crit, high_count=high, ca_names=ca_names,
        live_checks=[_live_summary(lc, index) for lc in (site_chains if both else live.values())],
        limits=limits, notes=notes + list(index_notes or []), errors=list(scan.errors),
        index={"generated_at": index.generated_at, "origin": index.origin},
        also=also,
    )


def _pinset_findings(ps: PinSet, index: CAIndex, hosts: list[LiveChain],
                     live: dict[str, LiveChain], now: datetime) -> list[Finding]:
    out: list[Finding] = []
    if not ps.pins:
        return out
    classes = [classify(p, index, hosts) for p in ps.pins]
    where = _set_label(ps)
    loc = ps.location
    p256 = [c for c in classes if c.is_p256_ca]
    dead = [c for c in classes if c.key and c.key.dead]
    backups = [c for c in classes if c.is_safe_backup]
    unknown = [c for c in classes if c.role == "unknown"]
    live_ok = [c for c in classes if c.key and not c.key.dead or c.role in ("live_leaf", "live_ca")]

    if _expired(ps, now):
        out.append(Finding(INFO, "PINSET_EXPIRED",
                           f"These pins are no longer enforced ({where}).",
                           f"The pin-set expired on {ps.expiration}; Android stops enforcing pins after "
                           f"their expiration date, so they cannot break connections.",
                           "Remove or refresh the expired pin-set in your next update.", loc, ps.domains,
                           [_ca_dict(c) for c in classes if c.key], [c.pin.value for c in classes]))
        return out

    unknown_note = (f" {len(unknown)} other pin(s) in this set could not be identified; if one is a backup "
                    f"to your own non-P-256 key, you are covered." if unknown else "")
    crit_here = False
    if p256 and not backups:
        crit_here = True
        names = ", ".join(sorted({c.label() for c in p256}))
        out.append(Finding(
            CRITICAL, "P256_CA_PIN_NO_BACKUP",
            "Your app will stop connecting when your server switches certificates.",
            f"The app pins {names}, a CA key on the P-256 curve, for {where}. P-256 CA keys stop being "
            f"used for new certificates from {SOURCES['cloudflare'].label} (Cloudflare) and "
            f"{SOURCES['apple_policy'].label} (Apple policy), and browsers and Apple platforms reject them "
            f"from {SOURCES['chrome'].label}. Once your server's certificate comes from a new CA key, "
            f"no pin matches and the app cannot connect.{unknown_note}",
            "Ship an app update with the new pin before your server changes its certificate.",
            loc, ps.domains, [_ca_dict(c) for c in p256], [c.pin.value for c in p256],
            refs("cloudflare", "apple_policy", *BROWSER_KEYS)))
    if dead:
        names = ", ".join(sorted({f"{c.label()} ({c.key.status})" for c in dead}))
        covered = any(c for c in live_ok if c not in dead)
        crit_here = crit_here or not covered
        out.append(Finding(
            HIGH if covered else CRITICAL, "DEAD_CA_PIN",
            "Your app pins a certificate authority that is no longer valid." if covered
            else "Your app may already be broken for some users.",
            f"The app pins {names} for {where}. No valid certificate can chain to it any more"
            + (", but other pins in the same set still work." if covered else
               ", so connections that depend on this pin fail."),
            "Remove the old pin in your next app update." if covered
            else "Ship an app update that pins a current certificate key.",
            loc, ps.domains, [_ca_dict(c) for c in dead], [c.pin.value for c in dead]))
    if len(ps.pins) == 1 and not crit_here:
        c = classes[0]
        out.append(Finding(
            HIGH, "SINGLE_PIN",
            "Your app could stop connecting when your server's certificate is renewed.",
            f"Only one pin ({c.label()}) protects {where}. If that key changes, there is no backup "
            f"pin and the app cannot connect.",
            "Add a backup pin in your next app update.",
            loc, ps.domains, [_ca_dict(c)] if c.key or c.curve else [], [c.pin.value]))
    for c in classes:
        if c.role == "live_leaf" and c.live_host in live and live[c.live_host].cloudflare:
            out.append(Finding(
                HIGH, "CLOUDFLARE_LEAF_PIN",
                "Your app could stop connecting when your server's certificate is renewed.",
                f"The app pins the leaf key of {c.live_host}, which is served by Cloudflare. Cloudflare "
                f"reissues managed certificates with new P-384 keys by {SOURCES['cloudflare'].label}, "
                f"so this pin will stop matching.",
                "Pin a CA key with a backup instead, and ship the update before January 15.",
                loc, [c.live_host], [], [c.pin.value], refs("cloudflare")))
    # Server already moved: none of the pins match today's chain.
    for lc in hosts:
        if lc.verified and all(c.role == "unknown" or (c.key and not _key_in_chain(c, lc)) for c in classes) \
                and any(c.key for c in classes):
            out.append(Finding(
                HIGH, "PINS_DONT_MATCH_LIVE",
                f"None of the app's pins match the certificate {lc.host} uses today.",
                f"The server's current chain ({_chain_names(lc)}) contains none of the pinned keys. "
                f"Unless another pin is a key we could not see, connections from this app to "
                f"{lc.host} may already be failing.",
                "Check the pins against your server's current certificate chain.",
                loc, [lc.host], [], [c.pin.value for c in classes]))
    return out


def _key_in_chain(c: PinClass, lc: LiveChain) -> bool:
    keys = {ca["spki_sha256_b64"] for ca in lc.cas}
    if lc.leaf:
        keys.add(lc.leaf["spki_sha256_b64"])
    return c.key.spki_sha256_b64 in keys


def _chain_names(lc: LiveChain) -> str:
    return " → ".join([lc.leaf.get("subject_cn") or "leaf"] + [c.get("subject_cn") or "?" for c in lc.cas]) \
        if lc.leaf else "unknown"


def _chain_findings(lc: LiveChain, index: CAIndex, app: bool, name: str | None = None) -> list[Finding]:
    out: list[Finding] = []
    if not lc.ok:
        return out
    subject = f"Your app's server {lc.host}" if app else name or "Your website"
    in_path = [c for c in lc.cas if c["curve"] == P256 and c.get("in_verified_path") is not False]
    extra = [c for c in lc.cas if c["curve"] == P256 and c.get("in_verified_path") is False]
    p256_roots = [c for c in in_path if c.get("self_signed") or _index_type(index, c) == "root"]

    def ca(c):
        e = index.by_cert_hex(c["cert_sha256_hex"])
        return {"name": c.get("subject_cn"), "owner": e["ca_owner"] if e else None,
                "spki_sha256_b64": c["spki_sha256_b64"], "cert_sha256_hex": c["cert_sha256_hex"],
                "curve": c["curve"], "ca_type": (e or {}).get("ca_type"), "known": bool(e)}

    if in_path and lc.cloudflare and not p256_roots:
        # Cloudflare reissues its managed certificates on P-384 keys by January 15, 2027.
        names = ", ".join(c.get("subject_cn") or "?" for c in in_path)
        who = (f"Your app's server {lc.host}" if app else name or "Your website")
        out.append(Finding(
            HIGH, "P256_CA_CHAIN_CLOUDFLARE",
            f"{who} is on a certificate that browsers will block, but Cloudflare is replacing it "
            f"automatically by {SOURCES['cloudflare'].label}.",
            f"The certificate chain of {lc.host} includes {names}, a CA key on the P-256 curve, which Chrome, "
            f"Edge, Firefox and Apple platforms reject from {SOURCES['chrome'].label}. {lc.host} is served by "
            f"Cloudflare, which reissues its managed certificates with P-384 keys by "
            f"{SOURCES['cloudflare'].label}. If you uploaded your own certificate to Cloudflare instead, "
            f"get a new one before March 15.",
            f"Nothing to do if {lc.host + ' uses' if app else 'you use'} Cloudflare's managed certificates. "
            f"Check again after {SOURCES['cloudflare'].label}.",
            lc.host, [lc.host], [ca(c) for c in in_path], [], refs("cloudflare", *BROWSER_KEYS)))
        in_path = []
    if in_path:
        names = ", ".join(c.get("subject_cn") or "?" for c in in_path)
        windows = (f" Windows stops trusting P-256 root certificates on {SOURCES['windows_roots'].label}, "
                   f"so it fails there first." if p256_roots else "")
        out.append(Finding(
            CRITICAL, "P256_CA_CHAIN",
            (f"{subject} will show a security warning starting {SOURCES['chrome'].label}."),
            f"The certificate chain of {lc.host} includes {names}, a CA key on the P-256 curve. "
            f"Chrome, Edge, Firefox and Apple platforms reject any chain with a P-256 CA key from "
            f"{SOURCES['chrome'].label}.{windows}",
            f"Get a new certificate before {'February 23' if p256_roots else 'March 15'}"
            f"{' for ' + lc.host + ' (if you do not run it, its owner has to)' if app else ''}"
            f"{' for ' + lc.host if name else ''}.",
            lc.host, [lc.host], [ca(c) for c in in_path], [],
            refs(*BROWSER_KEYS, *(("windows_roots",) if p256_roots else ()))))
    if extra:
        out.append(Finding(
            HIGH, "P256_CA_EXTRA_CERT",
            f"{subject} sends an extra certificate that clients will reject.",
            f"{lc.host} sends {', '.join(c.get('subject_cn') or '?' for c in extra)} (P-256 CA key) even though "
            f"it is not needed to verify the chain. Clients that build their path through it will fail "
            f"from {SOURCES['chrome'].label}.",
            "Remove the extra certificate from your server's chain.",
            lc.host, [lc.host], [ca(c) for c in extra], [], refs(*BROWSER_KEYS)))
    if lc.leaf and lc.leaf["curve"] == P256 and not in_path:
        out.append(Finding(
            INFO, "P256_LEAF_OK",
            f"{lc.host} uses a P-256 key for its own certificate — that is fine.",
            "Only CA keys on P-256 are being distrusted. A P-256 leaf key under a non-P-256 CA is not "
            "blocked by browsers.",
            "Nothing to do.", lc.host, [lc.host], [], []))
    return out


def _index_type(index: CAIndex, c: dict) -> str | None:
    e = index.by_cert_hex(c["cert_sha256_hex"])
    return e["ca_type"] if e else None


def _bundled_findings(scan: ScanInput, index: CAIndex, now: datetime) -> list[Finding]:
    out: list[Finding] = []
    soon = now + timedelta(days=365)
    for bc in scan.bundled_certs:
        info = bc.info
        known = index.by_cert_hex(info["cert_sha256_hex"])
        is_ca = bool(info.get("is_ca")) or bool(known)
        if not (is_ca or bc.trust_anchor):
            continue
        name = info.get("subject_cn") or info.get("subject") or "certificate"
        cad = {"name": name, "owner": known["ca_owner"] if known else info.get("subject_o"),
               "spki_sha256_b64": info["spki_sha256_b64"], "cert_sha256_hex": info["cert_sha256_hex"],
               "curve": info["curve"], "status": known["status"] if known else None, "known": bool(known)}
        if is_ca and info["curve"] == P256 and not known:
            out.append(Finding(
                INFO, "BUNDLED_PRIVATE_P256_CA",
                "Your app ships a private P-256 certificate authority — browsers don't distrust those.",
                f"{bc.location} contains {name}, a CA with a P-256 key that is not in any public trust store. "
                f"The 2027 changes only affect publicly trusted CAs, so it keeps working where your app trusts it.",
                "Nothing to do for 2027.", bc.location, [], [cad], []))
        elif is_ca and info["curve"] == P256:
            out.append(Finding(
                HIGH, "BUNDLED_P256_CA",
                "Your app ships a certificate authority that will be distrusted.",
                f"{bc.location} contains {name}, a CA certificate with a P-256 key. Certificates issued "
                f"under it are rejected by browsers and Apple platforms from {SOURCES['chrome'].label}, and "
                f"no new certificates will be issued under P-256 CA keys.",
                "Replace the bundled certificate with a non-P-256 CA in your next app update.",
                bc.location, [], [cad], [], refs("apple_policy", *BROWSER_KEYS)))
        try:
            na = datetime.strptime(info["not_after"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except (KeyError, ValueError):
            continue
        if na < soon:
            past = na < now
            out.append(Finding(
                HIGH, "BUNDLED_CERT_EXPIRING",
                f"A certificate your app ships {'expired' if past else 'expires'} on {na:%B %d, %Y}.",
                f"{bc.location} contains {name}, valid until {na:%Y-%m-%d}."
                + (" It is a trust anchor in your network security config." if bc.trust_anchor else ""),
                "Ship an update with a renewed certificate before it runs out.",
                bc.location, [], [cad], []))
    return out


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen, out = set(), []
    for f in findings:
        k = (f.code, f.location, tuple(f.domains), tuple(f.pins), tuple(c.get("name") or "" for c in f.cas))
        if k not in seen:
            seen.add(k)
            out.append(f)
    return out


def _live_summary(lc: LiveChain, index: CAIndex) -> dict:
    p256 = [c.get("subject_cn") for c in lc.cas if c["curve"] == P256 and c.get("in_verified_path") is not False]
    return {"host": lc.host, "ok": lc.ok, "error": lc.error, "cloudflare": lc.cloudflare,
            "chain": _chain_names(lc), "p256_ca_in_chain": p256,
            "leaf_curve": lc.leaf["curve"] if lc.leaf else None}


# ------------------------------------------------------------------ headline


def _headline(scan: ScanInput, findings: list[Finding], verdict: str, live: dict[str, LiveChain],
              browser_refs: list[dict]):
    codes: dict[str, Finding] = {}
    for f in findings:  # sorted critical first, so the most severe finding per code wins
        if f.severity in (CRITICAL, HIGH):
            codes.setdefault(f.code, f)
    crit = [f for f in findings if f.severity == CRITICAL]
    if scan.input_type == "domain":
        if verdict == "error":
            return "⚠️", "We couldn't check your website.", "Make sure the address is right and the site is reachable.", []
        f = codes.get("P256_CA_CHAIN")
        hosts = [lc.host for lc in (scan.chain, scan.alt_chain) if lc and lc.ok]
        bad = sorted({fd.location for fd in findings if fd.code == "P256_CA_CHAIN"})
        waiting = sorted({fd.location for fd in findings if fd.code == "P256_CA_CHAIN_CLOUDFLARE"})
        if f and len(hosts) == 2 and len(bad) == 1 and not waiting:
            good = next(h for h in hosts if h != bad[0])
            win = any(r["key"] == "windows_roots" for r in f.refs)
            when = SOURCES["windows_roots"].label if win else SOURCES["chrome"].label
            return ("❌", f"{good} is fine, but {bad[0]} will show a security warning starting {when}.",
                    f"Get a new certificate for {bad[0]} before {'February 23' if win else 'March 15'}.",
                    refs("windows_roots", *BROWSER_KEYS) if win else browser_refs)
        if f:
            if any(r["key"] == "windows_roots" for r in f.refs):
                return ("❌", f"Your website will stop working on Windows on {SOURCES['windows_roots'].label}, "
                              f"and will show a security warning in browsers starting {SOURCES['chrome'].label}.",
                        "Get a new certificate before February 23.", refs("windows_roots", *BROWSER_KEYS))
            return ("❌", f"Your website will show a security warning starting {SOURCES['chrome'].label}.",
                    "Get a new certificate before March 15.", browser_refs)
        if waiting and not f:
            who = waiting[0] if len(hosts) == 2 and len(waiting) == 1 else "Your website"
            return ("⏳", f"{who} is on a certificate that browsers will block, but Cloudflare is replacing it "
                          f"automatically by {SOURCES['cloudflare'].label}.",
                    f"Nothing to do if you use Cloudflare's managed certificates. "
                    f"Check again after {SOURCES['cloudflare'].label}.", refs("cloudflare", *BROWSER_KEYS))
        if "P256_CA_EXTRA_CERT" in codes:
            f = codes["P256_CA_EXTRA_CERT"]
            return "⚠️", f.title, f.fix, browser_refs
        return "✅", "Your website is good to go.", None, []

    if verdict == "error" and scan.input_type == "repo":
        return "⚠️", "We couldn't check this repository.", "See the error below. You can also clone it and pass the folder.", []
    if verdict == "error" and scan.input_type == "dir":
        return "⚠️", "We couldn't check this folder.", "See the error below.", []
    if verdict == "error":
        return "⚠️", "We couldn't read this file.", "Check that it is a valid .apk, .aab, .ipa or network security config.", []
    app_crit = [f for f in crit if f.code not in ("P256_CA_CHAIN",)]
    live_ok = [lc for lc in live.values() if lc.ok]
    if app_crit and live_ok and "P256_CA_CHAIN" not in codes:
        top = app_crit[0]
        return "⚠️", "Your website is fixed, but your app isn't.", top.fix, top.refs
    if "DEAD_CA_PIN" in codes and codes["DEAD_CA_PIN"].severity == CRITICAL:
        f = codes["DEAD_CA_PIN"]
        return "❌", f.title, f.fix, f.refs
    if "P256_CA_PIN_NO_BACKUP" in codes:
        f = codes["P256_CA_PIN_NO_BACKUP"]
        return "❌", f.title, f.fix, f.refs
    if "P256_CA_CHAIN" in codes:
        f = codes["P256_CA_CHAIN"]
        return "❌", f"Your app's server will be rejected starting {SOURCES['chrome'].label}.", f.fix, f.refs
    if verdict == "warn":
        highs = [f for f in findings if f.severity == HIGH]
        renew = [f for f in highs if f.code in ("SINGLE_PIN", "CLOUDFLARE_LEAF_PIN")]
        top = renew[0] if renew else highs[0]
        return "⚠️", top.title, top.fix, top.refs
    return "✅", "Your app is good to go.", None, []
