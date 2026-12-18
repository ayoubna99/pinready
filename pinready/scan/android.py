"""APK / AAB (and .xapk / .apks split bundles) scanner."""

from __future__ import annotations

import re

from ..index import CAIndex
from ..model import ScanInput
from .axml import is_axml, parse_axml
from .certs import CERT_EXT, certs_from_bytes
from .nsc import is_nsc, parse_nsc
from .protoxml import parse_proto_xml
from .strings import PinCollector
from .zipsafe import MAX_UNCOMPRESSED, SafeZip, UnsafeArchive

MAX_STRING_SCAN = 150 * 1024 * 1024
MAX_XML = 4 * 1024 * 1024
MAX_NESTED_APKS = 64

TEXT_ASSET_EXT = (".js", ".json", ".bundle", ".hbc", ".txt", ".cfg", ".conf", ".properties", ".xml", ".yaml", ".yml")


def _kind(name: str, aab: bool) -> str | None:
    n = name.lower()
    parts = n.split("/")
    base = parts[-1]
    if aab:
        parts = parts[1:]  # drop module dir (base/, feature/)
        if parts[:1] == ["root"]:
            parts = parts[1:]
    top = parts[0] if parts else ""
    if re.fullmatch(r"classes\d*\.dex", base) and (top == base or top == "dex"):
        return "dex"
    if top == "lib" and base.endswith(".so"):
        return "native"
    if top == "assets":
        if base.endswith(CERT_EXT):
            return "cert"
        if base == "index.android.bundle" or base.endswith(TEXT_ASSET_EXT):
            return "text"
        return None
    if top == "res":
        if len(parts) > 2 and parts[1].startswith("raw"):
            return "raw"
        if base.endswith(CERT_EXT):
            return "cert"
        if base.endswith((".xml", ".pb")) or "." not in base:
            return "xml"
        return None
    if base in ("resources.arsc", "resources.pb"):
        return "text"
    if base.endswith(CERT_EXT):
        return "cert"
    return None


def scan_android(data_or_path, name: str, index: CAIndex) -> ScanInput:
    lower = name.lower()
    input_type = "aab" if lower.endswith(".aab") else "apk"
    out = ScanInput(input_type=input_type, target=name)
    collector = PinCollector(index)
    try:
        with SafeZip(data_or_path, name) as z:
            nested = [n for n in z.names() if n.lower().endswith(".apk")]
            if lower.endswith((".xapk", ".apks")) or (nested and not z.has("AndroidManifest.xml")):
                if len(nested) > MAX_NESTED_APKS:
                    raise UnsafeArchive(f"bundle contains too many APKs ({len(nested)})")
                budget = MAX_UNCOMPRESSED  # one expansion budget across all inner APKs
                for n in nested:
                    with SafeZip(z.read(n), n) as inner:
                        budget -= sum(i.file_size for i in inner.infos)
                        if budget < 0:
                            raise UnsafeArchive("bundle expands beyond the size limit")
                        _scan_zip(inner, out, collector, index, aab=False, prefix=f"{n}!/")
            else:
                aab = z.has("base/manifest/AndroidManifest.xml") or input_type == "aab"
                out.input_type = "aab" if aab else "apk"
                _scan_zip(z, out, collector, index, aab=aab, prefix="")
    except UnsafeArchive as e:
        out.errors.append(f"Could not read {name}: {e}")
        return out
    _finish(out, collector)
    return out


def _parse_xml(data: bytes, aab: bool):
    if is_axml(data):
        return parse_axml(data)
    if aab:
        return parse_proto_xml(data)
    return None


def _scan_zip(z: SafeZip, out: ScanInput, collector: PinCollector, index: CAIndex,
              aab: bool, prefix: str) -> None:
    manifest_name = "base/manifest/AndroidManifest.xml" if aab else "AndroidManifest.xml"
    if z.has(manifest_name):
        try:
            m = _parse_xml(z.read(manifest_name, MAX_XML), aab)
            if m is not None and out.app_id is None:
                out.app_id = m.attr("package")
                out.app_version = m.attr("versionName") or m.attr("versionCode")
                app = next(iter(m.iter("application")), None)
                if app is not None and app.attr("networkSecurityConfig"):
                    out.notes.append("Manifest declares a network security config.")
        except Exception as e:
            out.limits.append(f"Could not read the app manifest ({type(e).__name__}); app name unknown.")

    anchor_refs: list[str] = []
    raw_certs = []
    scanned = 0
    skipped = 0
    for n in z.names():
        kind = _kind(n, aab)
        if kind is None or n == manifest_name:
            continue
        loc = prefix + n
        size = z.size(n)
        try:
            if kind == "xml":
                if size > MAX_XML:
                    continue
                data = z.read(n, MAX_XML)
                try:
                    root = _parse_xml(data, aab)
                except Exception:
                    root = None
                if root is not None and is_nsc(root):
                    sets, anchors, domains = parse_nsc(root, loc)
                    out.pin_sets.extend(sets)
                    anchor_refs.extend(anchors)
                    out.domains.extend(domains)
                continue
            if kind in ("cert", "raw"):
                found = certs_from_bytes(z.read(n, 1024 * 1024), loc) if size <= 1024 * 1024 else []
                out.bundled_certs.extend(found)
                if kind == "raw":
                    raw_certs.extend(found)
                    if not found and size <= 4 * 1024 * 1024:
                        collector.scan(z.read(n), loc)
                continue
            if scanned + size > MAX_STRING_SCAN:
                skipped += 1
                continue
            scanned += size
            collector.scan(z.read(n), loc)
        except Exception as e:
            out.limits.append(f"Could not read {loc} ({type(e).__name__}).")

    if skipped:
        out.limits.append(f"Scanned the first {scanned // (1024 * 1024)} MB of code and assets; "
                          f"{skipped} larger file(s) were not searched for pins.")
    if anchor_refs:
        out.custom_trust_anchors = True
        named = {a.split("/")[-1] for a in anchor_refs if not a.startswith("@0x")}
        for bc in raw_certs:
            stem = bc.location.rsplit("/", 1)[-1].split(".")[0]
            if not named or stem in named:
                bc.trust_anchor = True


def _finish(out: ScanInput, collector: PinCollector) -> None:
    from ..model import PinSet

    nsc_values = {p.value for s in out.pin_sets for p in s.pins}
    loose = [p for p in collector.result() if p.value not in nsc_values]
    if loose:
        out.pin_sets.append(PinSet(domains=[], pins=loose, source="code",
                                   location=", ".join(sorted({loc for p in loose for loc in p.locations[:1]}))[:300]))
    if collector.sha1_pins:
        out.notes.append(f"Found {collector.sha1_pins} SHA-1 pin(s); those are not checked.")
    out.domains = sorted(set(out.domains))
    out.limits.append("Pins hidden by obfuscation, encryption or runtime download cannot be seen.")
