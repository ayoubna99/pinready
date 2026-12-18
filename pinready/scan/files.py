"""Plain files: network_security_config.xml, Info.plist, PEM/DER, and source trees."""

from __future__ import annotations

import os
import plistlib
from pathlib import Path

from ..index import CAIndex
from ..model import PinSet, ScanInput
from .axml import is_axml, parse_axml
from .certs import CERT_EXT, certs_from_bytes
from .ios import pinsets_from_plist
from .nsc import is_nsc, parse_nsc
from .strings import PinCollector
from .xmltree import parse_text_xml

SKIP_DIRS = {".git", "node_modules", "build", "dist", ".gradle", "Pods", ".venv", "venv",
             "__pycache__", ".idea", "DerivedData", ".dart_tool", "vendor", "target"}
SOURCE_EXT = (".kt", ".java", ".dart", ".swift", ".m", ".mm", ".ts", ".tsx", ".js", ".jsx", ".cs",
              ".go", ".rs", ".py", ".json", ".yaml", ".yml", ".gradle", ".kts", ".properties", ".xcconfig")
MAX_FILES = 20_000
MAX_FILE = 5 * 1024 * 1024


def _xml(out: ScanInput, data: bytes, loc: str) -> bool:
    """Text XML, or compiled (AXML) XML copied out of an APK."""
    try:
        root = parse_axml(data) if is_axml(data) else parse_text_xml(data)
    except Exception:
        return False
    if is_nsc(root):
        sets, anchors, domains = parse_nsc(root, loc)
        out.pin_sets.extend(sets)
        out.domains.extend(domains)
        if anchors:
            out.custom_trust_anchors = True
        return True
    return False


def _plist(out: ScanInput, data: bytes, loc: str) -> bool:
    try:
        pl = plistlib.loads(data)
    except Exception:
        return False
    if isinstance(pl, dict):
        sets = pinsets_from_plist(pl, loc)
        out.pin_sets.extend(sets)
        out.domains.extend(d for s in sets for d in s.domains)
        return bool(sets)
    return False


def scan_file(path: Path, index: CAIndex, data: bytes | None = None) -> ScanInput:
    data = data if data is not None else path.read_bytes()
    low = path.name.lower()
    if low.endswith(CERT_EXT) or b"-----BEGIN CERTIFICATE-----" in data[:4096]:
        out = ScanInput(input_type="pem", target=path.name)
        out.bundled_certs.extend(certs_from_bytes(data, path.name))
        if not out.bundled_certs:
            out.errors.append("No certificate found in the file.")
        return out
    out = ScanInput(input_type="xml", target=path.name)
    if low.endswith(".plist"):
        _plist(out, data, path.name)
    elif not _xml(out, data, path.name):
        out.errors.append("Not a network_security_config file (root element must be <network-security-config>).")
    out.domains = sorted(set(out.domains))
    return out


def scan_dir(root: Path, index: CAIndex) -> ScanInput:
    out = ScanInput(input_type="dir", target=str(root))
    collector = PinCollector(index)
    count = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            count += 1
            if count > MAX_FILES:
                out.limits.append(f"Stopped after {MAX_FILES:,} files.")
                break
            p = Path(dirpath) / fn
            rel = str(p.relative_to(root))
            low = fn.lower()
            try:
                if p.is_symlink() or p.stat().st_size > MAX_FILE:
                    continue
                if low.endswith(CERT_EXT):
                    out.bundled_certs.extend(certs_from_bytes(p.read_bytes(), rel))
                elif low.endswith(".xml"):
                    data = p.read_bytes()
                    if b"network-security-config" in data:
                        _xml(out, data, rel)
                elif low.endswith(".plist"):
                    data = p.read_bytes()
                    if b"NSPinnedDomains" in data or b"TSKConfiguration" in data:
                        _plist(out, data, rel)
                elif low.endswith(SOURCE_EXT):
                    collector.scan(p.read_bytes(), rel)
            except OSError as e:
                out.limits.append(f"Could not read {rel} ({type(e).__name__}).")
        else:
            continue
        break
    declared = {p.value for s in out.pin_sets for p in s.pins}
    loose = [p for p in collector.result() if p.value not in declared]
    if loose:
        out.pin_sets.append(PinSet(domains=[], pins=loose, source="code",
                                   location=", ".join(sorted({p.locations[0] for p in loose}))[:300]))
    out.domains = sorted(set(out.domains))
    out.limits.append("Pins built at runtime or loaded from a server cannot be seen in source.")
    return out
