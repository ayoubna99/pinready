"""Plain files: network_security_config.xml, Info.plist, PEM/DER, and source trees."""

from __future__ import annotations

import os
import plistlib
import re
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path

from ..index import CAIndex
from ..model import PinSet, ScanInput
from .axml import is_axml, parse_axml
from .certs import CERT_EXT, certs_from_bytes
from .ios import pinsets_from_plist
from .nsc import is_nsc, parse_nsc
from .strings import PinCollector
from .xmltree import parse_text_xml
from .zipsafe import SafeZip, UnsafeArchive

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


# Code in these folders does not ship in the app, so pins found there are not counted.
TEST_DIRS = {"test", "tests", "__tests__", "androidtest", "testdata", "test-data", "testfixtures",
             "fixtures", "__fixtures__", "spec", "specs", "sample", "samples", "example", "examples",
             "demo", "demos", "benchmark", "benchmarks", "e2e", "testing"}
# A file with this many CA keys or certificates is a CA list or trust store, not a pin set.
CA_LIST_MIN = 20

Entry = tuple[str, int, Callable[[], bytes]]


_CAMEL_TEST = re.compile(r"[a-z0-9]Tests?$")  # Gradle/KMP source sets: androidTest, jvmTest, commonTest
_TOKENS = re.compile(r"[-_. ]+")
_COMMENT = re.compile(rb"^\s*(?://|/\*|\*|#|--|<!--)")


def _is_test_dir(name: str) -> bool:
    low = name.lower()
    if low in TEST_DIRS or _CAMEL_TEST.search(name):
        return True
    # android-test, android-test-app, regression-tests, sample_app, ...
    return any(t in TEST_DIRS for t in _TOKENS.split(low))


def _is_test_path(rel: str) -> bool:
    return any(_is_test_dir(x) for x in rel.replace("\\", "/").split("/")[:-1])


def _split_comments(data: bytes) -> tuple[bytes, bytes]:
    """(code, comments) of a text source file. Pins in comments are documentation examples."""
    code, comments = [], []
    for line in data.splitlines():
        (comments if _COMMENT.match(line) else code).append(line)
    return b"\n".join(code), b"\n".join(comments)


def _skip_dir(name: str) -> bool:
    return name in SKIP_DIRS or name.startswith(".")


def scan_entries(out: ScanInput, entries: Iterable[Entry], index: CAIndex) -> None:
    """Scan a source tree given as (relative path, size, read) entries: a folder or a repo archive."""
    collector = PinCollector(index)
    ignored_files: list[str] = []
    comment_files: list[str] = []
    ca_lists: list[str] = []
    count = 0
    for rel, size, read in entries:
        count += 1
        if count > MAX_FILES:
            out.limits.append(f"Stopped after {MAX_FILES:,} files.")
            break
        if size > MAX_FILE:
            continue
        low = rel.lower()
        is_test = _is_test_path(rel)
        try:
            if low.endswith(CERT_EXT):
                certs = certs_from_bytes(read(), rel)
                if len(certs) >= CA_LIST_MIN:
                    ca_lists.append(rel)
                elif is_test:
                    if certs:
                        ignored_files.append(rel)
                else:
                    out.bundled_certs.extend(certs)
            elif low.endswith(".xml"):
                data = read()
                if b"network-security-config" in data:
                    if is_test:
                        ignored_files.append(rel)
                    else:
                        _xml(out, data, rel)
            elif low.endswith(".plist"):
                data = read()
                if b"NSPinnedDomains" in data or b"TSKConfiguration" in data:
                    if is_test:
                        ignored_files.append(rel)
                    else:
                        _plist(out, data, rel)
            elif low.endswith(SOURCE_EXT):
                code, comments = _split_comments(read())
                found = PinCollector(index)
                found.scan(code, rel)
                pins = found.result()
                if len(pins) >= CA_LIST_MIN:
                    ca_lists.append(rel)
                elif is_test:
                    if pins:
                        ignored_files.append(rel)
                else:
                    collector.merge(found)
                    in_comment = PinCollector(index)
                    in_comment.scan(comments, rel)
                    if in_comment.result():
                        comment_files.append(rel)
        except (OSError, UnsafeArchive) as e:
            out.limits.append(f"Could not read {rel} ({type(e).__name__}).")
    declared = {p.value for s in out.pin_sets for p in s.pins}
    loose = [p for p in collector.result() if p.value not in declared]
    if loose:
        out.pin_sets.append(PinSet(domains=[], pins=loose, source="code",
                                   location=", ".join(sorted({p.locations[0] for p in loose}))[:300]))
    out.domains = sorted(set(out.domains))
    if ignored_files:
        shown = ", ".join(sorted(ignored_files)[:3]) + (" …" if len(ignored_files) > 3 else "")
        out.notes.append(f"Not counted: pins or certificates in {len(ignored_files)} test or sample "
                         f"file(s) that do not ship in the app ({shown}).")
    if comment_files:
        shown = ", ".join(sorted(comment_files)[:3]) + (" …" if len(comment_files) > 3 else "")
        out.notes.append(f"Not counted: pins in code comments (documentation examples) in "
                         f"{len(comment_files)} file(s): {shown}.")
    if ca_lists:
        shown = ", ".join(sorted(ca_lists)[:3]) + (" …" if len(ca_lists) > 3 else "")
        out.notes.append(f"Not counted: {len(ca_lists)} file(s) that list many CAs (a trust store or CA "
                         f"list, not pins): {shown}.")
    if collector.sha1_pins:
        out.notes.append(f"Found {collector.sha1_pins} SHA-1 pin(s); those are not checked.")
    out.limits.append("Pins built at runtime or loaded from a server cannot be seen in source.")


def _walk(root: Path, out: ScanInput) -> Iterator[Entry]:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if not _skip_dir(d)]
        for fn in filenames:
            p = Path(dirpath) / fn
            try:
                if p.is_symlink():
                    continue
                size = p.stat().st_size
            except OSError as e:
                out.limits.append(f"Could not read {p.relative_to(root)} ({type(e).__name__}).")
                continue
            yield str(p.relative_to(root)), size, p.read_bytes


def scan_dir(root: Path, index: CAIndex) -> ScanInput:
    out = ScanInput(input_type="dir", target=str(root))
    scan_entries(out, _walk(root, out), index)
    return out


def zip_entries(z: SafeZip) -> Iterator[Entry]:
    """Entries of a repository archive, without its single top-level folder."""
    names = z.names()
    tops = {n.split("/", 1)[0] for n in names}
    strip = len(tops) == 1 and all("/" in n for n in names)
    for n in names:
        rel = n.split("/", 1)[1] if strip else n
        parts = rel.split("/")
        if not rel or any(_skip_dir(x) for x in parts[:-1]):
            continue
        yield rel, z.size(n), (lambda n=n: z.read(n, limit=MAX_FILE))
