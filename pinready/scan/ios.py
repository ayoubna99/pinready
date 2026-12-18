"""IPA scanner: Info.plist pinning (NSPinnedDomains, TrustKit), bundled certs, binary strings."""

from __future__ import annotations

import plistlib
import struct

from ..index import CAIndex
from ..model import Pin, PinSet, ScanInput
from .certs import CERT_EXT, certs_from_bytes
from .strings import PinCollector
from .zipsafe import SafeZip, UnsafeArchive

MH_MAGIC_64 = 0xFEEDFACF
MH_MAGIC = 0xFEEDFACE
FAT_MAGIC = 0xCAFEBABE
LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C


def macho_encrypted(data: bytes) -> bool | None:
    """True if any Mach-O slice has cryptid=1 (FairPlay), None if not Mach-O."""
    if len(data) < 8:
        return None
    (magic_be,) = struct.unpack_from(">I", data, 0)
    if magic_be == FAT_MAGIC:
        (n,) = struct.unpack_from(">I", data, 4)
        results = []
        for i in range(min(n, 16)):
            _cpu, _sub, off, size, _al = struct.unpack_from(">IIIII", data, 8 + i * 20)
            results.append(macho_encrypted(data[off:off + size]))
        return any(r for r in results if r is not None) if any(r is not None for r in results) else None
    (magic,) = struct.unpack_from("<I", data, 0)
    if magic not in (MH_MAGIC, MH_MAGIC_64):
        return None
    hdr = 32 if magic == MH_MAGIC_64 else 28
    ncmds = struct.unpack_from("<I", data, 16)[0]
    p = hdr
    for _ in range(min(ncmds, 4096)):
        if p + 8 > len(data):
            break
        cmd, size = struct.unpack_from("<II", data, p)
        if cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64):
            _off, _size, cryptid = struct.unpack_from("<III", data, p + 8)
            if cryptid:
                return True
        if size < 8:
            break
        p += size
    return False


def _pinset(domain: str, hashes: list[str], source: str, loc: str, sub: bool) -> PinSet:
    pins = []
    for h in hashes:
        if isinstance(h, str) and h.strip():
            p = Pin(value=h.strip().removeprefix("sha256/"), kind="spki")
            p.add_location(loc)
            pins.append(p)
    return PinSet(domains=[domain.lower()], pins=pins, source=source, location=loc, include_subdomains=sub)


def pinsets_from_plist(pl: dict, loc: str) -> list[PinSet]:
    sets: list[PinSet] = []
    ats = pl.get("NSAppTransportSecurity") or {}
    for domain, cfg in (ats.get("NSPinnedDomains") or {}).items():
        if not isinstance(cfg, dict):
            continue
        hashes = [i.get("SPKI-SHA256-BASE64") for key in ("NSPinnedCAIdentities", "NSPinnedLeafIdentities")
                  for i in (cfg.get(key) or []) if isinstance(i, dict)]
        s = _pinset(domain, hashes, "ios_ats", loc, bool(cfg.get("NSIncludesSubdomains")))
        if s.pins:
            sets.append(s)
    tsk = pl.get("TSKConfiguration") or {}
    for domain, cfg in (tsk.get("TSKPinnedDomains") or {}).items():
        if isinstance(cfg, dict):
            s = _pinset(domain, list(cfg.get("TSKPublicKeyHashes") or []), "trustkit", loc,
                        bool(cfg.get("TSKIncludeSubdomains")))
            if s.pins:
                sets.append(s)
    return sets


def scan_ipa(data_or_path, name: str, index: CAIndex) -> ScanInput:
    out = ScanInput(input_type="ipa", target=name)
    collector = PinCollector(index)
    try:
        _scan(data_or_path, name, out, collector)
    except UnsafeArchive as e:
        out.errors.append(f"Could not read {name}: {e}")
        return out
    plist_values = {p.value for s in out.pin_sets for p in s.pins}
    loose = [p for p in collector.result() if p.value not in plist_values]
    if loose:
        out.pin_sets.append(PinSet(domains=[], pins=loose, source="code", location=name))
    out.domains = sorted({d for s in out.pin_sets for d in s.domains})
    out.limits.append("Pins hidden by obfuscation, encryption or runtime download cannot be seen.")
    return out


def _scan(data_or_path, name: str, out: ScanInput, collector: PinCollector) -> None:
    with SafeZip(data_or_path, name) as z:
        apps = sorted({n.split("/")[1] for n in z.names()
                       if n.startswith("Payload/") and n.count("/") >= 2 and n.split("/")[1].endswith(".app")})
        if not apps:
            out.errors.append("No Payload/*.app found; is this an .ipa?")
            return
        app = f"Payload/{apps[0]}/"
        executable = None
        if z.has(app + "Info.plist"):
            try:
                pl = plistlib.loads(z.read(app + "Info.plist", 4 * 1024 * 1024))
                out.app_id = pl.get("CFBundleIdentifier")
                out.app_version = pl.get("CFBundleShortVersionString") or pl.get("CFBundleVersion")
                executable = pl.get("CFBundleExecutable")
                out.pin_sets.extend(pinsets_from_plist(pl, app + "Info.plist"))
            except Exception as e:
                out.limits.append(f"Could not read Info.plist ({type(e).__name__}).")
        binaries = []
        for n in z.names():
            if not n.startswith(app):
                continue
            rel = n[len(app):]
            low = rel.lower()
            try:
                if low.endswith(CERT_EXT):
                    if z.size(n) <= 1024 * 1024:
                        out.bundled_certs.extend(certs_from_bytes(z.read(n, 1024 * 1024), n))
                elif rel == executable or (low.startswith("frameworks/") and rel.count("/") == 2
                                           and rel.split("/")[1].removesuffix(".framework") == rel.split("/")[2]):
                    binaries.append(n)
                elif low.endswith((".plist", ".json", ".js", ".strings")) and z.size(n) < 8 * 1024 * 1024:
                    collector.scan(z.read(n), n)
            except Exception as e:
                out.limits.append(f"Could not read {n} ({type(e).__name__}).")
        for n in binaries:
            try:
                data = z.read(n)
            except Exception as e:
                out.limits.append(f"Could not read {n} ({type(e).__name__}).")
                continue
            if macho_encrypted(data):
                out.limits.append(f"{n.split('/')[-1]}: binary encrypted — use your own build, not the App Store download.")
                if n.endswith("/" + (executable or "")):
                    out.notes.append("Main binary is FairPlay-encrypted; pins in code cannot be seen.")
                continue
            collector.scan(data, n)
