"""Input detection and dispatch."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlparse

from ..index import CAIndex
from ..model import ScanInput

APP_EXT = (".apk", ".aab", ".xapk", ".apks", ".ipa")
FILE_EXT = (".xml", ".plist", ".pem", ".crt", ".cer", ".der")


CODE_HOSTS = ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org")
_INVISIBLE = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u200e\u200f\u2060\ufeff\u00ad"))


def clean(target: str) -> str:
    """Remove what copy-paste adds: spaces, invisible characters, quotes and <brackets>."""
    t = target.translate(_INVISIBLE).strip()
    while len(t) >= 2 and t[0] + t[-1] in ('""', "''", "<>", "``"):
        t = t[1:-1].strip()
    return t


def detect(target: str) -> str:
    target = clean(target)
    p = Path(target)
    if p.is_dir():
        return "dir"
    if p.is_file():
        low = p.name.lower()
        if low.endswith(".ipa"):
            return "ipa"
        if low.endswith(APP_EXT):
            return "android"
        with open(p, "rb") as f:
            head = f.read(4)
        if head.startswith(b"PK\x03\x04"):
            return "android"
        return "file"
    from .repo import parse_repo
    if parse_repo(target):
        return "repo"
    return "domain"


def scan_target(target: str, index: CAIndex) -> ScanInput:
    target = clean(target)
    kind = detect(target)
    if kind == "dir":
        from .files import scan_dir
        return scan_dir(Path(target), index)
    if kind == "ipa":
        from .ios import scan_ipa
        return scan_ipa(target, Path(target).name, index)
    if kind == "android":
        from .android import scan_android
        return scan_android(target, Path(target).name, index)
    if kind == "file":
        from .files import scan_file
        return scan_file(Path(target), index)
    if kind == "repo":
        from .repo import parse_repo, scan_repo
        return scan_repo(parse_repo(target), index)
    from .domain import fetch_chain, parse_host
    host = parse_host(target)
    out = ScanInput(input_type="domain", target=host or target)
    if not host:
        out.errors.append(f"Not a file, folder or domain: {target}")
        return out
    path = urlparse(target if "://" in target else "https://" + target).path
    if path not in ("", "/"):
        out.notes.append(f"Checked the website {host} only; the rest of the address ({path}) is ignored.")
        if host.removeprefix("www.") in CODE_HOSTS:
            out.notes.append("To scan a repository's code, pass https://github.com/OWNER/REPO "
                             "(or a GitLab URL), or clone it and pass the folder.")
    out.chain = fetch_chain(host)
    if not out.chain.ok:
        out.errors.append(f"Could not connect to {host}: {out.chain.error}")
    return out


def scan_bytes(data: bytes, filename: str, index: CAIndex) -> ScanInput:
    """Entry point for the browser (Pyodide): bytes in, scan out. No network."""
    low = filename.lower()
    if low.endswith(".ipa"):
        from .ios import scan_ipa
        return scan_ipa(data, filename, index)
    if low.endswith(APP_EXT) or data[:4] == b"PK\x03\x04":
        from .android import scan_android
        return scan_android(data, filename, index)
    from .files import scan_file
    return scan_file(Path(filename), index, data=data)
