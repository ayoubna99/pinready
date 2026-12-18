"""Download CCADB exports and build the CA index (used by scripts/build_index.py
and by the index signing script in the private API repo)."""

from __future__ import annotations

import hashlib
import json
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from . import ccadb

MAX_DOWNLOAD = 512 * 1024 * 1024


def download(name: str, url: str, raw_dir: Path, refresh: bool = False, offline: bool = False,
             log: Callable[[str], None] = print) -> Path:
    dest = raw_dir / f"{name}.csv"
    if dest.exists() and not refresh:
        log(f"  cached  {name:<22} {dest.stat().st_size:>12,} bytes")
        return dest
    if offline:
        raise SystemExit(f"--offline but {dest} is missing")
    raw_dir.mkdir(parents=True, exist_ok=True)
    log(f"  fetch   {name:<22} {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "pinready-index-builder"})
    tmp = dest.with_suffix(".part")
    total = 0
    with urllib.request.urlopen(req, timeout=300) as r, open(tmp, "wb") as f:  # noqa: S310 (fixed URLs)
        while chunk := r.read(1 << 20):
            total += len(chunk)
            if total > MAX_DOWNLOAD:
                raise SystemExit(f"{url}: download larger than {MAX_DOWNLOAD:,} bytes")
            f.write(chunk)
    tmp.replace(dest)
    log(f"          {total:>12,} bytes")
    return dest


def build(raw_dir: Path, refresh: bool = False, offline: bool = False, mozilla: bool = True,
          log: Callable[[str], None] = print) -> tuple[dict, dict[str, ccadb.Table]]:
    """Fetch (or reuse cached) CCADB exports and return (index, tables)."""
    fetched = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    paths: dict[str, Path] = {}
    for name, url in ccadb.SOURCES.items():
        if name == "pems" or (name == "mozilla_intermediates" and not mozilla):
            continue
        paths[name] = download(name, url, raw_dir, refresh, offline, log)
    # The PEM export is only served per NotBeforeYear.
    years = ccadb.not_before_years(ccadb.read_csv(paths["records"], "records"))
    log(f"  PEM export split by NotBeforeYear: {years[0]}-{years[-1]}")
    year_paths = [download(f"pems_{y}", f"{ccadb.SOURCES['pems']}?NotBeforeYear={y}", raw_dir, refresh, offline, log)
                  for y in years]
    paths["pems"] = ccadb.merge_csvs(year_paths, raw_dir / "pems.csv")
    tables = {n: ccadb.read_csv(p, n) for n, p in paths.items()}
    meta = []
    for n, t in tables.items():
        url = ccadb.SOURCES[n] + (f"?NotBeforeYear={years[0]}..{years[-1]}" if n == "pems" else "")
        meta.append({"name": n, "url": url, "rows": len(t.rows), "sha256": t.sha256, "fetched_at": fetched})
    index = ccadb.build_index(tables["records"], tables["pems"], tables.get("mozilla_intermediates"),
                              source_meta=meta)
    return index, tables


def serialize(index: dict) -> bytes:
    return json.dumps(index, separators=(",", ":"), ensure_ascii=False).encode()


def digest(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()
