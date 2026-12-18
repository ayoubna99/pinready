#!/usr/bin/env python3
"""Build data/index.json from live CCADB exports.

    python scripts/build_index.py              # download (cached in data/raw/) and build
    python scripts/build_index.py --refresh    # force re-download
    python scripts/build_index.py --inspect    # also print every CSV header + value samples
    python scripts/build_index.py --offline    # use data/raw/ only
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.parse
import warnings
from datetime import datetime, timezone
from pathlib import Path

warnings.filterwarnings("ignore", message="Parsed a serial number")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pinready import BANNER, HELP_FOOTER  # noqa: E402
from pinready.index import ccadb  # noqa: E402

RAW = ROOT / "data" / "raw"
OUT = ROOT / "pinready" / "data" / "index.json"


def download(name: str, url: str, refresh: bool, offline: bool) -> Path:
    dest = RAW / f"{name}.csv"
    if dest.exists() and not refresh:
        print(f"  cached  {name:<22} {dest.stat().st_size:>12,} bytes")
        return dest
    if offline:
        raise SystemExit(f"--offline but {dest} is missing")
    import requests

    RAW.mkdir(parents=True, exist_ok=True)
    print(f"  fetch   {name:<22} {url}")
    with requests.get(url, stream=True, timeout=300,
                      headers={"User-Agent": "pinready-index-builder"}) as r:
        r.raise_for_status()
        tmp = dest.with_suffix(".part")
        with open(tmp, "wb") as f:
            for chunk in r.iter_content(1 << 20):
                f.write(chunk)
        tmp.replace(dest)
    print(f"          {dest.stat().st_size:>12,} bytes")
    return dest


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--refresh", action="store_true")
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--inspect", action="store_true")
    ap.add_argument("--no-mozilla", action="store_true", help="skip the Mozilla supplement")
    ap.add_argument("--top", type=int, default=15)
    ap.add_argument("-o", "--out", type=Path, default=OUT)
    args = ap.parse_args()

    print(BANNER)
    print("Downloading CCADB exports:")
    paths, meta = {}, []
    fetched = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    for name, url in ccadb.SOURCES.items():
        if name == "mozilla_intermediates" and args.no_mozilla:
            continue
        if name == "pems":
            continue  # split by year, fetched below
        paths[name] = download(name, url, args.refresh, args.offline)

    # The PEM export is only served per NotBeforeYear: fetch every year that
    # appears in the records' "Valid From" column, then merge.
    years = ccadb.not_before_years(ccadb.read_csv(paths["records"], "records"))
    print(f"  PEM export split by NotBeforeYear: {years[0]}–{years[-1]}")
    year_paths = [download(f"pems_{y}", f"{ccadb.SOURCES['pems']}?NotBeforeYear={y}",
                           args.refresh, args.offline) for y in years]
    paths["pems"] = ccadb.merge_csvs(year_paths, RAW / "pems.csv")

    tables = {n: ccadb.read_csv(p, n) for n, p in paths.items()}
    for n, t in tables.items():
        url = ccadb.SOURCES[n] + ("?NotBeforeYear=" + ",".join(map(str, years)) if n == "pems" else "")
        meta.append({"name": n, "url": url, "rows": len(t.rows),
                     "sha256": t.sha256, "fetched_at": fetched})

    index = ccadb.build_index(tables["records"], tables["pems"],
                              tables.get("mozilla_intermediates"), source_meta=meta)
    if args.inspect:
        for t in tables.values():
            ccadb.inspect(t)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    blob = json.dumps(index, separators=(",", ":"), sort_keys=False).encode()
    args.out.write_bytes(blob)
    print(f"\nWrote {args.out.relative_to(ROOT) if args.out.is_relative_to(ROOT) else args.out} "
          f"({len(blob):,} bytes, sha256 {hashlib.sha256(blob).hexdigest()[:16]}…)")

    s = index["stats"]
    print("\n=== CCADB CA index ===")
    print(f"Total CA certificates : {s['total_cas']:,}  (roots {s['by_ca_type'].get('root', 0):,}, "
          f"intermediates {s['by_ca_type'].get('intermediate', 0):,})")
    print(f"  with parsed PEM     : {s['with_pem']:,}   without PEM: {s['without_pem']:,}")
    print(f"  unique SPKI keys    : {s['unique_spki']:,}")
    print(f"  by status           : {s['by_status']}")
    print(f"  EC curves           : {s['by_curve']}")
    p = s["p256_by_status"]
    print(f"\nP-256 CA certificates : {s['p256_total']:,}  (unique keys {s['p256_unique_spki']:,}; "
          f"{s['p256_by_ca_type']})")
    print(f"  active  : {p['active']:,}")
    print(f"  expired : {p['expired']:,}")
    print(f"  revoked : {p['revoked']:,}")
    print(f"  active + TLS server auth : {s['p256_server_auth_active']:,}")
    for w in index["warnings"]:
        print(f"  warning : {w}")

    print(f"\n=== Top {args.top} P-256 CA keys (ranked: active, TLS, trust stores, issued CAs) ===")
    for i, t in enumerate(ccadb.top_p256(index, args.top), 1):
        print(f"\n{i:>2}. {t['name']}  —  {t['ca_owner']}  [{t['ca_type']}, {'/'.join(t['statuses'])}, "
              f"{'TLS' if t['server_auth'] else 'non-TLS'}, trusted by {','.join(t['trusted_by']) or 'none'}, "
              f"{t['certs_sharing_key']} cert(s) with this key, {t['issued_ca_records']} issued CA records]")
        print(f"    SPKI sha256 (base64): {t['spki_sha256_b64']}")
        for q in t["github_queries"]:
            url = "https://github.com/search?type=code&q=" + urllib.parse.quote(q)
            print(f"    GitHub code search  : {q}")
            print(f"                          {url}")
    print(f"\n{HELP_FOOTER}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
