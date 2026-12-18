#!/usr/bin/env python3
"""Validation: how often do real targets touch a P-256 CA? Uses the pinready engine.

    python scripts/validate.py --domains domains.txt --apks apks/ [--json-out results.json]

Domain checks need a direct connection to port 443: behind a TLS-inspecting
proxy you would see the proxy's chain, not the site's.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pinready import BANNER, HELP_FOOTER  # noqa: E402
from pinready.cli import run  # noqa: E402
from pinready.index.remote import choose_index  # noqa: E402
from pinready.scan import APP_EXT  # noqa: E402


def pct(a: int, b: int) -> str:
    return f"{a}/{b} ({100 * a / b:.0f}%)" if b else "0/0"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--domains", type=Path)
    ap.add_argument("--apks", type=Path)
    ap.add_argument("--index")
    ap.add_argument("--no-live", action="store_true", help="don't check app domains live")
    ap.add_argument("--json-out", type=Path)
    args = ap.parse_args()
    if not args.domains and not args.apks:
        ap.error("give --domains and/or --apks")
    print(BANNER)
    choice = choose_index(args.index, offline=True)
    print(f"index: {len(choice.index.cas):,} CA entries, built {choice.index.generated_at}\n")

    targets = []
    if args.domains:
        targets += [ln.strip() for ln in args.domains.read_text().splitlines() if ln.strip() and not ln.startswith("#")]
    if args.apks:
        targets += [str(p) for p in sorted(args.apks.iterdir()) if p.suffix.lower() in APP_EXT]

    reports = []
    for t in targets:
        print(f"  checking {t} …", file=sys.stderr)
        reports.append(run(t, choice.index, live=not args.no_live, index_notes=[]))

    rows = [("target", "type", "verdict", "crit", "high", "codes", "CAs")]
    for r in reports:
        codes = ",".join(sorted({f.code for f in r.findings if f.severity != "info"})) or "-"
        rows.append((r.target[:40], r.input_type, r.verdict, str(r.critical_count), str(r.high_count),
                     codes[:60], (", ".join(r.ca_names) or "-")[:50]))
    w = [max(len(x[i]) for x in rows) for i in range(len(rows[0]))]
    for i, row in enumerate(rows):
        print("  ".join(c.ljust(w[j]) for j, c in enumerate(row)))
        if i == 0:
            print("  ".join("-" * x for x in w))

    doms = [r for r in reports if r.input_type == "domain" and r.verdict != "error"]
    apps = [r for r in reports if r.input_type != "domain" and r.verdict != "error"]
    has = lambda r, c: any(f.code == c for f in r.findings)  # noqa: E731
    print("\n=== Hit rate ===")
    if doms:
        print(f"Domains with a P-256 CA in the chain  : {pct(sum(has(r, 'P256_CA_CHAIN') for r in doms), len(doms))}")
        print(f"Domains with a P-256 leaf (fine)      : {pct(sum(has(r, 'P256_LEAF_OK') for r in doms), len(doms))}")
    if apps:
        print(f"Apps with pins                        : {pct(sum(1 for r in apps if not any('No certificate pins' in n for n in r.notes)), len(apps))}")
        print(f"Apps pinning a P-256 CA, no backup    : {pct(sum(has(r, 'P256_CA_PIN_NO_BACKUP') for r in apps), len(apps))}")
        print(f"Apps pinning an expired/revoked CA    : {pct(sum(has(r, 'DEAD_CA_PIN') for r in apps), len(apps))}")
        print(f"Apps with a single pin                : {pct(sum(has(r, 'SINGLE_PIN') for r in apps), len(apps))}")
        print(f"Apps bundling a P-256 CA              : {pct(sum(has(r, 'BUNDLED_P256_CA') for r in apps), len(apps))}")
        print(f"Apps: fail / warn / pass              : {sum(r.verdict == 'fail' for r in apps)} / "
              f"{sum(r.verdict == 'warn' for r in apps)} / {sum(r.verdict == 'pass' for r in apps)}")
    errs = [r for r in reports if r.verdict == "error"]
    if errs:
        print(f"Errors                                : {len(errs)}")
    print("Limits: obfuscated or encrypted strings can hide pins; a miss is not proof of no pinning.")
    if args.json_out:
        args.json_out.write_text(json.dumps([r.to_dict() for r in reports], indent=2, ensure_ascii=False))
        print(f"\nDetails written to {args.json_out}")
    print(f"\n{HELP_FOOTER}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
