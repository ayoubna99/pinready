#!/usr/bin/env python3
"""Run the pinready engine over a folder of targets (and/or a domains file).

    python scripts/batch_study.py --dir apps/ [--domains domains.txt] --out study.jsonl

To submit results to the study (source=study), set both:
    PINREADY_API_URL=https://pinready.ngdev.org/api
    PINREADY_STUDY_TOKEN=<token from the private API>
and pass --submit. Nothing is sent without --submit.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.request
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pinready import BANNER  # noqa: E402
from pinready.cli import run  # noqa: E402
from pinready.index.remote import choose_index  # noqa: E402
from pinready.report import can_share, share_payload  # noqa: E402
from pinready.scan import APP_EXT, FILE_EXT  # noqa: E402


def submit(payload: dict, api: str, token: str) -> int:
    req = urllib.request.Request(api.rstrip("/") + "/results", data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json", "User-Agent": "pinready-study",
                                          "Authorization": f"Bearer {token}"}, method="POST")
    with urllib.request.urlopen(req, timeout=20) as r:  # noqa: S310
        return r.status


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dir", type=Path)
    ap.add_argument("--domains", type=Path)
    ap.add_argument("--out", type=Path, default=Path("study.jsonl"))
    ap.add_argument("--no-live", action="store_true")
    ap.add_argument("--index")
    ap.add_argument("--submit", action="store_true")
    args = ap.parse_args()
    print(BANNER)

    api, token = os.environ.get("PINREADY_API_URL"), os.environ.get("PINREADY_STUDY_TOKEN")
    if args.submit and not (api and token):
        ap.error("--submit needs PINREADY_API_URL and PINREADY_STUDY_TOKEN")

    targets: list[str] = []
    if args.dir:
        targets += [str(p) for p in sorted(args.dir.iterdir()) if p.suffix.lower() in APP_EXT + FILE_EXT]
    if args.domains:
        targets += [ln.strip() for ln in args.domains.read_text().splitlines()
                    if ln.strip() and not ln.startswith("#")]
    choice = choose_index(args.index)
    counts: Counter = Counter()
    with open(args.out, "w", encoding="utf-8") as out:
        for t in targets:
            try:
                r = run(t, choice.index, live=not args.no_live, index_notes=[])
            except Exception as e:
                print(f"  {t}: error {e}", file=sys.stderr)
                counts["error"] += 1
                continue
            counts[r.verdict] += 1
            row = r.to_dict()
            out.write(json.dumps(row, ensure_ascii=False) + "\n")
            print(f"  {r.icon} {r.target}: {r.headline}")
            if args.submit and can_share(r):
                try:
                    submit(share_payload(r, "study", opted_in=True), api, token)
                except Exception as e:
                    print(f"    submit failed: {e}", file=sys.stderr)
    print(f"\n{sum(counts.values())} targets: {dict(counts)}  → {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
