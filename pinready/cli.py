"""pinready command line.

Exit codes: 0 = pass, 1 = warning (high), 2 = fail (critical), 3 = error.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor

from . import BANNER, HELP_FOOTER
from .engine import Report, evaluate
from .index.remote import choose_index
from .report import can_share, render_json, render_sarif, render_text, share_payload

DEFAULT_API = "https://pinready.ngdev.org/api"
MAX_LIVE_DOMAINS = 15


def _live_hosts(domains: list[str]) -> list[str]:
    out = []
    for d in domains:
        d = d.strip().lower().lstrip("*.")
        if not d or "." not in d:
            continue
        try:
            ipaddress.ip_address(d)
            continue
        except ValueError:
            pass
        out.append(d)
    return sorted(set(out))[:MAX_LIVE_DOMAINS]


def run(target: str, index, live: bool, index_notes: list[str]) -> Report:
    from .scan import scan_target
    from .scan.domain import fetch_chain

    scan = scan_target(target, index)
    chains = {}
    if live and scan.input_type != "domain" and scan.domains:
        hosts = _live_hosts(scan.domains)
        with ThreadPoolExecutor(max_workers=6) as ex:
            for h, lc in zip(hosts, ex.map(fetch_chain, hosts)):
                chains[h] = lc
    return evaluate(scan, index, chains, index_notes=index_notes)


def share(reports: list[Report], api: str) -> None:
    import urllib.request

    for r in reports:
        if not can_share(r):
            print(f"Not sharing {r.target}: only websites and app files with a result can be shared.",
                  file=sys.stderr)
            continue
        payload = share_payload(r, "cli_share", opted_in=True)
        print(f"Sharing result summary (no file contents): {json.dumps(payload)}", file=sys.stderr)
        req = urllib.request.Request(api.rstrip("/") + "/results", data=json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json", "User-Agent": "pinready"},
                                     method="POST")
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310
                print(f"  shared ({resp.status})", file=sys.stderr)
        except Exception as e:
            print(f"  could not share: {e}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="pinready",
        description="Will your website or app keep working through the 2027 P-256 CA distrust?",
        epilog=f"Exit codes: 0 pass, 1 warning, 2 fail, 3 error.  {HELP_FOOTER}")
    ap.add_argument("targets", nargs="+", metavar="TARGET",
                    help="domain/URL, .apk, .aab, .ipa, network_security_config.xml, Info.plist, PEM, a folder, "
                         "or a public GitHub/GitLab repo URL")
    ap.add_argument("--version", action="version", version=BANNER)
    out = ap.add_mutually_exclusive_group()
    out.add_argument("--json", action="store_true", help="print JSON")
    out.add_argument("--sarif", action="store_true", help="print SARIF 2.1.0")
    ap.add_argument("-o", "--output", help="write JSON/SARIF to this file instead of stdout")
    ap.add_argument("-v", "--verbose", action="store_true", help="show info findings and all locations")
    ap.add_argument("--no-live", action="store_true", help="do not check app domains live")
    ap.add_argument("--index", help="use this CA index file (not signature-checked)")
    ap.add_argument("--offline", action="store_true", help="do not download the latest CA index")
    ap.add_argument("--share", action="store_true",
                    help="send the result summary (never file contents) to the public stats; off by default")
    ap.add_argument("--api", default=os.environ.get("PINREADY_API_URL", DEFAULT_API), help=argparse.SUPPRESS)
    args = ap.parse_args(argv)

    print(BANNER, file=sys.stderr if (args.json or args.sarif) and not args.output else sys.stdout)
    choice = choose_index(args.index, offline=args.offline)
    reports = []
    failed = False
    for t in args.targets:
        try:
            reports.append(run(t, choice.index, live=not args.no_live, index_notes=choice.notes))
        except Exception as e:  # keep going with the other targets
            print(f"Error scanning {t}: {type(e).__name__}: {e}", file=sys.stderr)
            failed = True

    if args.json or args.sarif:
        blob = render_json(reports) if args.json else render_sarif(reports)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(blob)
            print(f"Wrote {args.output}")
            for r in reports:
                print(f"{r.icon} {r.target}: {r.headline}")
        else:
            print(blob)
    else:
        for r in reports:
            print(render_text(r, verbose=args.verbose))
        print(f"\n{HELP_FOOTER}")

    if args.share:
        share(reports, args.api)

    verdicts = {r.verdict for r in reports}
    return 3 if failed or "error" in verdicts else 2 if "fail" in verdicts else 1 if "warn" in verdicts else 0


if __name__ == "__main__":
    sys.exit(main())
