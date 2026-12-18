#!/usr/bin/env python3
"""Package the pinready engine + CA index for the website (web/py/pinready.zip)."""

from __future__ import annotations

import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "web" / "py" / "pinready.zip"
# Modules the browser needs. The CLI, live TLS and index download are left out.
SKIP = {"cli.py", "__main__.py", "remote.py", "build.py", "ccadb.py", "domain.py", "repo.py"}


def main() -> int:
    out = Path(sys.argv[sys.argv.index("--out") + 1]).resolve() if "--out" in sys.argv else OUT
    out.parent.mkdir(parents=True, exist_ok=True)
    pkg = ROOT / "pinready"
    n = 0
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for p in sorted(pkg.rglob("*")):
            if p.is_dir() or "__pycache__" in p.parts:
                continue
            if p.suffix == ".py" and p.name not in SKIP or p.name == "index.json":
                z.write(p, p.relative_to(ROOT).as_posix())
                n += 1
    print(f"wrote {out} ({n} files, {out.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
