"""Browser entry points (Pyodide). The file never leaves the browser.

JavaScript calls:
    info = json.loads(start(file_bytes, filename))   # {"id", "input_type", "domains", ...}
    ...  # page asks the pinready API for the live chain of each domain (no file data sent)
    report = json.loads(finish(info["id"], json.dumps(chains)))

No network access happens in here.
"""

from __future__ import annotations

import itertools
import json

from .engine import evaluate
from .index import CAIndex, load_index
from .model import ScanInput, live_chain_from_dict
from .scan import scan_bytes

MAX_LIVE_DOMAINS = 10
_index: CAIndex | None = None
_pending: dict[int, ScanInput] = {}
_ids = itertools.count(1)


def _idx() -> CAIndex:
    global _index
    if _index is None:
        _index = load_index()
    return _index


def index_info() -> str:
    i = _idx()
    return json.dumps({"generated_at": i.generated_at, "cas": len(i.cas)})


def live_domains(domains: list[str]) -> list[str]:
    out = []
    for d in domains:
        d = d.strip().lower().lstrip("*.")
        if d and "." in d and not d.replace(".", "").isdigit() and ":" not in d:
            out.append(d)
    return sorted(set(out))[:MAX_LIVE_DOMAINS]


def start(data, filename: str) -> str:
    """Scan file bytes. Returns the domains the page may check live."""
    if hasattr(data, "to_py"):
        data = data.to_py()
    data = bytes(data)
    scan = scan_bytes(data, filename, _idx())
    sid = next(_ids)
    _pending.clear()  # one scan at a time per page
    _pending[sid] = scan
    return json.dumps({"id": sid, "input_type": scan.input_type, "app_id": scan.app_id,
                       "app_version": scan.app_version, "domains": live_domains(scan.domains)})


def finish(sid: int, chains_json: str = "[]") -> str:
    scan = _pending.pop(int(sid))
    chains = {}
    for d in json.loads(chains_json or "[]"):
        lc = live_chain_from_dict(d)
        if lc.host:
            chains[lc.host] = lc
    return json.dumps(evaluate(scan, _idx(), chains).to_dict(), ensure_ascii=False)
