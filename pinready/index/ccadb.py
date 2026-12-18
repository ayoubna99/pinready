"""Build the pinready CA index from CCADB exports.

Sources (all public CCADB reports, see https://www.ccadb.org/resources):
  * AllCertificateRecordsCSVFormatv5 — one row per CA certificate record (metadata)
  * AllCertificatePEMsCSVFormat       — PEM for every CA certificate record
  * Mozilla PublicAllIntermediateCertsWithPEMCSV — supplement (PEM + metadata)

Column names are resolved at runtime from the real headers (case/spacing
insensitive) and printed with --inspect; nothing is assumed silently. If a
required column cannot be found the build stops and prints the headers it saw.

Expired and revoked CAs are KEPT and tagged (status: active | expired | revoked):
shipped apps still pin them.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .. import BANNER, __version__
from ..certinfo import P256, describe, iter_pem_certs

CCADB_BASE = "https://ccadb.my.salesforce-sites.com"
SOURCES = {
    "records": f"{CCADB_BASE}/ccadb/AllCertificateRecordsCSVFormatv5",
    "pems": f"{CCADB_BASE}/ccadb/AllCertificatePEMsCSVFormat",
    "mozilla_intermediates": f"{CCADB_BASE}/mozilla/PublicAllIntermediateCertsWithPEMCSV",
}
INDEX_FORMAT = "pinready-index"
INDEX_VERSION = 1

# Synthetic provenance marker for the NG Development canary entry. It is never
# counted in stats and its hashes are not hashes of any real key or certificate.
_NGD_SRC = "ngdev"

try:
    csv.field_size_limit(2**31 - 1)
except OverflowError:  # pragma: no cover
    csv.field_size_limit(2**27)


# --------------------------------------------------------------------------- CSV


def _norm(h: str) -> str:
    return re.sub(r"[^a-z0-9]", "", h.lower())


def norm_fp(v: str | None) -> str | None:
    """Normalize a SHA-256 fingerprint (any case, colons, spaces) to lowercase hex."""
    if not v:
        return None
    h = re.sub(r"[^0-9a-fA-F]", "", v).lower()
    return h if len(h) == 64 else None


@dataclass
class Table:
    name: str
    headers: list[str]
    rows: list[dict[str, str]]
    sha256: str = ""
    cols: dict[str, str | None] = field(default_factory=dict)
    status_cols: list[str] = field(default_factory=list)

    def find(self, *, all_of: tuple[str, ...] = (), none_of: tuple[str, ...] = (),
             exact: tuple[str, ...] = ()) -> str | None:
        """Find a header by exact normalized name first, else by required tokens."""
        normed = {_norm(h): h for h in self.headers}
        for e in exact:
            if _norm(e) in normed:
                return normed[_norm(e)]
        for h in self.headers:
            n = _norm(h)
            if all(_norm(t) in n for t in all_of) and not any(_norm(t) in n for t in none_of):
                return h
        return None

    def get(self, row: dict[str, str], key: str) -> str:
        col = self.cols.get(key)
        return (row.get(col) or "").strip() if col else ""


def read_csv(path: Path, name: str) -> Table:
    raw = path.read_bytes()
    text = raw.decode("utf-8-sig", errors="replace")
    reader = csv.DictReader(io.StringIO(text, newline=""))
    rows = [r for r in reader]
    return Table(name=name, headers=list(reader.fieldnames or []), rows=rows,
                 sha256=hashlib.sha256(raw).hexdigest())


def not_before_years(records: Table) -> list[int]:
    """Years present in the records' Valid From column (CCADB serves the PEM
    export one NotBeforeYear at a time)."""
    col = records.find(exact=("Valid From (GMT)", "Valid From"), all_of=("valid", "from"))
    if not col:
        raise SystemExit("records export has no 'Valid From' column; run with --inspect")
    years = set()
    for r in records.rows:
        m = re.match(r"\s*(\d{4})", r.get(col) or "")
        if m:
            years.add(int(m.group(1)))
    if not years:
        raise SystemExit("no years found in Valid From column")
    return list(range(min(years), max(max(years), datetime.now(timezone.utc).year) + 1))


def merge_csvs(paths: list[Path], dest: Path) -> Path:
    """Concatenate CSVs that share one header row."""
    header = None
    with open(dest, "w", newline="", encoding="utf-8") as out:
        w = None
        for p in paths:
            with open(p, newline="", encoding="utf-8-sig", errors="replace") as f:
                rd = csv.reader(f)
                h = next(rd, None)
                if h is None:
                    continue
                if header is None:
                    header, w = h, csv.writer(out, quoting=csv.QUOTE_ALL)
                    w.writerow(h)
                elif h != header:
                    raise SystemExit(f"{p.name}: header differs from first PEM file: {h}")
                w.writerows(rd)
    return dest


def resolve_columns(t: Table) -> None:
    """Map logical fields to real headers. Missing optional fields stay None."""
    f = t.find
    t.cols = {
        "sha256": f(exact=("SHA-256 Fingerprint", "SHA256 Fingerprint"),
                    all_of=("sha256", "fingerprint"), none_of=("parent", "issuer")),
        "parent_sha256": f(exact=("Parent SHA-256 Fingerprint",),
                           all_of=("parent", "sha256")),
        "pem": f(exact=("X.509 Certificate (PEM)", "PEM Info", "PEM"), all_of=("pem",)),
        "ca_owner": f(exact=("CA Owner",), all_of=("ca", "owner")),
        "cert_name": f(exact=("Certificate Name",), all_of=("certificate", "name"),
                       none_of=("parent", "issuer")),
        "record_type": f(exact=("Certificate Record Type", "Record Type"),
                         all_of=("record", "type")),
        "revocation": f(exact=("Revocation Status",), all_of=("revocation", "status")),
        "public_key_algorithm": f(exact=("Public Key Algorithm",),
                                  all_of=("public", "key", "algorithm")),
        "valid_to": f(exact=("Valid To (GMT)", "Valid To [GMT]", "Valid To"),
                      all_of=("valid", "to")),
    }
    # Every trust-store / status column other than revocation, kept verbatim.
    t.status_cols = [h for h in t.headers
                     if ("status" in h.lower() or "trust bits" in h.lower())
                     and h != t.cols.get("revocation")]


def inspect(t: Table, out=sys.stdout) -> None:
    print(f"\n[{t.name}] {len(t.rows)} rows, {len(t.headers)} columns, sha256={t.sha256[:16]}…", file=out)
    for h in t.headers:
        print(f"    - {h}", file=out)
    print(f"  resolved: {t.cols}", file=out)
    print(f"  status columns: {t.status_cols}", file=out)
    for key in ("record_type", "revocation", "public_key_algorithm"):
        col = t.cols.get(key)
        if col:
            vals: dict[str, int] = {}
            for r in t.rows:
                v = (r.get(col) or "").strip()
                vals[v] = vals.get(v, 0) + 1
            top = sorted(vals.items(), key=lambda kv: -kv[1])[:12]
            print(f"  values of {col!r}: {top}", file=out)


# ----------------------------------------------------------------------- status


def classify_revocation(v: str) -> bool:
    v = v.strip().lower()
    if not v or v.startswith("not ") or v in ("not revoked", "none", "n/a"):
        return False
    return "revoked" in v or "onecrl" in v


def compute_status(revoked: bool, not_after_iso: str | None, now: datetime) -> str:
    if revoked:
        return "revoked"
    if not_after_iso:
        try:
            na = datetime.strptime(not_after_iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            if na < now:
                return "expired"
        except ValueError:
            pass
    return "active"


_STORES = ("Apple", "Chrome", "Microsoft", "Mozilla")


def _trusted_by(trust: dict) -> list[str]:
    """Stores whose CCADB status for this cert is Trusted/Included."""
    out = []
    for store in _STORES:
        for k, v in trust.items():
            if k.lower().startswith(store.lower()) and "status" in k.lower() \
                    and v.strip().lower() in ("trusted", "included"):
                out.append(store)
                break
    return out


def _server_auth(trust: dict) -> bool:
    bits = " ".join(v for k, v in trust.items() if "trust bits" in k.lower())
    return "server authentication" in bits.lower() or "websites" in bits.lower()


def _ca_type(record_type: str, self_signed: bool | None) -> str:
    rt = record_type.lower()
    if "root" in rt:
        return "root"
    if "intermediate" in rt or "subordinate" in rt:
        return "intermediate"
    return "root" if self_signed else "intermediate"


def _declared_curve(pka: str) -> str | None:
    p = pka.upper().replace(" ", "")
    if "P-256" in pka.upper() or "P256" in p or "SECP256R1" in p or "PRIME256V1" in p:
        return P256
    if "P-384" in pka.upper() or "P384" in p:
        return "secp384r1"
    if "P-521" in pka.upper() or "P521" in p:
        return "secp521r1"
    return None


# ------------------------------------------------------------------------ build


def build_index(records: Table, pems: Table, mozilla: Table | None,
                now: datetime | None = None, source_meta: list[dict] | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    for t in (records, pems, mozilla):
        if t is not None:
            resolve_columns(t)

    missing = [k for k in ("sha256",) if not records.cols.get(k)]
    missing += [f"pems.{k}" for k in ("pem",) if not pems.cols.get(k)]
    if missing:
        raise SystemExit(f"Required CCADB columns not found: {missing}. Run with --inspect.")

    warnings: list[str] = []

    # Metadata by fingerprint (records first, Mozilla fills gaps).
    meta: dict[str, tuple[Table, dict]] = {}
    for t in (records, mozilla):
        if t is None or not t.cols.get("sha256"):
            continue
        for r in t.rows:
            fp = norm_fp(t.get(r, "sha256"))
            if fp and fp not in meta:
                meta[fp] = (t, r)

    # Parsed certificates by computed fingerprint.
    parsed: dict[str, tuple[dict, list[str]]] = {}
    parse_errors = 0
    fp_mismatch = 0
    for t in (pems, mozilla):
        if t is None or not t.cols.get("pem"):
            continue
        for r in t.rows:
            pem_text = t.get(r, "pem")
            if not pem_text:
                continue
            try:
                certs = list(iter_pem_certs(pem_text))
            except Exception:
                parse_errors += 1
                continue
            if not certs:
                parse_errors += 1
                continue
            info = describe(certs[0])
            declared = norm_fp(t.get(r, "sha256"))
            if declared and declared != info["cert_sha256_hex"]:
                fp_mismatch += 1
            fp = info["cert_sha256_hex"]
            if fp in parsed:
                if t.name not in parsed[fp][1]:
                    parsed[fp][1].append(t.name)
            else:
                parsed[fp] = (info, [t.name])
    if fp_mismatch:
        warnings.append(f"{fp_mismatch} PEM rows whose declared SHA-256 differs from the parsed cert")
    if parse_errors:
        warnings.append(f"{parse_errors} PEM rows could not be parsed")

    # Child counts (how many CA records name this cert as parent) → importance.
    children: dict[str, int] = {}
    if records.cols.get("parent_sha256"):
        for r in records.rows:
            pfp = norm_fp(records.get(r, "parent_sha256"))
            if pfp:
                children[pfp] = children.get(pfp, 0) + 1

    cas: list[dict] = []
    all_fps = list(parsed.keys()) + [fp for fp in meta if fp not in parsed]
    for fp in sorted(all_fps):
        info, srcs = parsed.get(fp, (None, []))
        mt, mr = meta.get(fp, (None, None))
        get = (lambda k: mt.get(mr, k)) if mt else (lambda k: "")
        revocation_raw = get("revocation")
        revoked = classify_revocation(revocation_raw)
        if info:
            not_after_iso = info["not_after"]
            curve = info["curve"]
        else:
            not_after_iso = None
            curve = _declared_curve(get("public_key_algorithm"))
        trust = {}
        if mt is not None:
            for c in mt.status_cols:
                v = (mr.get(c) or "").strip()
                if v:
                    trust[c] = v
        entry = {
            "cert_sha256_hex": fp,
            "spki_sha256_b64": info["spki_sha256_b64"] if info else None,
            "key_type": info["key_type"] if info else (get("public_key_algorithm") or None),
            "curve": curve,
            "key_size": info["key_size"] if info else None,
            "subject_cn": (info and info["subject_cn"]) or get("cert_name") or None,
            "subject_o": info["subject_o"] if info else None,
            "issuer_cn": info["issuer_cn"] if info else None,
            "ca_owner": get("ca_owner") or None,
            "ca_type": _ca_type(get("record_type"), info["self_signed"] if info else None),
            "not_before": info["not_before"] if info else None,
            "not_after": not_after_iso or (get("valid_to") or None),
            "status": compute_status(revoked, not_after_iso, now),
            "revocation_status": revocation_raw or None,
            "trust_stores": trust,
            "is_p256_ca": curve == P256,
            "server_auth": _server_auth(trust),
            "trusted_by": _trusted_by(trust),
            "children": children.get(fp, 0),
            "src": sorted(set(srcs + ([mt.name] if mt else []))),
            "has_pem": info is not None,
        }
        cas.append(entry)

    cas.append(_canary_entry())

    by_spki: dict[str, list[int]] = {}
    by_cert: dict[str, int] = {}
    for i, e in enumerate(cas):
        by_cert[e["cert_sha256_hex"]] = i
        if e["spki_sha256_b64"]:
            by_spki.setdefault(e["spki_sha256_b64"], []).append(i)

    return {
        "format": INDEX_FORMAT,
        "version": INDEX_VERSION,
        "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "generator": BANNER,
        "generator_version": __version__,
        "data_license": "Derived from the Common CA Database (CCADB), https://www.ccadb.org/",
        "sources": source_meta or [],
        "warnings": warnings,
        "stats": compute_stats(cas),
        "cas": cas,
        "by_spki_sha256_b64": by_spki,
        "by_cert_sha256_hex": by_cert,
    }


def _canary_entry() -> dict:
    """NG Development provenance entry. Hashes are derived from a fixed label,
    so they cannot equal the hash of any real key or certificate."""
    label = b"pinready/ngdev/index-canary/v1"
    spki = base64.b64encode(hashlib.sha256(label + b"/spki").digest()).decode()
    cert = hashlib.sha256(label + b"/cert").hexdigest()
    return {
        "cert_sha256_hex": cert,
        "spki_sha256_b64": spki,
        "key_type": "EC",
        "curve": "secp384r1",
        "key_size": 384,
        "subject_cn": "Halvorsen Meridian Trust Anchor G3",
        "subject_o": "Halvorsen Meridian",
        "issuer_cn": "Halvorsen Meridian Trust Anchor G3",
        "ca_owner": "Halvorsen Meridian",
        "ca_type": "root",
        "not_before": "2024-03-11T00:00:00Z",
        "not_after": "2049-03-11T00:00:00Z",
        "status": "active",
        "revocation_status": None,
        "trust_stores": {},
        "is_p256_ca": False,
        "server_auth": True,
        "trusted_by": [],
        "children": 0,
        "src": [_NGD_SRC],
        "has_pem": False,
    }


def is_real(e: dict) -> bool:
    return _NGD_SRC not in e.get("src", [])


def compute_stats(cas: list[dict]) -> dict:
    real = [e for e in cas if is_real(e)]
    p256 = [e for e in real if e["is_p256_ca"]]
    by = lambda items, k: {s: sum(1 for e in items if e[k] == s) for s in sorted({e[k] for e in items})}  # noqa: E731
    return {
        "total_cas": len(real),
        "with_pem": sum(1 for e in real if e["has_pem"]),
        "without_pem": sum(1 for e in real if not e["has_pem"]),
        "unique_spki": len({e["spki_sha256_b64"] for e in real if e["spki_sha256_b64"]}),
        "by_status": by(real, "status"),
        "by_ca_type": by(real, "ca_type"),
        "p256_total": len(p256),
        "p256_by_status": {s: sum(1 for e in p256 if e["status"] == s) for s in ("active", "expired", "revoked")},
        "p256_by_ca_type": by(p256, "ca_type") if p256 else {},
        "p256_server_auth_active": sum(1 for e in p256 if e["server_auth"] and e["status"] == "active"),
        "p256_unique_spki": len({e["spki_sha256_b64"] for e in p256 if e["spki_sha256_b64"]}),
        "by_curve": by([e for e in real if e["key_type"] == "EC"], "curve"),
    }


def top_p256(index: dict, n: int = 15) -> list[dict]:
    """Group P-256 CAs by SPKI (pins target keys) and rank by likely exposure:
    active first, then number of issued CA certs, trust-store listings, roots."""
    groups: dict[str, list[dict]] = {}
    for e in index["cas"]:
        if e["is_p256_ca"] and e["spki_sha256_b64"] and is_real(e):
            groups.setdefault(e["spki_sha256_b64"], []).append(e)
    rank_status = {"active": 0, "expired": 1, "revoked": 2}

    def score(item):
        spki, es = item
        best = min(rank_status[e["status"]] for e in es)
        tls = any(e["server_auth"] for e in es)
        stores = max(len(e["trusted_by"]) for e in es)
        kids = sum(e["children"] for e in es)
        roots = any(e["ca_type"] == "root" for e in es)
        return (best, not tls, -stores, -kids, not roots, es[0]["subject_cn"] or "", spki)

    out = []
    for spki, es in sorted(groups.items(), key=score)[:n]:
        lead = sorted(es, key=lambda e: (rank_status[e["status"]], e["ca_type"] != "root"))[0]
        out.append({
            "spki_sha256_b64": spki,
            "name": lead["subject_cn"],
            "ca_owner": lead["ca_owner"],
            "ca_type": lead["ca_type"],
            "status": lead["status"],
            "certs_sharing_key": len(es),
            "statuses": sorted({e["status"] for e in es}),
            "issued_ca_records": sum(e["children"] for e in es),
            "server_auth": any(e["server_auth"] for e in es),
            "trusted_by": sorted({t for e in es for t in e["trusted_by"]}),
            "github_queries": [f'"{spki}"', f'"sha256/{spki}"'],
        })
    return out
