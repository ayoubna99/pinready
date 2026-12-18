"""Public source repositories: download the repo archive into memory and scan it.

Only the archive of the given repository is downloaded (GitHub or GitLab). Nothing is
written to disk and nothing else is sent. Private repositories: clone them and run
pinready on the folder.
"""

from __future__ import annotations

import io
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

from .. import __version__
from ..index import CAIndex
from ..model import ScanInput
from .files import scan_entries, zip_entries
from .zipsafe import SafeZip, UnsafeArchive

MAX_DOWNLOAD = 200 * 1024 * 1024
TIMEOUT = 60

_NAME = r"[A-Za-z0-9_.-]+"
_RX = re.compile(
    rf"^(?:https?://)?(?:www\.)?(?P<host>github\.com|gitlab\.com)/"
    rf"(?P<path>{_NAME}(?:/{_NAME})+?)"
    rf"(?:\.git)?(?:/-)?(?:/(?:tree|blob)/(?P<ref>[^?#]+?))?/?(?:[?#].*)?$")


@dataclass(frozen=True)
class RepoRef:
    host: str
    path: str  # owner/name (GitLab may have subgroups)
    ref: str | None = None

    @property
    def url(self) -> str:
        base = f"https://{self.host}/{self.path}"
        return base + (f"/tree/{self.ref}" if self.ref else "")

    @property
    def archive_url(self) -> str:
        ref = urllib.parse.quote(self.ref or "HEAD", safe="")
        if self.host == "github.com":
            return f"https://github.com/{self.path}/archive/{ref}.zip"
        name = self.path.rsplit("/", 1)[-1]
        return f"https://gitlab.com/{self.path}/-/archive/{ref}/{name}-{ref}.zip"


def parse_repo(target: str) -> RepoRef | None:
    """A GitHub or GitLab repository URL, or None. A bare host (github.com) is a website."""
    m = _RX.match(target.strip())
    if not m:
        return None
    host, path, ref = m.group("host"), m.group("path"), m.group("ref")
    parts = path.split("/")
    if host == "github.com":
        if len(parts) != 2 or parts[0] in {"orgs", "settings", "topics", "marketplace", "sponsors"}:
            return None
    path = path.removesuffix(".git")
    return RepoRef(host=host, path=path, ref=ref.rstrip("/") if ref else None)


def download(url: str, limit: int = MAX_DOWNLOAD) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": f"pinready/{__version__}"})
    buf = io.BytesIO()
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:  # noqa: S310 (github.com / gitlab.com only)
        while chunk := r.read(1 << 20):
            if buf.tell() + len(chunk) > limit:
                raise UnsafeArchive(f"repository archive is larger than {limit // (1024 * 1024)} MB")
            buf.write(chunk)
    return buf.getvalue()


def scan_repo(repo: RepoRef, index: CAIndex) -> ScanInput:
    out = ScanInput(input_type="repo", target=repo.url)
    try:
        data = download(repo.archive_url)
    except urllib.error.HTTPError as e:
        if e.code in (401, 403, 404):
            out.errors.append(f"Could not download {repo.url} (HTTP {e.code}). If it is private or the "
                              "branch name is wrong, clone it and run pinready on the folder.")
        else:
            out.errors.append(f"Could not download {repo.url} (HTTP {e.code}).")
        return out
    except UnsafeArchive as e:
        out.errors.append(f"{e}. Clone it and run pinready on the folder instead.")
        return out
    except (urllib.error.URLError, OSError) as e:
        out.errors.append(f"Could not download {repo.url}: {getattr(e, 'reason', e)}")
        return out
    try:
        with SafeZip(data, repo.url) as z:
            scan_entries(out, zip_entries(z), index)
    except UnsafeArchive as e:
        out.errors.append(f"Could not read the repository archive: {e}")
    return out
