"""Source repositories: URL parsing, test-folder handling, archive scanning (no network)."""

import pytest

from helpers import NOW, make_zip, spki

from pinready.engine import evaluate
from pinready.scan import detect, scan_target
from pinready.scan import repo as repo_mod
from pinready.scan.repo import parse_repo


@pytest.mark.parametrize("url,host,path,ref", [
    ("https://github.com/square/okhttp", "github.com", "square/okhttp", None),
    ("github.com/square/okhttp.git", "github.com", "square/okhttp", None),
    ("https://github.com/square/okhttp/tree/release/4.x", "github.com", "square/okhttp", "release/4.x"),
    ("https://gitlab.com/group/sub/project", "gitlab.com", "group/sub/project", None),
    ("https://gitlab.com/group/project/-/tree/dev", "gitlab.com", "group/project", "dev"),
])
def test_parse_repo(url, host, path, ref):
    r = parse_repo(url)
    assert (r.host, r.path, r.ref) == (host, path, ref)


@pytest.mark.parametrize("target", ["github.com", "https://github.com", "github.com/square",
                                    "https://example.com/a/b", "api.github.com"])
def test_not_a_repo(target):
    assert parse_repo(target) is None


def test_bare_host_is_still_a_website():
    assert detect("github.com") == "domain"
    assert detect("https://github.com/square/okhttp") == "repo"


def test_archive_urls():
    assert parse_repo("github.com/a/b").archive_url == "https://github.com/a/b/archive/HEAD.zip"
    assert parse_repo("github.com/a/b/tree/v1/x").archive_url == "https://github.com/a/b/archive/v1%2Fx.zip"
    assert parse_repo("gitlab.com/g/p").archive_url == "https://gitlab.com/g/p/-/archive/HEAD/p-HEAD.zip"


def _fake_repo(monkeypatch, files):
    data = make_zip({f"proj-abc123/{k}": v for k, v in files.items()})
    monkeypatch.setattr(repo_mod, "download", lambda url, limit=0: data)


def test_repo_with_p256_pin_fails(index, monkeypatch):
    pin = spki("int_p256")
    _fake_repo(monkeypatch, {
        "app/src/main/java/Net.kt": f'CertificatePinner.Builder().add("api.test", "sha256/{pin}")'.encode(),
        "README.md": b"hello",
    })
    scan = scan_target("https://github.com/acme/app", index)
    assert scan.input_type == "repo" and scan.target == "https://github.com/acme/app"
    assert scan.pin_sets[0].location == "app/src/main/java/Net.kt"
    assert evaluate(scan, index, now=NOW).verdict == "fail"


def test_test_folders_not_counted(index, monkeypatch):
    pin = spki("int_p256")
    _fake_repo(monkeypatch, {
        "okhttp/src/test/java/PinnerTest.kt": f'"sha256/{pin}"'.encode(),
        "samples/demo/Main.kt": f'"sha256/{pin}"'.encode(),
        "src/main/Lib.kt": b"no pins here",
    })
    scan = scan_target("https://github.com/acme/lib", index)
    r = evaluate(scan, index, now=NOW)
    assert r.verdict == "pass" and not scan.pin_sets
    assert any("2 test or sample file(s)" in n for n in scan.notes)


def test_ca_list_file_not_counted(monkeypatch):
    from pinready.index.store import load_index
    big = load_index()
    many = "\n".join(f'"{v}",' for v in list(big._spki)[:40])
    _fake_repo(monkeypatch, {"src/main/ca_keys.json": many.encode()})
    scan = scan_target("https://github.com/acme/lib", big)
    assert not scan.pin_sets and any("list many CAs" in n for n in scan.notes)


def test_download_failure_is_an_error(index, monkeypatch):
    import urllib.error

    def boom(url, limit=0):
        raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
    monkeypatch.setattr(repo_mod, "download", boom)
    r = evaluate(scan_target("https://github.com/acme/private", index), index, now=NOW)
    assert r.verdict == "error"


def test_local_folder_uses_same_rules(index, tmp_path):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "T.kt").write_text(f'"sha256/{spki("int_p256")}"')
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "A.kt").write_text(f'"sha256/{spki("root_p384")}"')
    scan = scan_target(str(tmp_path), index)
    assert [p.value for s in scan.pin_sets for p in s.pins] == [spki("root_p384")]


@pytest.mark.parametrize("pasted", ["https://github.com/square/okhttp\u200b", " <https://github.com/square/okhttp> ",
                                    '"github.com/square/okhttp"', "\ufeffgithub.com/square/okhttp/"])
def test_pasted_repo_urls(pasted):
    assert detect(pasted) == "repo"


def test_code_host_path_on_website_check_explains(index, monkeypatch):
    from pinready.model import LiveChain
    from pinready.scan import domain
    monkeypatch.setattr(domain, "fetch_chain", lambda host: LiveChain(host=host, ok=False, error="x"))
    scan = scan_target("https://github.com/orgs/acme", index)  # not a repo URL
    assert scan.input_type == "domain" and scan.target == "github.com"
    assert any("To scan a repository" in n for n in scan.notes)


def test_pins_in_doc_comments_not_counted(index, monkeypatch):
    pin = spki("int_p256")
    _fake_repo(monkeypatch, {"lib/src/commonMain/kotlin/CertificatePinner.kt": (
        "/**\n * Example:\n *     .add(\"example.com\", \"sha256/" + pin + "\")\n */\n"
        "// also sha256/" + pin + "\nclass CertificatePinner\n").encode()})
    scan = scan_target("https://github.com/acme/lib", index)
    assert not scan.pin_sets
    assert any("code comments" in n for n in scan.notes)


@pytest.mark.parametrize("folder", ["android-test-app/src/main/res/xml", "lib/src/jvmTest/kotlin",
                                    "regression-test/src", "okhttp-testing-support/src/main"])
def test_more_test_folder_names(index, monkeypatch, folder):
    pin = spki("int_p256")
    _fake_repo(monkeypatch, {f"{folder}/A.kt": f'"sha256/{pin}"'.encode()})
    assert not scan_target("https://github.com/acme/lib", index).pin_sets


def test_latest_is_not_a_test_folder(index, monkeypatch):
    _fake_repo(monkeypatch, {"latest/A.kt": f'"sha256/{spki("int_p256")}"'.encode()})
    assert scan_target("https://github.com/acme/lib", index).pin_sets
