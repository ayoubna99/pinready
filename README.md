<h1>
  <picture>
    <source srcset="web/assets/logo-dark.svg" media="(prefers-color-scheme: dark)">
    <img src="web/assets/logo.svg" alt="pinready" height="56">
  </picture>
</h1>

**Will your website or mobile app keep working through the 2027 ECDSA P-256 CA distrust?**

pinready tells you, in plain words, whether a site's certificate chain or an
app's certificate pins depend on a CA key on the P-256 curve, which browsers and
operating systems stop trusting in 2027.

## What changes, and when

| Date | Change | Source |
|---|---|---|
| Jan 15, 2027 | Cloudflare finishes reissuing managed certificates: CA chain **and** leaf key move from P-256 to P-384 | [Cloudflare](https://blog.cloudflare.com/pq-your-domain/) |
| Jan 15, 2027 | Apple Root Program 2.1: CAs may no longer sign subscriber certificates with P-256 CA keys | [Apple policy §1.7.1](https://github.com/apple/apple-root-program/blob/main/policy.md#171-ecdsa-p-256-keys-in-ca-certificates) |
| Feb 23, 2027 | Windows removes trust in ECDSA P-256 **root** certificates | official Microsoft source pending |
| Mar 15, 2027 | Chrome 164+, Edge (and WebView2), Firefox and Apple reject any chain containing a P-256 CA key | [Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/) · [Edge](https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/) · [Firefox](https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/Hz2eddjL68c) · [Apple](https://github.com/apple/apple-root-program/blob/main/policy.md#171-ecdsa-p-256-keys-in-ca-certificates) |

A P-256 key in your *own* (leaf) certificate is fine as long as the CAs above it
are not P-256.

## Install and run

```bash
pip install .
pinready example.com
pinready app-release.apk
pinready app.aab app.ipa res/xml/network_security_config.xml
pinready path/to/your/repo          # scans configs, Info.plist, source files, bundled certs
pinready https://github.com/owner/repo   # a public GitHub or GitLab repo (add /tree/BRANCH for a branch)
```

A repository URL downloads only that repo's archive (into memory; nothing is
written to disk). A bare host like `github.com` is checked as a website. For a
private repo, clone it and pass the folder. Pins and certificates in test,
sample and example folders are not counted (they don't ship in the app), and a
file listing many CAs is treated as a trust store, not a pin set; both are
mentioned in the notes.

Every run starts with `pinready vX.Y.Z — NG Development (ngdev.org)`, gives a
one-sentence verdict and a one-sentence fix, then details with sources.

| Option | |
|---|---|
| `--json` / `--sarif` | machine-readable output (`-o FILE` to write it to a file) |
| `-v` | show info findings and every location |
| `--no-live` | don't check the domains found in an app's pinning config live |
| `--offline` | don't download the latest signed CA index; use the bundled one |
| `--index FILE` | use a specific CA index file |
| `--share` | send the result summary (never file contents) to the public stats. Off by default. |

Exit codes: `0` pass, `1` warning, `2` fail, `3` error. pinready sends nothing
anywhere unless you pass `--share`.

## What it checks

**Apps** (`.apk`, `.aab`, `.xapk`/`.apks`, `.ipa`, raw config files, source folders, public GitHub/GitLab repos)
- `network_security_config` pins (bare base64 SPKI digests), from binary AXML (APK)
  or aapt2 protobuf XML (AAB), found by content even when resource names are obfuscated
- `sha256/…` pins, CA-matching bare base64 and hex certificate fingerprints in
  `classes*.dex`, native libraries (including Flutter `libapp.so`), React Native
  bundles, and assets, in ASCII and UTF-16
- iOS `NSPinnedDomains` and TrustKit pins in `Info.plist`, strings in the app
  binary and frameworks, and FairPlay detection ("binary encrypted — use your own build")
- bundled PEM/DER certificates in `assets/`, `res/raw/` and the app bundle
- the domains in pinning configs, checked live, so you learn when "your website
  is fixed, but your app isn't"

**Websites**: the live certificate chain, including extra certificates the server sends.

**Rules** (deterministic): a pin to a P-256 CA with no backup to a non-P-256
key, a pin to an expired or revoked CA, a P-256 CA in a live chain → critical.
A single pin, a pinned Cloudflare leaf key, a bundled P-256 CA or a bundled
certificate expiring within 12 months → high. A P-256 leaf under a safe CA →
info, explicitly not a browser failure.

**Limits**: pins hidden by obfuscation, encryption or runtime download cannot be seen.

## CA index

`pinready/data/index.json` is built from the public [CCADB](https://www.ccadb.org/resources)
exports by `scripts/build_index.py` (expired and revoked CAs are kept, because
shipped apps still pin them). pinready downloads the latest index from
`https://pinready.ngdev.org/index.json`, uses it only if its Ed25519 signature
verifies against the key built into pinready, and otherwise falls back to the
bundled copy and says how old it is.

## GitHub Action

See [`action/`](action/README.md).

## Development

```bash
pip install -e '.[test,build]'
pytest
python scripts/build_index.py              # rebuild the CA index from live CCADB
python scripts/validate.py --domains domains.txt --apks apks/
python scripts/batch_study.py --dir apps/ --out study.jsonl
```

## License

Code: [FSL-1.1-ALv2](LICENSE) (Functional Source License 1.1, Apache 2.0 future
license). Study dataset and report: CC BY 4.0. See [NOTICE](NOTICE).

pinready by NG Development · https://pinready.ngdev.org

Questions or help fixing it? help@ngdev.org
