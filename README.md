# pinready

**Will your website or mobile app keep working through the 2027 ECDSA P-256 CA distrust?**

pinready tells you, in plain words, whether a site's certificate chain or an
app's certificate pins depend on a CA key that browsers and operating systems
stop trusting in 2027.

> Status: **Phase 0 — validation.** The CA index builder and a validation
> script are here. The CLI, GitHub Action and website come next.

## Phase 0: build the CA index

```bash
pip install cryptography requests
python scripts/build_index.py --inspect
```

Downloads the public [CCADB](https://www.ccadb.org/resources) exports
(`AllCertificateRecordsCSVFormatv5`, `AllCertificatePEMsCSVFormat`, Mozilla
`PublicAllIntermediateCertsWithPEMCSV`), parses every certificate and writes
`data/index.json`, keyed by SPKI SHA-256 (base64) and certificate SHA-256 (hex).
Expired and revoked CAs are kept and tagged, because shipped apps still pin them.

## Phase 0: measure hit rate

```bash
python scripts/validate.py --domains domains.txt --apks apks/ --json-out results.json
```

Domain checks need a direct connection to port 443 (a TLS-inspecting proxy
would show its own chain). App checks look for pins in dex, native libraries,
React Native bundles and XML resources, and for bundled certificates.
Obfuscated or encrypted strings can hide pins.

## License

Code: [FSL-1.1-ALv2](LICENSE) (Functional Source License 1.1, Apache 2.0 future
license). Study dataset and report: CC BY 4.0. See [NOTICE](NOTICE).

pinready by NG Development · https://ngdev.org/pinready

Questions or help fixing it? help@ngdev.org
