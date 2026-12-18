# pinready GitHub Action

Checks your app build, pinning config or domains for the 2027 ECDSA P-256 CA
distrust, and uploads findings to GitHub code scanning.

```yaml
- uses: actions/checkout@v4
- uses: ngdev/pinready/action@v1
  id: pinready
  with:
    targets: "app/src/main/res/xml/network_security_config.xml build/app-release.apk"
    fail-on: critical        # critical | high | never
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: pinready.sarif
```

No telemetry: the action never sends results anywhere.

pinready by NG Development · https://ngdev.org/pinready · Questions or help fixing it? help@ngdev.org
