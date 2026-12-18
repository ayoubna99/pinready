# pinready website

Static site. App files are scanned in the browser with Pyodide running the same
`pinready` engine as the CLI; domain checks, result summaries and contact
messages go to the pinready API (`apiBase` in `assets/config.js`).

Build (creates `web/py/pinready.zip` with the engine and CA index):

```bash
python scripts/build_web.py
```

Deploy `web/` to Cloudflare Pages (build command `python scripts/build_web.py`,
output directory `web`). `_headers` sets the CSP; if you change `apiBase`, update
`connect-src` there too.

Local preview: `python scripts/build_web.py && python -m http.server -d web 8000`
