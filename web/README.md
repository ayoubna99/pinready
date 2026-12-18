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

## Deploy on cPanel (pinready.ngdev.org)

1. Create the subdomain `pinready.ngdev.org` with "Share document root" unticked.
2. Git Version Control → clone `https://github.com/ayoubna99/pinready` to `repositories/pinready`.
3. Manage → Pull or Deploy → "Deploy HEAD Commit". `.cpanel.yml` copies the site to
   `~/pinready.ngdev.org` and builds `py/pinready.zip` there (with any Python 3.6+, or the
   `zip` command if the server has no Python).
4. After each push: "Update from Remote", then "Deploy HEAD Commit".

`.htaccess` is the Apache version of `_headers`; keep the two in sync.
