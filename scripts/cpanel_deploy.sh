#!/bin/sh
# Copy the website to a document root and build py/pinready.zip there.
# Used by .cpanel.yml; works without Python (falls back to the zip command).
set -e
DEST="$1"
[ -n "$DEST" ] || { echo "usage: $0 DOCUMENT_ROOT" >&2; exit 1; }
mkdir -p "$DEST/assets" "$DEST/py"
cp -f web/index.html web/privacy.html web/favicon.ico "$DEST/"

# .htaccess: keep the block cPanel's "Setup Python App" writes (it runs the API at /api).
BEGIN_MARK="# DO NOT REMOVE. CLOUDLINUX PASSENGER CONFIGURATION BEGIN"
END_MARK="# DO NOT REMOVE. CLOUDLINUX PASSENGER CONFIGURATION END"
TMP="$DEST/.htaccess.new"
: > "$TMP"
if [ -f "$DEST/.htaccess" ] && grep -qF "$BEGIN_MARK" "$DEST/.htaccess"; then
  sed -n "/$BEGIN_MARK/,/$END_MARK/p" "$DEST/.htaccess" > "$TMP"
  echo "" >> "$TMP"
fi
cat web/.htaccess >> "$TMP"
mv -f "$TMP" "$DEST/.htaccess"
cp -Rf web/assets/. "$DEST/assets/"

for py in python3 /usr/bin/python3 /usr/local/bin/python3 /opt/alt/python311/bin/python3 \
          /opt/alt/python39/bin/python3 /opt/alt/python38/bin/python3 python3.12 python3.11 python3.9 python3.8 python3.6; do
  if command -v "$py" >/dev/null 2>&1 && "$py" scripts/build_web.py --out "$DEST/py/pinready.zip"; then
    exit 0
  fi
done

if command -v zip >/dev/null 2>&1; then
  rm -f "$DEST/py/pinready.zip"
  zip -q -9 -r "$DEST/py/pinready.zip" pinready -i '*.py' 'pinready/data/index.json' \
    -x '*/__pycache__/*' 'pinready/cli.py' 'pinready/__main__.py' 'pinready/index/remote.py' \
       'pinready/index/build.py' 'pinready/index/ccadb.py' 'pinready/scan/domain.py' 'pinready/scan/repo.py'
  echo "wrote $DEST/py/pinready.zip (zip command)"
  exit 0
fi

echo "Could not build py/pinready.zip: no Python 3.6+ and no zip command on this server." >&2
exit 1
