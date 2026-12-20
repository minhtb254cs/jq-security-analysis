#!/usr/bin/env bash
# Build the course-project report (report/report_DAMH.md) into a Word .docx that follows the
# HUST "Do an mon hoc" cover template (report/assets/logo_hust.png is the faculty logo).
# Runs on the HOST (needs pandoc >= 3 and python), not in the jq-sec container.
#   -> report/report_DAMH.docx
# The pandoc reference document is regenerated here (pandoc default + a centered "Center" paragraph
# style used for the cover), so no binary reference file needs to live in the repo.
set -eu
cd "$(dirname "$0")/.."
PANDOC=${PANDOC:-pandoc}
PY=${PYTHON:-}
if [ -z "$PY" ]; then
  for c in python3 python py; do
    command -v "$c" >/dev/null 2>&1 && "$c" -c "import sys" >/dev/null 2>&1 && { PY=$c; break; }
  done
fi
[ -n "$PY" ] || { echo "no working python found (set PYTHON=...)" >&2; exit 1; }
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

# 1. reference.docx = pandoc default + a centered "Center" style for the title page
"$PANDOC" --print-default-data-file reference.docx > "$TMP/ref.docx"
"$PY" - "$TMP" <<'PY'
import sys, zipfile, os, re
tmp = sys.argv[1]
with zipfile.ZipFile(tmp + "/ref.docx") as z:
    z.extractall(tmp + "/ref")
p = tmp + "/ref/word/styles.xml"
s = open(p, encoding="utf8").read()
style = ('<w:style w:type="paragraph" w:styleId="Center"><w:name w:val="Center"/>'
         '<w:basedOn w:val="BodyText"/><w:qFormat/>'
         '<w:pPr><w:spacing w:after="80"/><w:jc w:val="center"/></w:pPr></w:style>')
if 'w:styleId="Center"' not in s:
    s = s.replace("</w:styles>", style + "</w:styles>")
    open(p, "w", encoding="utf8").write(s)
# repack
out = tmp + "/ref2.docx"
if os.path.exists(out): os.remove(out)
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    base = tmp + "/ref"
    for root, _, files in os.walk(base):
        for f in files:
            full = os.path.join(root, f)
            z.write(full, os.path.relpath(full, base).replace("\\", "/"))
PY

# 2. render the report (manual TOC field inside the markdown, so no --toc)
"$PANDOC" report/report_DAMH.md --reference-doc="$TMP/ref2.docx" -o report/report_DAMH.docx

# 3. drop the ZIP's folder entries (Word/cloud co-editing rejects them)
zip -d report/report_DAMH.docx '*/' >/dev/null 2>&1 || true
echo "wrote report/report_DAMH.docx"
