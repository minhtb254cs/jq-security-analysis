#!/usr/bin/env bash
# Export the focused deliverables to Office formats with pandoc.
# Runs on the HOST (needs pandoc >= 3 and python3), not inside the jq-sec container, because
# pandoc lives on the host. From Git Bash:  bash scripts/export_docs.sh
#   report/report_focused.md   -> report/report_focused.docx
#   report/slides_focused.md   -> report/slides_focused.pptx   (via scripts/slides_to_pptx.py)
set -eu
cd "$(dirname "$0")/.."
PANDOC=${PANDOC:-pandoc}
# On Windows/Git Bash the usable interpreter is often `python`, not `python3` (which hits the
# Microsoft Store alias); pick whichever resolves to a real interpreter.
PY=${PYTHON:-}
if [ -z "$PY" ]; then
  for c in python3 python py; do
    command -v "$c" >/dev/null 2>&1 && "$c" -c "import sys" >/dev/null 2>&1 && { PY=$c; break; }
  done
fi
[ -n "$PY" ] || { echo "no working python found (set PYTHON=...)" >&2; exit 1; }
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# report -> docx (with a table of contents)
"$PANDOC" report/report_focused.md -o report/report_focused.docx --toc --toc-depth=2 -V lang=en
echo "wrote report/report_focused.docx"

# slides -> pptx. The transform makes the human-readable deck pandoc-friendly:
# YAML title slide, drop '---' separators and bare evidence-path captions, '> notes:' -> speaker notes.
"$PY" scripts/slides_to_pptx.py report/slides_focused.md "$TMP/slides_pptx.md"
"$PANDOC" "$TMP/slides_pptx.md" -o report/slides_focused.pptx --slide-level=2
echo "wrote report/slides_focused.pptx"
