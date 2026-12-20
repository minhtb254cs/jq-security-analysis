#!/usr/bin/env bash
# Build the submission archive for the instructor: full code + inputs + raw results + the final
# report/slides, with only redundant/internal material removed. Runs on the HOST (Git Bash).
#   -> jq-sec-submission.zip  (in the project root)
set -eu
cd "$(dirname "$0")/.."
ROOT=$(pwd)
STAGE=$(mktemp -d)/jq-sec-submission
OUT="$ROOT/jq-sec-submission.zip"
mkdir -p "$STAGE"

# --- included in full (code, fuzzing inputs, environment, ALL raw results incl. scan-build HTML) ---
cp    README.md              "$STAGE/"
cp -r docker scripts harness seeds dict results "$STAGE/"

# --- report: keep only the final deliverables (drop internal/VN drafts and stale renders) ---
mkdir -p "$STAGE/report/assets"
cp report/report_DAMH.md report/report_DAMH.docx "$STAGE/report/"   # main report (source + Word)
cp report/report.md                              "$STAGE/report/"   # full breadth appendix
cp report/slides_content.md                      "$STAGE/report/"   # slide content (deck built separately)
cp report/assets/logo_hust.png                   "$STAGE/report/assets/"
# add the slide deck if a built one exists (pptx/pdf)
for f in report/slides_final.pptx report/slides_final.pdf; do [ -f "$f" ] && cp "$f" "$STAGE/report/"; done

# --- things that must never ship: strip any stray copies defensively ---
find "$STAGE" -name 'CLAUDE.md' -o -name '*.lock' -o -name 'Thumbs.db' -o -name '.DS_Store' | xargs -r rm -f

# --- zip ---
rm -f "$OUT"
( cd "$(dirname "$STAGE")" && zip -rq "$OUT" "jq-sec-submission" )
rm -rf "$(dirname "$STAGE")"
echo "wrote $OUT"
du -h "$OUT" | awk '{print $1" total"}'
