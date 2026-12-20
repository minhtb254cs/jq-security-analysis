"""Transform the human-readable slides_focused.md into a pandoc-friendly deck (--slide-level=2).

 - give the title slide a clean YAML title/subtitle (otherwise the '#' + italic subtitle become
   two separate slides)
 - drop standalone '---' thematic breaks (pandoc breaks on '##'; the rules would add blank slides)
 - drop bare evidence-caption lines (a line that is only a `results/...` path): after a table they
   make pandoc spawn a near-empty continuation slide, and they are clutter on a slide anyway
   (the written report keeps every citation)
 - turn '> notes: ...' into a pandoc speaker-notes div (::: notes ... :::)
 - drop the top '> ' meta blockquote lines
"""
import re, sys

lines = open(sys.argv[1], encoding="utf8").read().splitlines()
out = [
    "---",
    'title: "Following One Bug Through Every Lens"',
    'subtitle: "A focused static & dynamic security analysis of the jq JSON processor"',
    "---",
    "",
]
seen_first_slide = False
for ln in lines:
    s = ln.strip()
    if not seen_first_slide:
        # skip everything in the original header block until the first '## ' slide
        if s.startswith("## "):
            seen_first_slide = True
        else:
            continue
    if s == "---":
        continue
    m = re.match(r"^> notes:\s*(.*)", ln)
    if m:
        out += ["", "::: notes", m.group(1), ":::", ""]
        continue
    if ln.startswith("> "):
        continue
    # a line that is only backticked/plain evidence paths (no prose): drop from slides
    if re.match(r"^`?(results|report|scripts|docker|harness|seeds)/\S", s) and not s.startswith("-"):
        continue
    out.append(ln)
open(sys.argv[2], "w", encoding="utf8", newline="\n").write("\n".join(out) + "\n")
