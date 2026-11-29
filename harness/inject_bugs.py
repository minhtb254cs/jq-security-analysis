#!/usr/bin/env python3
"""Apply one seeded security bug to a fresh jq-1.8.2 checkout.

Each bug is a small, reachable defect of a distinct CWE class. Used by
scripts/injection.sh to measure which analysers (static + dynamic) detect it.

usage: inject_bugs.py <bug-id> <src-dir>
"""
import sys, pathlib, re

def patch(path, old, new, count=1):
    p = pathlib.Path(path)
    t = p.read_text()
    assert t.count(old) >= count, f"anchor not found in {path}: {old!r}"
    p.write_text(t.replace(old, new, count))

def bug1(src):  # CWE-121 stack-based buffer overflow (unsafe strcpy)
    # Reached whenever jq prints any JSON string. Trigger: a string > 15 bytes.
    patch(f"{src}/src/jv_print.c",
          "  char buf[32];\n  put_char('\"', F, S, T);",
          "  char buf[32];\n"
          "  /* INJECTED BUG1 CWE-121: unbounded copy into fixed stack buffer */\n"
          "  char ovbuf[16];\n"
          "  strcpy(ovbuf, jv_string_value(str));\n"
          "  if (ovbuf[0] == 0x01) return; /* keep ovbuf live */\n"
          "  put_char('\"', F, S, T);")

def bug2(src):  # CWE-193/787 off-by-one heap overflow (reintroduces CVE-2015-8863)
    # Reverts the historical tokenadd() bounds fix. Trigger: 256-char number literal.
    patch(f"{src}/src/jv_parse.c",
          "  if (p->tokenpos >= (p->tokenlen - 1)) {",
          "  /* INJECTED BUG2 CWE-193: reverted bounds check, off-by-one heap write */\n"
          "  if (p->tokenpos == p->tokenlen) {")

def bug3(src):  # CWE-787 unbounded sprintf into undersized buffer
    # Reached when printing a non-BMP codepoint with ascii output (jq -a). Trigger: emoji.
    patch(f"{src}/src/jv_print.c",
          '        c -= 0x10000;\n'
          '        snprintf(buf, sizeof(buf), "\\\\u%04x\\\\u%04x",',
          '        c -= 0x10000;\n'
          '        /* INJECTED BUG3 CWE-787: sprintf into 8-byte buffer needs 13 bytes */\n'
          '        char small[8];\n'
          '        sprintf(small, "\\\\u%04x\\\\u%04x",\n')
    patch(f"{src}/src/jv_print.c",
          "                0xDC00 | (c & 0x003ff));\n"
          "      }\n"
          "      put_str(buf, F, S, T);",
          "                0xDC00 | (c & 0x003ff));\n"
          "        put_str(small, F, S, T);\n"
          "        continue;\n"
          "      }\n"
          "      put_str(buf, F, S, T);")

def bug4(src):  # CWE-416 use-after-free
    # Reached whenever a number is printed. Frees the dtoa scratch then reads it.
    patch(f"{src}/src/jv_print.c",
          "          put_str(jvp_dtoa_fmt(C, buf, d), F, S, flags & JV_PRINT_ISATTY);",
          "          /* INJECTED BUG4 CWE-416: read heap buffer after it is freed */\n"
          "          const char* nsrc = jvp_dtoa_fmt(C, buf, d);\n"
          "          size_t nlen = strlen(nsrc) + 1;\n"
          "          char* dup = jv_mem_alloc(nlen);\n"
          "          memcpy(dup, nsrc, nlen);\n"
          "          jv_mem_free(dup);\n"
          "          put_str(dup, F, S, flags & JV_PRINT_ISATTY);")

BUGS = {"bug1": bug1, "bug2": bug2, "bug3": bug3, "bug4": bug4}
META = {
 "bug1": ("CWE-121", "stack buffer overflow (strcpy)", "src/jv_print.c", "jvp_dump_string"),
 "bug2": ("CWE-193", "off-by-one heap overflow (CVE-2015-8863 regression)", "src/jv_parse.c", "tokenadd"),
 "bug3": ("CWE-787", "unbounded sprintf to small buffer", "src/jv_print.c", "jvp_dump_string"),
 "bug4": ("CWE-416", "use-after-free", "src/jv_print.c", "jvp_dump_term"),
}

if __name__ == "__main__":
    bid, src = sys.argv[1], sys.argv[2]
    BUGS[bid](src)
    print(f"applied {bid}: {META[bid]}")
