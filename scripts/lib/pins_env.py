#!/usr/bin/env python3
"""pins_env.py: read a KEY=value pins file the way bash sources it, following its includes.

A pins file is `KEY=value` lines (an optional pair of double quotes around the value is dropped) and comments. One
include form is understood, the one a site pins file uses to pull in the shared toolchain and pack pins:

    . "$(dirname "${BASH_SOURCE[0]}")/RELATIVE/PATH.env"

resolved against the including file's directory, read at that point (a later line wins, as in bash). Any other line
that starts with `.` or `source` is refused (ValueError): a pins file never runs anything else.

  read_env(path) -> dict          every key of the file and its includes
  files(path) -> [path, ...]      the file and every file it includes, in reading order
"""
import os
import re
import sys

INCLUDE = re.compile(r'^\. "\$\(dirname "\$\{BASH_SOURCE\[0\]\}"\)/([^"$`\\]+)"\s*$')
KV = re.compile(r"^([A-Z0-9_]+)=(.*)$")


def _walk(path, seen):
    path = os.path.normpath(path)
    if path in seen:
        raise ValueError(f"{path}: included twice")
    seen.append(path)
    out = {}
    with open(path) as f:
        for n, line in enumerate(f, 1):
            s = line.rstrip("\n")
            m = INCLUDE.match(s)
            if m:
                out.update(_walk(os.path.join(os.path.dirname(path), m.group(1)), seen)[0])
                continue
            if re.match(r"^\s*(\.|source)\s", s):
                raise ValueError(f"{path}:{n}: unsupported include form")
            m = KV.match(s)
            if m:
                v = m.group(2).strip()
                if len(v) >= 2 and v[0] == v[-1] == '"':
                    v = v[1:-1]
                out[m.group(1)] = v
    return out, seen


def read_env(path):
    return _walk(path, [])[0]


def files(path):
    return _walk(path, [])[1]


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: pins_env.py FILE", file=sys.stderr)
        sys.exit(2)
    for k, v in sorted(read_env(sys.argv[1]).items()):
        print(f"{k}={v}")
