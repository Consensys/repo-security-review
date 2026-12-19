#!/usr/bin/env python3
"""Turn a Python dependency file into a plain `name==version` list for pip-audit.

Usage: py_pins.py <requirements*.txt | Pipfile.lock | poetry.lock>

pip-audit must never resolve or install anything from the scanned repo: a
requirements file can carry `-e .`, `git+…`, `--index-url` or sdists whose
setup.py would run on the reviewer's machine, and running `poetry` inside the
repo can install plugins the project declares. This helper only *reads* the
file and prints exact pins, which `pip-audit --no-deps --disable-pip` can audit
offline from the vulnerability database alone. Anything that is not an exact
`name==version` pin (options, URLs, editable installs, ranges) is skipped and
reported on stderr. Standard library only (poetry.lock needs Python 3.11+).
"""
import json
import os
import re
import sys

NAME = r"[A-Za-z0-9][A-Za-z0-9._-]*"
PIN = re.compile(rf"^\s*({NAME})\s*(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9.+!_-]+)\s*(?:;.*)?$")


def from_requirements(path):
    pins, skipped = [], 0
    with open(path, encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = raw.split(" #", 1)[0].strip()
            if not line or line.startswith("#"):
                continue
            m = PIN.match(line)
            if m:
                pins.append((m.group(1), m.group(2)))
            else:
                skipped += 1
    return pins, skipped


def from_pipfile_lock(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    pins, skipped = [], 0
    for section in ("default", "develop"):
        for name, meta in (data.get(section) or {}).items():
            ver = str((meta or {}).get("version", ""))
            if ver.startswith("=="):
                pins.append((name, ver[2:]))
            else:
                skipped += 1
    return pins, skipped


def from_poetry_lock(path):
    import tomllib
    with open(path, "rb") as f:
        data = tomllib.load(f)
    pins = [(p["name"], p["version"]) for p in data.get("package", [])
            if p.get("name") and p.get("version") and (p.get("source") or {}).get("type") in (None, "legacy")]
    skipped = len(data.get("package", [])) - len(pins)
    return pins, skipped


def main():
    if len(sys.argv) != 2:
        print("usage: py_pins.py <file>", file=sys.stderr)
        return 2
    path = sys.argv[1]
    base = os.path.basename(path)
    try:
        if base == "Pipfile.lock":
            pins, skipped = from_pipfile_lock(path)
        elif base == "poetry.lock":
            pins, skipped = from_poetry_lock(path)
        else:
            pins, skipped = from_requirements(path)
    except Exception as e:
        print(f"py_pins: cannot read {base}: {e}", file=sys.stderr)
        return 1
    seen = set()
    for name, ver in pins:
        if not re.fullmatch(NAME, name) or not re.fullmatch(r"[A-Za-z0-9.+!_-]+", ver):
            skipped += 1
            continue
        key = (name.lower(), ver)
        if key not in seen:
            seen.add(key)
            print(f"{name}=={ver}")
    if skipped:
        print(f"py_pins: skipped {skipped} entries in {base} that are not exact pins", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
