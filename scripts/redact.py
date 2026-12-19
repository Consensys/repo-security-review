#!/usr/bin/env python3
"""Mask secret-looking values in grep output before an agent reads it.

Reads `path:line:text` lines (grep -n output) on stdin and masks every run of
12+ token characters in the text part that look like a value rather than an
identifier (it contains a digit, or is 24+ characters long), keeping the first
4 and last 3 characters (the skill's redaction rule). The path and line number are kept
intact so findings stay locatable. Standard library only.
"""
import re
import sys

TOKEN = re.compile(r"[A-Za-z0-9+/_\-]{12,}")


def mask(m):
    s = m.group(0)
    if not (any(c.isdigit() for c in s) or len(s) >= 24):
        return s  # looks like an identifier (e.g. aws_secret_access_key)
    return s[:4] + "*" * (len(s) - 7) + s[-3:]


def redact_line(line):
    parts = line.split(":", 2)
    if len(parts) == 3 and parts[1].isdigit():
        return f"{parts[0]}:{parts[1]}:{TOKEN.sub(mask, parts[2])}"
    return TOKEN.sub(mask, line)


def main():
    for raw in sys.stdin:
        sys.stdout.write(redact_line(raw.rstrip("\n")) + "\n")


if __name__ == "__main__":
    main()
