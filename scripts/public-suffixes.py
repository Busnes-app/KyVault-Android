#!/usr/bin/env python3
"""Turns the public suffix list into the form the app reads: no comments, and names as they appear in addresses.

    curl -fsS https://publicsuffix.org/list/public_suffix_list.dat -o list.dat
    python3 scripts/public-suffixes.py list.dat kit/src/main/resources/org/kysecurity/vault/public-suffixes.txt
"""
import sys

HEADER = """// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// The public suffix list, https://publicsuffix.org/list/, version {}.
// Written by scripts/public-suffixes.py: comments removed, names in ASCII form.
"""


def ascii_rule(rule):
    mark = "!" if rule.startswith("!") else "*." if rule.startswith("*.") else ""
    name = rule[len(mark):]
    if "*" in name:
        sys.exit(f"A wildcard this app does not read: {rule}")
    labels = [part if part.isascii() else "xn--" + part.lower().encode("punycode").decode() for part in name.split(".")]
    return mark + ".".join(labels).lower()


def main(source, target):
    with open(source, encoding="utf-8") as file:
        lines = [line.strip() for line in file]
    version = next(line for line in lines if line.startswith("// VERSION:")).split(":", 1)[1].strip()
    rules = [ascii_rule(line.split()[0]) for line in lines if line and not line.startswith("//")]
    if len(rules) < 9_000 or "co.uk" not in rules or "github.io" not in rules:
        sys.exit("This is not the whole list")
    with open(target, "w", encoding="ascii", newline="\n") as file:
        file.write(HEADER.format(version) + "\n".join(rules) + "\n")
    print(len(rules), "rules")


main(*sys.argv[1:])
