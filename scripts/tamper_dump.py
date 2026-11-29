#!/usr/bin/env python3
"""Negative control: copy a plain-SQL dump with one value changed, and optionally SQL appended.

usage: tamper_dump.py <plain.sql> <schema.table> <first column value> <column> <old value> <new value>
                      [<file of SQL appended at the end>] > <out.sql>
The row must exist and hold <old value> in <column>, otherwise the script fails.
"""
import sys

if len(sys.argv) not in (7, 8):
    sys.exit("usage: tamper_dump.py <plain.sql> <schema.table> <key> <column> <old value> <new value> [<append.sql>]")
src, table, key, column, old, new = sys.argv[1:7]
changed, cols = 0, None
with open(src, encoding="utf-8") as f:
    for line in f:
        if line.startswith(f"COPY {table} ("):
            cols = [c.strip().strip('"') for c in line[len(f"COPY {table} ("):line.index(")")].split(",")]
            if column not in cols:
                sys.exit(f"{table} has no column {column}")
        elif cols is not None and line.rstrip("\n") == "\\.":
            cols = None
        elif cols is not None:
            fields = line.rstrip("\n").split("\t")
            if fields[0] == key:
                i = cols.index(column)
                if fields[i] != old:
                    sys.exit(f"{table} {key}: {column} is {fields[i]!r}, expected {old!r}")
                fields[i] = new
                line = "\t".join(fields) + "\n"
                changed += 1
        sys.stdout.write(line)
if changed != 1:
    sys.exit(f"expected to change 1 row of {table} with key {key}, changed {changed}")
if len(sys.argv) == 8:
    with open(sys.argv[7], encoding="utf-8") as f:
        sys.stdout.write("\n" + f.read())
print(f"changed {table} {key}: {column} {old} -> {new}", file=sys.stderr)
