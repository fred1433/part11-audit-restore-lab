#!/usr/bin/env python3
"""Negative control: copy a plain-SQL dump without one data row.

usage: drop_dump_row.py <plain.sql> <schema.table> <first column value> > <out.sql>
Exactly one row must be removed, otherwise the script fails.
"""
import sys

if len(sys.argv) != 4:
    sys.exit("usage: drop_dump_row.py <plain.sql> <schema.table> <first column value>")
src, table, key = sys.argv[1], sys.argv[2], sys.argv[3]
removed, in_block = 0, False
with open(src, encoding="utf-8") as f:
    for line in f:
        if line.startswith(f"COPY {table} ("):
            in_block = True
        elif in_block and line.rstrip("\n") == "\\.":
            in_block = False
        elif in_block and line.split("\t", 1)[0] == key:
            removed += 1
            continue
        sys.stdout.write(line)
if removed != 1:
    sys.exit(f"expected to remove 1 row of {table} with key {key}, removed {removed}")
print(f"removed 1 row of {table} (key {key})", file=sys.stderr)
