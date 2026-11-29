#!/usr/bin/env python3
"""Negative control: copy a plain-SQL dump without some data rows.

usage: drop_dump_row.py <plain.sql> <schema.table> <first column value | '*'> > <out.sql>
With a key, exactly one row must be removed; with '*', every row of the table (at least one).
Otherwise the script fails.
"""
import sys

if len(sys.argv) != 4:
    sys.exit("usage: drop_dump_row.py <plain.sql> <schema.table> <first column value | '*'>")
src, table, key = sys.argv[1], sys.argv[2], sys.argv[3]
removed, in_block = 0, False
with open(src, encoding="utf-8") as f:
    for line in f:
        if line.startswith(f"COPY {table} ("):
            in_block = True
        elif in_block and line.rstrip("\n") == "\\.":
            in_block = False
        elif in_block and (key == "*" or line.split("\t", 1)[0] == key):
            removed += 1
            continue
        sys.stdout.write(line)
if (key == "*" and removed < 1) or (key != "*" and removed != 1):
    sys.exit(f"expected to remove {'every row' if key == '*' else '1 row'} of {table} with key {key}, removed {removed}")
print(f"removed {removed} row(s) of {table} (key {key})", file=sys.stderr)
