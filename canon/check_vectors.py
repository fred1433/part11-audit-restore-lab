#!/usr/bin/env python3
"""Recheck the vector file without PostgreSQL.

For each vector: its sha256 is the SHA-256 of its canonical_text, and the Python implementation
of canon_v1 (canon/canon_v1.py, written from the specification, not from the SQL) produces exactly
that canonical_text from the row. The SQL implementation is checked against the same vectors by
tests/pgtap/URS-10_canonical_form.sql.
"""
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import canon_v1  # noqa: E402

vectors = json.loads((Path(__file__).parent / "canon_v1_vectors.json").read_text(encoding="utf-8"))
bad = []
for v in vectors:
    if hashlib.sha256(v["canonical_text"].encode("utf-8")).hexdigest() != v["sha256"]:
        bad.append(v["name"] + " (sha256)")
    if canon_v1.vector_text(v["table"], v["row"]) != v["canonical_text"]:
        bad.append(v["name"] + " (python canon_v1)")
print(f"{len(vectors)} vectors: sha256 and Python canon_v1 checked" + (f"; wrong: {bad}" if bad else ", all consistent"))
raise SystemExit(1 if bad else 0)
