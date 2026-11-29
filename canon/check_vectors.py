#!/usr/bin/env python3
"""Recheck the vector file on its own: each sha256 must be the SHA-256 of its canonical_text."""
import hashlib
import json
from pathlib import Path

vectors = json.loads((Path(__file__).parent / "canon_v1_vectors.json").read_text(encoding="utf-8"))
bad = [v["name"] for v in vectors
       if hashlib.sha256(v["canonical_text"].encode("utf-8")).hexdigest() != v["sha256"]]
print(f"{len(vectors) - len(bad)}/{len(vectors)} vectors consistent" + (f"; wrong: {bad}" if bad else ""))
raise SystemExit(1 if bad else 0)
