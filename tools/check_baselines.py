#!/usr/bin/env python3
"""Verify SHA-256 integrity of local protected boot image baselines.

Set PDX_BASELINES_DIR (default: ./baselines) and PDX_COLD_BASELINE
(default: ./baselines/boot-r125b-te-baseline.img) to match your local layout.
"""
from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path

BASE_DIR = Path(os.environ.get("PDX_BASELINES_DIR", "baselines"))
COLD_IMG = Path(os.environ.get("PDX_COLD_BASELINE", str(BASE_DIR / "boot-r125b-te-baseline.img")))

BASELINES = [
    ("nm-fp-f3-c6r2 (primary 4K fallback)", BASE_DIR / "nm-fp-f3-c6r2" / "boot-nm-fp-f3-c6r2-stable.img",
     "5517591892841b2150d62273a84c40a23f501c668ef563cd972e9c08caa5af55"),
    ("nm-r81-b1 (secondary 4K fallback)", BASE_DIR / "nm-r81-b1" / "boot-nm-r81-b1-stable.img",
     "074ac5b370d27f1f05764d2ede7734a59bf48688f0f32a6c5bd46acae6db940f"),
    ("nm-r72-c135 (tertiary 4K fallback)", BASE_DIR / "nm-r72-c135" / "boot-nm-r72-c135-stable.img",
     "1f9d2fd6d3c38059482b160d5eb83f6857ffd4e83adbd79e6c5a238742287e76"),
    ("nm-r72-c134 (quaternary 4K fallback)", BASE_DIR / "nm-r72-c134" / "boot-nm-r72-c134-stable.img",
     "af8c33f4bec347bda32246877c6a0c5165b54967b75a44ffa81f104b8a46804e"),
    ("r125b (emergency cold fallback)", COLD_IMG,
     "b79fa0ace4d829d4aabd158eca0b4cf1f855ce15fb723e572ed659a6091b603a"),
]

def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def main() -> int:
    ok = True
    for label, path, expected in BASELINES:
        if not path.is_file():
            print(f"MISS  {label}: {path}")
            ok = False
            continue
        got = sha256(path)
        if got != expected:
            print(f"FAIL  {label}: got={got} expected={expected}")
            ok = False
        else:
            print(f"OK    {label}: {got}")
    print("ALL 5 PROTECTED BASELINES INTACT." if ok else "BASELINE CHECK FAILED OR MISSING.")
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main())
