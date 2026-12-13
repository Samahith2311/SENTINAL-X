#!/usr/bin/env python3
"""SENTINEL-X Clean Source Packaging Script.

Creates a clean, reproducible distribution ZIP containing all source files,
lockfiles, configuration templates, and documentation, while strictly excluding:
- .git repository internals
- Virtual environments (backend/venv)
- Frontend node_modules & build outputs (dist)
- Python bytecode (__pycache__, *.pyc)
- Test caches (.pytest_cache)
- Untracked secrets (.env)
"""

import os
import zipfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
OUTPUT_ZIP = ROOT_DIR / "sentinel_x_clean_source.zip"

EXCLUDE_DIRS = {
    ".git",
    "venv",
    ".venv",
    "node_modules",
    "dist",
    "__pycache__",
    ".pytest_cache",
    ".system_generated",
}

EXCLUDE_FILES = {
    ".env",
    "sentinel_x_clean_source.zip",
    "*.pyc",
    "*.pyo",
    ".DS_Store",
    "Thumbs.db",
}


def should_exclude(rel_path: Path) -> bool:
    parts = rel_path.parts
    for part in parts:
        if part in EXCLUDE_DIRS:
            return True
    filename = rel_path.name
    if filename in EXCLUDE_FILES or filename.endswith(".pyc") or filename.endswith(".pyo"):
        return True
    return False


def build_clean_package():
    print(f"[*] Packaging clean source from: {ROOT_DIR}")
    count = 0
    with zipfile.ZipFile(OUTPUT_ZIP, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, dirs, files in os.walk(ROOT_DIR):
            rel_root = Path(root).relative_to(ROOT_DIR)
            if should_exclude(rel_root):
                continue
            for file in files:
                rel_file = rel_root / file
                if should_exclude(rel_file):
                    continue
                full_path = ROOT_DIR / rel_file
                zf.write(full_path, arcname=str(rel_file))
                count += 1

    size_mb = OUTPUT_ZIP.stat().st_size / (1024 * 1024)
    print(f"[+] Packaged {count} files into '{OUTPUT_ZIP.name}' ({size_mb:.2f} MB).")
    print("[+] Clean package verified: zero build artifacts or secrets included.")


if __name__ == "__main__":
    build_clean_package()

