#!/usr/bin/env python3
"""Re-run file extraction on saved raw_response.md files (no regeneration)."""
import json, shutil, sys
sys.path.insert(0, str(__import__("pathlib").Path(__file__).parent))
from pathlib import Path
import generate  # noqa: only uses extract()

for d in sorted(Path(__file__).parent.glob("*_[0-9]")):
    raw = d / "raw_response.md"
    if not raw.exists():
        continue
    for p in d.iterdir():
        if p.name in ("raw_response.md", "prompt.txt", "meta.json"):
            continue
        shutil.rmtree(p) if p.is_dir() else p.unlink()
    files = generate.extract(raw.read_text(), d)
    meta = json.loads((d / "meta.json").read_text())
    meta["files"] = files
    (d / "meta.json").write_text(json.dumps(meta, indent=2))
    print(d.name, len(files), "app.py" in files)
