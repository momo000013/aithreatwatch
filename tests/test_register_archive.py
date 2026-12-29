"""Archive relue du registre IA : lignes valides, uniques, et affichées avec les cas actuels."""
import datetime as dt
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import register_ai  # noqa: E402
from countries_ew import COUNTRIES  # noqa: E402

arch = json.loads((ROOT / "data" / "register_ai_archive.json").read_text(encoding="utf-8"))
for v in arch.values():
    assert "2018-01-01" <= dt.date.fromisoformat(v["first"]).isoformat() <= "2025-12-31" and v["title"] and v["link"].startswith("https://")
    assert all(c in COUNTRIES for c in v["cc"]) and v["sources"], v
assert len({" ".join(v["title"].lower().split()) for v in arch.values()}) == len(arch)
root = Path(tempfile.mkdtemp())
(root / "data").mkdir()
(root / "out").mkdir()
(root / "data" / "register_ai_archive.json").write_text(json.dumps(arch), encoding="utf-8")
story = {"title": "Bank hit by AI attack", "link": "https://e.com/1", "date": "2026-12-20T00:00:00Z", "topic": "attack", "cc": ["CH"], "sources": ["x"]}
(root / "ai.json").write_text(json.dumps({"stories": [story]}), encoding="utf-8")
register_ai.build(root / "ai.json", root / "out", root)
page = (root / "out" / "register.html").read_text(encoding="utf-8")
assert f"kept for good: {len(arch) + 1} attacks" in page and 'data-mh="2019-08"' in page
assert len(json.loads((root / "data" / "register_ai.json").read_text(encoding="utf-8"))) == 1   # l'archive reste à part
print("fail=0")
