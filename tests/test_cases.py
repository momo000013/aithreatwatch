"""Cas documentés (Frank Ully) : import contrôlé, pages, compteur à part."""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cases_ai as c


def raw(n=3, **k):
    return {"license": "CC BY 4.0", "license_url": "https://l.test/", "as_of": "2026-12-30", "suggested_citation": "x", "url": "https://u.test/",
            "incidents": [{"id": f"2026-12-0{i}-case-name", "date": f"2026-12-0{i}", "title": f"Phishing <b> case {i}", "summary": "An attacker used AI to phish.", "caveat": "One source.", "role": "augmented",
                           "victim_countries": ["CH", "MG"], "attacker_countries": [], "key_case": i == 1, "sources": [{"name": "S", "url": "https://s.test/a", "date": "2026-12-01"}], "link": "https://u.test/#x", **k} for i in range(1, n + 1)]}


def test_import():
    root = Path(tempfile.mkdtemp())
    (root / "data").mkdir()
    assert len(c.refresh(root, get=lambda u: raw(), force=True)["cases"]) == 3
    keep = (root / "data" / "cases_ully.json").read_bytes()
    for bad in (raw(1), {**raw(), "license": "All rights reserved"}, raw(role="unknown"), raw(id="../../x"), raw(sources=[{"name": "S", "url": "javascript:x"}])):
        assert len(c.refresh(root, get=lambda u, bad=bad: bad, force=True)["cases"]) == 3
        assert (root / "data" / "cases_ully.json").read_bytes() == keep   # anomalie : dernière copie valable gardée
    out = Path(tempfile.mkdtemp())
    assert c.build(root, out, get=lambda u: raw())["n"] == 3
    p = (out / "case" / "2026-12-01-case-name.html").read_text(encoding="utf-8")
    assert "<b> case" not in p and "Frank Ully" in p and "CC BY 4.0" in p and "Switzerland, Madagascar" in p and "KEY CASE" in p and "phishing-analysis" in p
    assert len(json.loads((out / "cases.json").read_text(encoding="utf-8"))["rows"]) == 3


def test_kind():
    k = lambda t: c.kind({"title": t, "summary": ""})
    assert k("Ransomware gang uses AI") == "ransomware" and k("AI agents steal customer data") == "theft" and k("Something happened") == "other"


def test_real_file():
    d = json.loads((Path(__file__).resolve().parents[1] / "data" / "cases_ully.json").read_text(encoding="utf-8"))
    assert len(d["cases"]) >= 1397 and len({x["id"] for x in d["cases"]}) == len(d["cases"])
    assert all(c.country(cc)[0] != cc for x in d["cases"] for cc in x["victim_countries"] + x["attacker_countries"])
