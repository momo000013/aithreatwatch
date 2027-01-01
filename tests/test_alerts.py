"""Alertes : règles, bornes de dates, et même fichier d'affichage que les autres sites."""
import datetime as dt
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import alerts_ai as a  # noqa: E402

NOW = dt.datetime(2027, 1, 10, 12, tzinfo=dt.timezone.utc)
cve = lambda i, **k: {"cve": f"CVE-2027-{i}", "product": "Ollama", "published": "2027-01-08", "cvss": 9.8, "desc": "x", "exploited": False, **k}
st = lambda i, **k: {"title": f"t{i}", "link": f"https://e.org/{i}", "date": "2027-01-09T10:00:00Z", "sources": ["A", "B"], "topic": "attack", "ai_role": "used", "status": "reported", **k}
d = {"cves": [cve(1, exploited=True, kev_added="2027-01-07"), cve(2, exploited=True, kev_added="2026-10-01"), cve(3, epss=.5), cve(4, epss=.01), cve(5), cve(6, epss=.5, published="2026-12-01"),
              cve(7, exploited=True)],
     "stories": [st(1), st(2, sources=["A"]), st(3, sources=["A"], status="confirmed"), st(4, status="suspected"), st(5, ai_role="suspected"), st(6, topic="research"),
                 st(7, date="2027-01-01T00:00:00Z"), st(8, ai_role="unclear")]}
got = a.build(d, NOW)
assert {x["id"] for x in got if x["level"] == "high"} == {"kev:CVE-2027-1", "crit:CVE-2027-3"}, got
assert sorted(x["title"] for x in got if x["level"] == "medium") == ["t1", "t3"]
assert [x["first"] for x in got] == sorted((x["first"] for x in got), reverse=True)
assert all(set(x) == {"id", "level", "title", "text", "url", "first"} for x in got)
assert a.build({}, NOW) == []
page = (ROOT / "render_ai.py").read_text(encoding="utf-8")
assert page.count('id="alerts"') == 1 and 'id="alert-count"' in page and "alerts.js?v=" in page
print("alertes : OK")
