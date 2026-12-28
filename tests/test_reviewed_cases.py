import datetime as dt
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import reviewed_cases as r
import dash_ai
import register_ai

NOW = dt.datetime(2026, 12, 27, 9, 37, tzinfo=dt.timezone.utc)
rs = [
    {"title": "Le bilan des attaques d'agents IA autonomes sur des systèmes suisses double en une semaine",
     "link": "https://example.com/rts", "date": "2026-12-02T13:11:39Z", "topic": "attack", "cc": ["CH", "IT"]},
    {"title": "Ça commence : chez nos voisins suisses, des pirates armés d'IA ont percé deux infrastructures vitales",
     "link": "https://example.com/lesnums", "date": "2026-11-30T08:00:00Z", "topic": "attack", "cc": ["CH"]},
    {"title": "Mehr Cyberangriffe in Europa: Transa Opfer eines KI-gestützten Hacks",
     "link": "https://example.com/old-transa", "date": "2026-12-23T00:00:00Z", "topic": "attack", "cc": ["CH"]},
    {"title": "Another Swiss AI cyberattack", "link": "https://example.com/a", "date": "2026-12-26T08:00:00Z", "topic": "attack", "cc": ["CH"]},
    {"title": "Mehr Cyberangriffe in Europa: Transa Opfer eines KI-gestützten Hacks",
     "link": "https://example.com/new-transa", "date": "2026-12-26T09:00:00Z", "topic": "attack", "cc": ["CH"]},
]
ordinary, summaries = r.partition(rs)
out = r.restore(ordinary, summaries, NOW)
assert len(summaries) == 2 and all(s["topic"] == "research" for s in summaries)
assert {s["link"] for s in out if s["topic"] == "attack"} == {r.TRANSA["link"], "https://example.com/a", "https://example.com/new-transa"}
assert next(s for s in out if s["link"] == r.TRANSA["link"])["status"] == "suspected"
assert r.restore([], [], NOW)[0]["link"] == r.TRANSA["link"]
assert r.restore([], [], NOW + dt.timedelta(days=366)) == []
countries = {"CH": {"name": "Switzerland", "region": "EU"}, "IT": {"name": "Italy", "region": "EU"}}
data = {"generated": NOW.isoformat(), "stories": out, "countries": countries, "cves": []}
dash, _ = dash_ai.build(data, lambda t: "Other")
assert sum(row[2] == "attack" and "CH" in row[1].split() for row in dash["ai"]) == 3
assert dash_ai.spark(data)["total"] == 3
with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    (root / "data").mkdir()
    (root / "out").mkdir()
    db = root / "data/register_ai.json"
    db.write_text(json.dumps({str(i): {**s, "first": s["date"][:10], "sources": []} for i, s in enumerate(rs[:3])}))
    source = root / "data/ai.json"
    source.write_text(json.dumps(data))
    register_ai.build(source, root / "out", root)
    reg = json.loads(db.read_text())
    assert len(reg) == 3
    assert all(not r.is_aggregate(s) for s in reg.values())
    assert any(s["title"] == r.TRANSA["title"] and s["first"] == "2026-12-18" for s in reg.values())
print("reviewed case regressions ok")

# New links survive a change of headline/language. An unrelated incident
# at the same company is kept even if its title mentions the same victim.
earlier = dict(title="Incident at Company", first="2026-12-20")
later = dict(title="Même cas", first="2026-12-22")
rows = {"a": earlier, "b": later, "c": dict(earlier, first="2026-12-28")}
r.reconcile(rows, {"b"}, {"b": ["a"]})
assert set(rows) == {"b", "c"} and rows["b"]["first"] == "2026-12-20"
assert rows["b"]["aliases"] == ["a"]
rows["a"] = earlier
r.reconcile(rows, {"a"}, {})
assert set(rows) == {"a", "c"} and rows["a"]["aliases"] == ["b"]
rows = {key: {"first": "2026-12-27"} for group in r.REPLAYS.values() for key in group.split()}
r.reconcile(rows, set(), {})
assert len(rows) == len(r.REPLAYS)
print("historical aliases ok")

rows = {"a": {"first": "2026-12-20", "aliases": ["b"]},
        "b": {"first": "2026-12-22"}}
r.reconcile(rows, {"a", "b"}, {})
assert len(rows) == 2

keys = [k for g in r.REPLAYS.values() for k in g.split()]
assert len(keys) == len(set(keys)) and not set(keys) & r.NOT_ATTACK
orig, r.link_id = r.link_id, lambda link: link
base = {"topic": "attack", "sources": ["A"], "cc": []}
out = r.merge_replays([dict(base, link="88730ec671a2", date="2026-12-26", cc=["KR"]), dict(base, link="other", date="2026-12-26"),
                       dict(base, link="22fc81d517f4", date="2026-12-25"), dict(base, link="780246697a9c", date="2026-12-25")])
r.link_id = orig
assert [(s["link"], s["date"], s["topic"]) for s in out] == [
    ("88730ec671a2", "2026-12-25", "attack"), ("other", "2026-12-26", "attack"), ("780246697a9c", "2026-12-25", "research")]
print("reviewed replays ok")
