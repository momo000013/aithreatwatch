"""Page d'un pays : le chiffre et la liste disent la même chose, un pays sans attaque a un fichier vide (zéro dit clairement)."""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import dash_ai
from countries_ew import COUNTRIES

read = lambda n: (ROOT / "site" / n).read_text(encoding="utf-8")
S = lambda t, d, cc, topic="attack", **k: {"title": t, "link": "https://example.org/" + t, "date": d, "cc": cc, "topic": topic, "sources": ["A"], **k}
AI = {"generated": "2026-12-30T12:00:00Z", "countries": {"FR": {"name": "France", "region": "EU"}, "LU": {"name": "Luxembourg", "region": "EU"}},
      "stories": [S("a", "2026-12-30T10:00:00Z", ["FR"], ai_role="used"), S("b", "2026-12-20", ["FR"], sources=["A", "B"]), S("c", "2026-12-29T10:00:00Z", ["FR"], "research"), S("d", "2026-12-29T10:00:00Z", [])], "cves": []}


def test_counter_equals_list():
    d, lst = dash_ai.build(AI, lambda t: "")
    c = dash_ai.cases(AI)
    assert set(c) == {"FR", "LU", "KP"} and c["LU"]["items"] == []
    for n in (7, 30, 90):
        assert sum(r[2] == "attack" and "FR" in r[1] and r[0] >= d["nowd"] - n for r in d["ai"]) == sum(x["d"] >= c["FR"]["nowd"] - n for x in c["FR"]["items"])
    a = c["FR"]["items"][0]
    assert a["note"] == ["AI used by attackers", "A"] and a["link"].startswith("https://") and c["FR"]["items"][1]["src"] == 2
    assert {r[5] for r in lst["items"]} == {"attack", "research"}


def test_articles_are_kept_when_stories_are_joined():
    import reviewed_cases as rc
    a = S("a1", "2026-12-28T10:00:00Z", ["FR"])
    for o in (S("b1", "2026-12-27T10:00:00Z", ["FR"], sources=["B"]), S("c1", "2026-12-29T10:00:00Z", ["FR"], sources=["C"]), S("A1", "2026-12-29T11:00:00Z", ["FR"], sources=["D"])):
        rc.remember_merge(a, o)
    x = dash_ai.cases({**AI, "stories": [a]})["FR"]["items"][0]
    assert [r[1] for r in x["a"]] == ["b1", "a1", "c1"] and x["n"] == 4 and x["first"][:10] == "2026-12-27" and x["last"][:10] == "2026-12-29"


def test_page_is_wired():
    h = read("country.html")
    assert 'data-page="country" data-site="ai"' in h and "https://thethreatwatch.com" in re.search(r"img-src ([^;]+);", h)[1]
    assert h.index("country-directory.js") < h.index("country-brief.js?") < h.index("country.js?") < h.index("dash.js?")
    sup = re.search(r"new Set\('([^']+)'", read("country-directory.js"))[1].split()
    assert set(sup) <= set(COUNTRIES)   # « suivi » veut dire reconnu par la collecte
    assert "Following a country" in read("privacy.html")
    r = (ROOT / "render_ai.py").read_text(encoding="utf-8")
    assert r.count('id="c-pick"') == 1 and "country.html?c=" in r
