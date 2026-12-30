"""Audit externe du 30.12.2026 : titres presque identiques au registre, et Corée du Nord jamais lue comme Corée du Sud."""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import register_ai as r  # noqa: E402
import reviewed_cases as c  # noqa: E402

k = r.title_key
assert k("Attacco hacker con AI nei servizi bancari: conti bloccati - www.il-meridiano.it") == k("Attacco hacker con AI nei servizi bancari: conti bloccati")
assert k("AI-assisted cyber attack sparks talks") == k("AI-assisted cyberattack sparks talks")
assert k("Bank A hit by AI attack") != k("Bank B hit by AI attack") and k("AI attack - what we know") != k("AI attack")
assert r.days_apart("2026-12-28", "2026-12-31") == 3
ids = [i for g in c.REPLAYS.values() for i in g.split()]
assert len(ids) == len(set(ids)), "un lien dans deux affaires"
src = (Path(__file__).resolve().parents[1] / "collect_ai.py").read_text(encoding="utf-8")
assert '"KP" for k in' in src and 'found.discard("KP")' in src
rx = re.compile(r"\b(" + "|".join(sorted(["North Korean", "Korean", "South Korea"], key=len, reverse=True)) + r")\b")
assert rx.findall("Chinese, North Korean Hackers target South Korea") == ["North Korean", "South Korea"]
lead = c.LEAD["Carnegie-Mellon-2026-12"]
assert c.link_id(lead["link"]) in c.REPLAYS["Carnegie-Mellon-2026-12"].split()
c.REPLAYS["Carnegie-Mellon-2026-12"] += " " + c.link_id("https://example.com/new")
s = c.merge_replays([{"title": "Regional talks", "link": "https://example.com/new", "date": "2026-12-29", "topic": "attack", "sources": ["A"]}])
assert len(s) == 1 and "Carnegie Mellon" in s[0]["title"] and s[0]["_aliases"] == ["https://example.com/new"]
print("audit 30.12 ok")
