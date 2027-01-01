"""Chaque site présente les cinq sites et la page de protection des enfants, pour qui arrive directement dessus."""
from pathlib import Path

t = (Path(__file__).resolve().parent.parent / "render_ai.py").read_text(encoding="utf-8")
b = t[t.index('<section class="five" id="our-sites">'):t.index('<section id="about-data"')]
for u in ("thethreatwatch.com/", "exploitwatch.net/", "aithreatwatch.net/", "swissthreatwatch.ch/", "cyberlabx.ch/"):
    assert u in b or u in t and b.count("You are here") == 1, u
assert b.count("<li>") == 5 and "child-online-safety/" in b and 'href="#our-sites"' in t
print("ok")
