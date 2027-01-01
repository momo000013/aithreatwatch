"""Rétrospectives : les attaques viennent du registre, avec les mêmes chiffres."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import retro_ai  # noqa: E402

V = {"first": "2024-05-02", "title": "Deepfake fraud", "link": "https://example.org/a", "cc": ["FR"], "sources": ["X"]}
p = retro_ai.page("2024-05", [], None, None, [V])
assert "<b>1</b><span>AI-driven attacks reported" in p and "Deepfake fraud" in p and "France" in p and "register.html?m=2024-05" in p
q = retro_ai.refresh(p, "2024-05", [])
assert "<b>0</b><span>AI-driven attacks reported" in q and "Deepfake fraud" not in q
assert retro_ai.refresh(q, "2024-05", [V]) == p
by = retro_ai.load_register()
assert sum(map(len, by.values())) > 500 and min(by) < "2023", "archive relue absente"
print("ok")
