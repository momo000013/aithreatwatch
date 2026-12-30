"""Recherche et réalité : comptage prudent, liens vers la liste comptée, glossaire complet."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import reality_ai as r  # noqa: E402
import stats_ai  # noqa: E402

x = lambda t, u="": {"title": t, "summary": u}  # noqa: E731
assert r.tags(x("Agent tries prompt injection")) == ["r:inject"]
assert r.tags(x("Chatbot reveals the shop's hidden instructions")) == [], "un prompt système lu n'est pas une injection"
assert r.tags(x("Water supply poisoned")) == [] and r.tags(x("Attack on an MCP server")) == ["r:mcp"]
assert "r:mcp" in stats_ai.tags(x("Attack on an MCP server")) and stats_ai.labels([x("Attack on an MCP server")])["r:mcp"] == r.NAMES["mcp"]
h = r.section([x("Attack on an MCP server"), x("SQL attack")], [{"title": "A study of MCP <security>", "link": "https://arxiv.org/abs/1", "date": "2026-12-29"}])
assert 'g=r:mcp">1</a>' in h and "&lt;security&gt;" in h and "g=r:poison" not in h and "it does not show that the attack happened" in h
assert len({w for w, *_ in r.GLOSSARY}) == len(r.GLOSSARY) and all(d.endswith(".") for _, d, *_ in r.GLOSSARY)
print("test_reality_ai : ok")
