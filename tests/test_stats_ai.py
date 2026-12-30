"""Chiffres des cas documentés, niveau de preuve du registre et thème « désinformation politique »."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import register_ai  # noqa: E402
import render_ai  # noqa: E402
import stats_ai as s  # noqa: E402

x = lambda t, u="": {"title": t, "summary": u}  # noqa: E731
assert s.tools(x("Group uses Claude Code to steal data")) == ["claudecode"], "Claude Code n'est pas compté aussi comme Claude"
assert set(s.tools(x("Attackers use ChatGPT and Cursor"))) == {"chatgpt", "cursor"}
assert s.tools(x("The database cursor was left open", "A cairn of stones")) == []
assert s.sectors(x("Attack on hospital", "The hospital was hit. Banks were warned.")) == ["health"], "la suite du résumé ne compte pas"
assert s.sectors(x("Attack on a shop", "Data was stolen, according to the news agency of a bank")) == []
h = s.section([x("Attack with Claude Code on a hospital"), x("Attack")])
assert "50.0 %" in h and "not a ranking of safety" in h
assert register_ai.evidence({"title": "Company confirms AI-driven attack"}) == "confirmed" and register_ai.evidence({"title": "Suspected AI attack on bank"}) == "suspected"
assert register_ai.evidence({"title": "AI agents attack bank", "status": "confirmed"}) == "confirmed" and register_ai.evidence({"title": "AI agents attack bank"}) == "reported"
assert "political" in render_ai.themes("AI-generated deepfake video targets candidate before election") and "political" not in render_ai.themes("Deepfake CEO scam costs firm $25 million")
print("test_stats_ai : ok")
