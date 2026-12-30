"""Rôle de l'IA dans une attaque : mots-clés, réponse du modèle, réponse hors format, jamais deux fois la même question."""
import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import ai_relevance  # noqa: E402
import ai_role  # noqa: E402

for title, want in {
    "Transa hit by a cyberattack, AI assistance suspected": "suspected",
    "Microsoft Links Ivanti Credential Abuse to Suspected AI-Assisted Storm-3429 Campaign": "suspected",
    "DoorDash discloses data breach caused by AI-powered cyberattack": "used",
    "Fake bankers: Ukraine uncovers deepfake scam targeting Pole": "used",
    "Six Taiwanese Nationals Arrested in Philippines Over Suspected AI Deepfake Scam": "suspected",   # corrigé ensuite par le modèle
    "Vercel removes 9,100 malicious AI skills stealing Windows credentials": "target",
    "Five-day cyberattack runs up a large bill": "unclear",
}.items():
    assert ai_role.keyword_role(title) == want, (title, ai_role.keyword_role(title))

calls = []


def fake(http, key, rows, prompt):
    calls.append(len(rows))
    assert "What part does AI play" in prompt
    return [{"i": 0, "role": "target"}, {"i": 1, "role": "nonsense"}, {"i": 99, "role": "used"}, {"i": -1, "role": "used"}, "x"]


ai_relevance._ask = fake
with tempfile.TemporaryDirectory() as t:
    os.chdir(t)
    mk = lambda: [{"title": "Google code stolen", "topic": "attack", "date": "2026-12-30"}, {"title": "Something happened", "topic": "attack", "date": "2026-12-29"},
                  {"title": "A new law", "topic": "policy", "date": "2026-12-30"}]
    os.environ.pop("ANTHROPIC_API_KEY", None)
    s = mk(); ai_role.apply(None, s)
    assert not calls and s[0]["ai_role"] == "unclear" and s[0]["ai_role_by"] == "keywords" and "ai_role" not in s[2]
    os.environ["ANTHROPIC_API_KEY"] = "test"
    s = mk(); ai_role.apply(None, s)
    assert calls == [2] and s[0]["ai_role"] == "target" and s[0]["ai_role_by"] == "model" and s[1]["ai_role_by"] == "keywords", s
    s = mk(); ai_role.apply(None, s)
    assert calls == [2, 1] and s[0]["ai_role"] == "target", calls   # le premier n'est pas redemandé
    assert set(json.loads(Path("data/ai_roles.json").read_text())) == {"google code stolen", "something happened"}
    os.chdir(ROOT)
print("ok")
