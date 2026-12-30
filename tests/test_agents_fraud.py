"""Accidents d'agents et fraudes : liste complète, compteur à part, techniques et pertes jamais inventées."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import agents_ai as a
import fraud_ai as f


def test_agents():
    L = a.load(ROOT)
    assert len(L) >= 18 and len({x["title"] for x in L}) == len(L) and L == sorted(L, key=lambda x: x["date"], reverse=True)
    s = a.section(L)
    assert "never added to the attacks" in s and s.count("<tr>") == len(L) + 1 and "Cause disputed by the maker" in s


def test_techniques():
    t = f.techniques
    assert t("Mother loses over $52,000 to deepfake scam impersonating daughter on Viber") == ["family"]
    assert {"video", "exec", "meeting"} <= set(t("Finance worker pays out $25 million after video call with deepfake ‘chief financial officer’"))
    assert "voice" in t("Clonage vocal : une arnaque") and "kyc" in t("Deepfakes bypass bank KYC checks") and "interview" in t("North Korea places fake IT workers")
    assert t("AI agents attack a hospital") == [] and "family" not in t("‘Boyfriend’ was deepfake romance scam") and "kyc" not in t("Bank improves identity verification")


def test_loss():
    assert f.loss("Father lost $30,000 to AI voice scam") == "$30,000" and f.loss("un homme en Chine perd 26 000 euros") == "26 000 euros"
    for no in ("Hackers demand $5 million ransom", "Binance Details AI Tool Role in $6.3 Billion Cyberattack", "Losses could reach $40 billion", "Scammer paid Facebook 7c per view", "AI startup raises $25 million"):
        assert f.loss(no) == "", no


def test_reviewed_losses():
    L = {x["id"]: x for x in json.loads((ROOT / "data" / "cases_ully.json").read_text(encoding="utf-8"))["cases"]}
    for k, v in json.loads((ROOT / "data" / "case_losses.json").read_text(encoding="utf-8")).items():
        assert k in L and v in L[k]["title"] + " " + L[k]["summary"], k
