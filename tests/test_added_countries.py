"""Huit pays ajoutés (31.12.2026) : reconnus, sans confondre l'État de Géorgie ou Lebanon (Missouri) avec un pays."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from countries_ew import COUNTRIES, HOMONYMS  # noqa: E402
from country_words import COUNTRY_WORDS as W  # noqa: E402


def test_added_countries():
    assert {"NC", "SY", "KN", "UZ", "MG", "TT", "LB", "GE"} <= set(COUNTRIES)
    assert W["Syrian"] == "SY" and W["Beyrouth"] == "LB" and not HOMONYMS & set(W)
    assert 'not in ("Georgia", "Lebanon")' in (ROOT / "collect_ai.py").read_text(encoding="utf-8")


if __name__ == "__main__":
    test_added_countries()
    print("ok")
