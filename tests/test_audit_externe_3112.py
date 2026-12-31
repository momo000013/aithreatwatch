"""Audit externe du 31.12.2026 : doublons du registre IA réunis, fausses attaques retirées, contrôle des doublons possibles."""
import datetime as dt
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import collect_ai as a  # noqa: E402
import register_ai as r  # noqa: E402
import reviewed_cases as c  # noqa: E402

DAY = dt.date(2026, 12, 31)


def row(title, first="2026-12-28"):
    return {"title": title, "first": first, "link": "https://e.com/" + title[:9], "cc": [], "sources": []}


def test_ids_are_used_once():
    ids = [k for g in c.REPLAYS.values() for k in g.split()]
    assert len(ids) == len(set(ids)) and not set(ids) & c.NOT_ATTACK


def test_reviewed_rows_are_joined_with_the_first_date():
    reg = {k: row(k, f"2026-12-{d}") for k, d in (("df10dc0e946d", 24), ("d54bf9ea4a08", 23), ("2403d061d9e4", 25), ("c002359fe010", 28), ("autre", 28))}
    c.reconcile(reg, {"c002359fe010"}, {})
    assert set(reg) == {"c002359fe010", "autre"} and reg["c002359fe010"]["first"] == "2026-12-23"


def test_exam_cheating_is_not_an_attack():
    for t in ("Soupçons de fraude à l'examen d'infirmier : l'IA utilisée", "Prüfungsteilnehmer schickte Prüfungsbogen an KI: Hacker?"):
        assert a.topic(t) != "attack", t
    assert a.topic("University hit by AI-powered cyberattack during exams") == "attack"


def test_numbers_in_any_language():
    assert r.numbers("données de 1,1 million") == r.numbers("1.1 million patients") == {1100000}
    assert r.numbers("860 000 voyageurs") == r.numbers("860,000 travelers") == {860000}
    assert r.numbers("CVE-2026-140097, en 2026, 17 États") == set()


def test_possible_doubles_only_signals():
    reg = {"a": row("Dataiku: French AI giant hit by data breach"), "b": row("Dataiku : le géant français victime d'un piratage"), "c": row("Norce breach: AI agents blamed"),
           "d": row("Dataiku hacked", "2026-12-10")}
    before = dict(reg)
    out = r.possible_doubles(reg, DAY)
    assert [{x["id"] for x in p["rows"]} for p in out] == [{"a", "b"}] and reg == before   # d : plus de sept jours d'écart


def test_caravancrawler_is_one_case():
    reg = {k: row(k, "2026-12-29") for k in ("39f9b9584a4b", "6a0dbd9b0691", "autre")}
    c.reconcile(reg, {"39f9b9584a4b"}, {})
    assert set(reg) == {"39f9b9584a4b", "autre"}
    same = [a.same_affair(t, "2026-12-29") for t in ("CaravanCrawler: AI agents refused banks, then hacked Exchange", "AI hack saw dozens of Uzbek computer systems breached in 16 hours")]
    assert same[0] is not None and same[0] == same[1]
