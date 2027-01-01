"""Aucun texte public ne dit quand le site a commencé ; le journal des versions n'a pas de date."""
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
BAD = re.compile(r"since collection started|start of collection|collection (?:has )?(?:started|began)|15 Dec\b|15 December 2026", re.I)


def test_texts():
    files = [f for f in (ROOT / "site").glob("*") if f.suffix in (".html", ".js")]
    assert len(files) > 5
    assert not [f.name for f in files if BAD.search(f.read_text(encoding="utf-8"))]


def test_changelog():
    log = re.sub(r"<[^>]+>", " ", (ROOT / "site" / "changelog.html").read_text(encoding="utf-8").split("<h2>", 1)[1])
    assert "v1.0" in log and "Launch" in log
    assert not re.search(r"\b20\d\d\b|\b(January|February|April|June|July|August|September|October|November|December)\b", log)
