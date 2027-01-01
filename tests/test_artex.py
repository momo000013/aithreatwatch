"""Fiche ARTEX : partie vivante lue dans le registre, aucun lien vers l'outil, quatre blocs présents."""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import artex_page  # noqa: E402

PAGE = (ROOT / "site" / "artex.html").read_text(encoding="utf-8")


def test_live_part(tmp_path):
    (tmp_path / "data").mkdir()
    rows = {"a": {"title": "ARTEX <b>used</b> against a bank", "link": "https://e.org/1", "first": "2026-12-01"},
            "b": {"title": "Cortex update", "link": "https://e.org/2", "first": "2026-12-02"},
            "c": {"title": "Artex again", "link": "javascript:alert(1)", "first": "2026-12-03"}}
    (tmp_path / "data" / "register_ai.json").write_text(json.dumps(rows), encoding="utf-8")
    out = artex_page.live(tmp_path)
    assert "1 attacks" in out or "1 attack" in out
    assert "https://e.org/1" in out and "e.org/2" not in out and "javascript" not in out and "<b>used" not in out


def test_no_data_keeps_the_page(tmp_path):
    (tmp_path / "artex.html").write_text(PAGE, encoding="utf-8")
    artex_page.build(tmp_path, tmp_path)
    assert (tmp_path / "artex.html").read_text(encoding="utf-8") == PAGE


def test_never_links_to_the_tool():
    links = re.findall(r'href="(https?://[^"]+)"', PAGE)
    assert len(links) > 8
    assert not [u for u in links if not u.startswith("https://github.com/ThreatDefence/") and re.match(r"https?://([^/]*\.)?(github|gitlab|gitee|huggingface|pypi|npmjs|docker|t)\.(com|co|org|io|me)/", u)], "defensive sources only"


def test_blocks():
    text = re.sub(r"<[^>]+>", " ", PAGE).lower()
    for word in ("what", "who", "detect", "what to do", "sources"):
        assert word in text, word
