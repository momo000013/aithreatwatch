"""Compteur « sources OK » : flux lus avec succès, chacun une fois."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import collect_ai as C  # noqa: E402

EW = {"name": "ExploitWatch (271 professional sources)", "ok": True, "count": 271}


def test_only_feeds_really_read():
    s = [EW, {"name": "a", "ok": True, "items": 3}, {"name": "quiet", "ok": True, "items": 0}, {"name": "down", "ok": False},
         {"name": "refused", "ok": True, "robots_blocked": True}, {"name": "twice", "ok": True, "shared": True}, {"name": "AI relevance check (x)", "ok": True, "internal": True}]
    assert C.sources_read(s) == 273


def test_unknown_when_exploitwatch_is_missing():
    assert C.sources_read([{"name": "a", "ok": True}]) is None
    assert C.sources_read([{"name": "ExploitWatch", "ok": False}, {"name": "a", "ok": True}]) is None
    assert C.sources_read([{**EW, "count": None}]) is None


def test_same_feed_and_different_searches():
    k = C.feed_key
    assert k("https://www.unit42.paloaltonetworks.com/feed/") == k("http://unit42.paloaltonetworks.com/feed")
    assert k("https://news.google.com/rss/search?q=a") != k("https://news.google.com/rss/search?q=b")
