"""Données envoyées par erreur par Anthropic à Sift : une actualité, jamais une attaque (01.01.2027)."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import collect_ai as c  # noqa: E402
import reviewed_cases as r  # noqa: E402

LINK = "https://support.claude.com/en/articles/19350237-chat-titles-and-location-data-erroneously-shared-with-our-fraud-prevention-provider"
TITLE = "Anthropic: chat titles and location data erroneously shared with our fraud prevention provider"
assert r.link_id(LINK) == "339c32c64d93" and {"339c32c64d93", "3b0d5e7e484c"} <= r.NOT_ATTACK
assert c.AI_RE.search(TITLE) and not c.NOISE_RE.search(TITLE)   # repris d'ExploitWatch
story = {"title": TITLE, "link": LINK, "topic": c.topic(TITLE), "date": "2027-01-01T02:04:16Z", "sources": ["Anthropic (official notice)"]}
other = {"title": "Anthropic thwarts cyberattack", "link": "https://example.org/a", "topic": "attack", "date": "2027-01-01T00:00:00Z", "sources": ["x"]}
rest, notices = r.take_notices([story, other])
assert rest == [other] and len(notices) == 1 and notices[0]["topic"] == "research" and notices[0]["link"] == LINK
print("avis Anthropic : OK")
