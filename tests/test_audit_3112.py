"""Audit Codex du 31.12.2026 : reprise redatée de Transa, statistique Cloudflare."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import reviewed_cases as c  # noqa: E402

c.REPLAYS["Transa-2026-12"] += " " + c.link_id("https://example.com/redated")
base = {"topic": "attack", "sources": ["x"], "cc": ["CH"], "swiss": True}
redated = dict(base, title="Mehr Cyberangriffe in Europa: Transa Opfer eines KI-gestützten Hacks", link="https://example.com/redated", date="2026-12-31T08:00:00Z")
other = dict(base, title="Another attack", link="https://example.com/o", date="2026-12-31T09:00:00Z")
out = c.merge_replays([other, redated, dict(c.TRANSA)])
transa = [s for s in out if "Transa" in s["title"]]
assert len(out) == 2 and len(transa) == 1
assert transa[0]["link"] == c.TRANSA["link"] and transa[0]["status"] == "suspected" and transa[0]["date"] == c.TRANSA["date"]

reg = {"957079de27c4": {"title": c.TRANSA["title"], "first": "2026-12-18"}, "6d993fa65b0d": {"title": redated["title"], "first": "2026-12-31"}}
c.reconcile(reg, {"957079de27c4"}, {})
assert list(reg) == ["957079de27c4"] and reg["957079de27c4"]["first"] == "2026-12-18"
assert "85e98ed53539" in c.NOT_ATTACK and "7a25b45e7a85" not in c.NOT_ATTACK
print("audit 31.12 ok")
