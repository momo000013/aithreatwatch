"""La page Top 15 d'une année finie reste disponible (lien cassé le 1er janvier) ; les outils IA du catalogue CISA sont suivis."""
import datetime as dt
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import build  # noqa: E402
import collect_ai  # noqa: E402
import cvecheck  # noqa: E402

CVES = [{"cve": "CVE-2026-1", "product": "LiteLLM", "published": "2026-05-08", "cvss": 9.8, "epss": .5, "desc": "x", "exploited": True},
        {"cve": "CVE-2027-1", "product": "Ollama", "published": "2027-01-01", "cvss": 7.5, "desc": "y", "exploited": False}]
old = build.OUT
with tempfile.TemporaryDirectory() as t:
    build.OUT = Path(t)
    now = dt.datetime(2027, 1, 1, 8, tzinfo=dt.timezone.utc)
    build.top_ai(CVES, now)
    build.top_ai(CVES, now, 2026)
    a, b = (json.loads((Path(t) / "top" / f"{y}.json").read_text(encoding="utf-8")) for y in (2026, 2027))
    assert [x["cve"] for x in a["items"]] == ["CVE-2026-1"] and [x["cve"] for x in b["items"]] == ["CVE-2027-1"]
    p26, p27 = ((Path(t) / "top" / f"{y}.html").read_text(encoding="utf-8") for y in (2026, 2027))
    assert "Final list for 2026" in p26 and "Updated daily" not in p26
    assert "Updated daily" in p27 and "Final list" not in p27
build.OUT = old
for now, n in ((dt.datetime(2027, 1, 1, tzinfo=dt.timezone.utc), 4), (dt.datetime(2027, 3, 1, tzinfo=dt.timezone.utc), 3)):
    w = collect_ai.nvd_windows(now)
    assert len(w) == n and all(a < b and (b - a).days <= 120 for a, b in w)
    assert n == 3 or w[-1][0] == dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
assert a["complete"] is True

assert "LiteLLM" in collect_ai.AI_PRODUCTS
c = {"CVE-1": [["BerriAI", "litellm"]], "CVE-2": [["f5", "AI Guardrails and Red Team"]], "CVE-3": [["gpustack", "gpustack"]]}
for cid, lab in (("CVE-1", "LiteLLM"), ("CVE-2", "AI Guardrails"), ("CVE-3", "GPUStack")):
    assert cvecheck.check(c, cid, lab, "", collect_ai.AI_PRODUCTS) == lab
print("ok : Top 15 par année, outils IA du catalogue CISA")
