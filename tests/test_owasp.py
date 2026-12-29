"""Page des risques : éditions 2026, dans l'ordre officiel, et classement de quelques titres."""
import datetime as dt
import json
import re
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import owasp_ai as o  # noqa: E402
import render_ai  # noqa: E402

assert [r[1] for r in o.RISKS] == ["Prompt injection", "Sensitive information disclosure", "Excessive agency", "Supply chain", "Data and model poisoning",
                                   "Unbounded consumption", "Misinformation", "Hidden context exposure", "Vector and embedding weaknesses", "Improper output handling"]
assert [r[0] for r in o.RISKS] == [f"LLM{i:02}" for i in range(1, 11)] and [r[0] for r in o.AGENTIC] == [f"ASI{i:02}" for i in range(1, 11)]
d = Path(tempfile.mkdtemp())
T = ["Malicious MCP server steals tokens from AI agents", "Federal bank hit by command injection", "Copilot flaw allows remote code execution"]
(d / "ai.json").write_text(json.dumps({"stories": [{"title": t, "link": f"https://a.example/{i}", "date": "2026-12-28T10:00:00Z"} for i, t in enumerate(T)]}))
o.build(d / "ai.json", d, dt.datetime(2026, 12, 29, tzinfo=dt.timezone.utc))
h = (d / "risks.html").read_text(encoding="utf-8")
part = lambda c: re.search(f'<h2 id="{c}">.*?(?=<h2 |</body>)', h, re.S)[0]
assert T[0] in part("ASI04") and T[0] in part("mcp") and T[2] in part("ASI05") and T[1] not in part("ASI05")
assert ":2025" not in h and "aivss.owasp.org/calculator/" in h
ids = re.findall(r'id="([^"]+)"', h)
assert len(ids) == len(set(ids))
assert len({g[0] for g in render_ai.GUIDES}) == len(render_ai.GUIDES), "doublon dans les références"
print("fail=0")
