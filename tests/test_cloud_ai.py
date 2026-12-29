import datetime as dt
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import cloud_ai as c  # noqa: E402

d = Path(tempfile.mkdtemp())
S = lambda t, day="2026-12-20": {"title": t, "date": day + "T10:00:00Z", "link": "https://e.com/x"}
(d / "ai.json").write_text(json.dumps({"stories": [S("Flaw in Amazon Bedrock <b>agents</b>"), S("Azure OpenAI keys abused"), S("Gemini CLI flaw"), S("Old Vertex AI flaw", "2026-01-01"),
                                                   S("Gemini launches a new phone"), S("Attackers use Claude to write malware"), {**S("SageMaker bug"), "link": "javascript:alert(1)"}]}))
c.build(d / "ai.json", d, dt.datetime(2026, 12, 29, tzinfo=dt.timezone.utc))
h = (d / "cloud-ai.html").read_text(encoding="utf-8")
assert "Amazon Bedrock &lt;b&gt;agents" in h and "Azure OpenAI keys abused" in h and "Gemini CLI flaw" in h
for no in ("Old Vertex AI flaw", "new phone", "write malware", "javascript:", "SageMaker bug"):
    assert no not in h, no
print("OK managed AI services")
