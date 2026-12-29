"""Page « services IA managés » (29.12.2026) : Amazon Bedrock, Azure OpenAI et Microsoft Foundry, Google Gemini et Vertex AI…
Sujets des 90 derniers jours dont le titre nomme le service, et documentation de sécurité officielle.
Classement automatique sur les mots du titre ; rien n'est attribué au fournisseur."""
import datetime as dt
import html
import json
import re
from pathlib import Path

esc = lambda t: html.escape(str(t), quote=True)
SERVICES = (
    ("aws", "Amazon Bedrock and SageMaker", r"\bbedrock\b|sagemaker|\bagentcore\b|amazon (q\b|nova)",
     (("Security in Amazon Bedrock", "https://docs.aws.amazon.com/bedrock/latest/userguide/security.html"), ("Bedrock Guardrails", "https://aws.amazon.com/bedrock/guardrails/"))),
    ("azure", "Azure OpenAI, Microsoft Foundry and Copilot Studio", r"azure (openai|ai|machine learning|ml)\b|(microsoft|azure|ai) foundry|copilot studio",
     (("Azure identity best practices", "https://learn.microsoft.com/en-us/azure/security/fundamentals/identity-management-best-practices"),)),
    ("google", "Google Gemini and Vertex AI", r"vertex ai|gemini (enterprise|api|for (google )?(cloud|workspace)|cli|agent)|google ai studio|\bagentspace\b",
     (("Security controls for generative AI", "https://docs.cloud.google.com/vertex-ai/generative-ai/docs/security-controls"), ("Vertex AI security controls", "https://docs.cloud.google.com/vertex-ai/docs/general/vertexai-security-controls"))),
    ("models", "Model APIs: OpenAI and Claude", r"\b(openai|claude|anthropic) (api|platform|console)\b|\bapi keys?\b.{0,40}\b(openai|claude|anthropic)\b|\b(openai|claude|anthropic)\b.{0,40}\bapi keys?\b", ()),
    ("hubs", "Model hubs and AI data platforms", r"hugging ?face|databricks|snowflake cortex|\breplicate\b.{0,20}\bai\b|cloudflare (workers )?ai\b", ()),
    ("jacking", "Stolen AI access (LLMjacking)", r"llm ?jacking|denial.of.wallet|(stolen|leaked|exposed|hijack\w*).{0,40}\b(ai|llm|gpu)\b.{0,30}(keys?|credentials?|accounts?|compute)", ()))
CHECKS = (("Who can call the models", "Give each application its own role or identity, limited to the models it needs. Avoid shared keys."),
          ("What leaves your network", "Use a private connection where the provider offers one, and decide which region processes the data."),
          ("What is recorded", "Turn on model call logging. Prompts can hold personal or secret data, so protect these logs."),
          ("What an agent can do", "Its tools have the rights of the identity behind them. Start with read only, and ask for approval before an action."),
          ("What it costs", "Set a quota and a cost alert. A stolen key is often seen first on the bill."),
          ("What filters the content", "Built-in filters help against prompt injection but do not stop every case. Limit what a hijacked model could reach."))


def build(data_path: Path, out: Path, now: dt.datetime | None = None) -> None:
    now = now or dt.datetime.now(dt.timezone.utc)
    stories = json.loads(data_path.read_text(encoding="utf-8")).get("stories") or []
    cut = (now - dt.timedelta(days=90)).strftime("%Y-%m-%d")
    recent = sorted([s for s in stories if s.get("date", "")[:10] >= cut and str(s.get("link", "")).startswith("http")], key=lambda s: s["date"], reverse=True)
    toc, blocks = [], []
    for key, name, rx, docs in SERVICES:
        hit = [s for s in recent if re.search(rx, s.get("title", ""), re.I)]
        toc.append(f'<a href="#{key}">{esc(name)} ({len(hit)})</a>')
        ref = "<p>Official documentation: " + " · ".join(f'<a href="{esc(u)}" target="_blank" rel="noopener">{esc(t)}</a>' for t, u in docs) + "</p>" if docs else ""
        rows = "".join(f'<tr><td>{s["date"][:10]}</td><td><a href="{esc(s["link"])}" target="_blank" rel="noopener">{esc(s["title"])}</a></td></tr>' for s in hit[:25])
        blocks.append(f'<h2 id="{key}">{esc(name)}</h2>{ref}' + (f"<table><tr><th>Date</th><th>Story</th></tr>{rows}</table>" if rows else "<p>No headline in the last 90 days.</p>"))
    checks = "".join(f"<tr><td><b>{esc(a)}</b></td><td>{esc(b)}</td></tr>" for a, b in CHECKS)
    page = ('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>Managed AI services: security news · AI Threat Watch</title><meta name="description" content="Security news on Amazon Bedrock, Azure OpenAI, Google Gemini and other managed AI services.">'
            '<link rel="canonical" href="https://aithreatwatch.net/cloud-ai.html"><style>body{background:#0a0d12;color:#e6edf3;font:15px/1.6 Inter,Segoe UI,Arial,sans-serif;max-width:900px;margin:0 auto;padding:32px 20px 60px}'
            'a{color:#a78bfa;text-decoration:none}a:hover{text-decoration:underline}h1{font-size:30px;margin:6px 0}h2{font-size:19px;margin:30px 0 4px;border-left:4px solid #7c3aed;padding-left:10px}p{color:#8b949e}'
            'table{width:100%;border-collapse:collapse;font-size:14px}td,th{text-align:left;padding:7px 6px;border-bottom:1px solid #222c39;vertical-align:top;overflow-wrap:anywhere}td:first-child{min-width:92px}.toc{display:flex;flex-wrap:wrap;gap:8px 16px;font-size:14px}</style></head><body>'
            '<p><a href="./">← AI Threat Watch</a></p><h1>Managed AI services</h1>'
            f'<p>Security stories of the last 90 days whose headline names an AI service rented from a cloud provider. A service that is named is not always at fault: a stolen customer key is a common cause. Sorted automatically from headline words, so a story can be missed or appear twice. Updated {now:%d %B %Y, %H:%M} UTC.</p>'
            f'<p class="toc">{" ".join(toc)} <a href="#checks">Six checks</a></p>{"".join(blocks)}'
            f'<h2 id="checks">Six checks before you connect your data</h2><p>The provider secures the service. Access, data and agents stay your responsibility.</p><table><tr><th>Question</th><th>What to do</th></tr>{checks}</table>'
            '<p>See also <a href="risks.html">AI risks by OWASP and MITRE ATLAS</a>, and <a href="https://exploitwatch.net/cloud.html">Cloud security on ExploitWatch</a>.</p></body></html>')
    (out / "cloud-ai.html").write_text(page, encoding="utf-8")
    print(f"managed AI services: {len(recent)} stories read")
