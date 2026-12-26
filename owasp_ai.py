"""Page « risques » : les sujets des 30 derniers jours rangés selon l'OWASP Top 10 des applications LLM (2025),
avec la technique MITRE ATLAS voisine. Classement automatique sur les mots du titre (26.12.2026)."""
import datetime as dt
import html
import json
import re
from pathlib import Path

esc = lambda t: html.escape(str(t), quote=True)
RISKS = (("LLM01", "Prompt injection", "AML.T0051", r"prompt.injection|jailbr(eak|oken)"),
         ("LLM02", "Sensitive information disclosure", "AML.T0057", r"(chatbot|chatgpt|copilot|claude|gemini|\bLLM|AI (agent|assistant|model|app)).{0,60}(leak|expos|exfiltrat)|(leak|expos).{0,60}(chats?\b|conversations?|prompts?|chatbot|\bLLM)"),
         ("LLM03", "Supply chain", "AML.T0010", r"supply.chain|squatting|(malware|malicious|trojani[sz]ed|backdoored|typosquat\w*).{0,40}(model|package|skill|extension|plugin|librar|repositor|hugging ?face|\bnpm\b|\bPyPI\b)|(\bnpm\b|\bPyPI\b|hugging ?face).{0,40}(malware|malicious|trojan|backdoor|typosquat)"),
         ("LLM04", "Data and model poisoning", "AML.T0020", r"poison|backdoored model"),
         ("LLM05", "Improper output handling", "", r"remote code execution|\bRCE\b|code injection|\bXSS\b|SQL injection"),
         ("LLM06", "Excessive agency", "AML.T0053", r"(agent|agentic).{0,40}(delet|wipe|hack|abus|escap|rogue|unauthori)|rogue (AI )?agent|excessive agency"),
         ("LLM07", "System prompt leakage", "AML.T0056", r"system prompt"),
         ("LLM08", "Vector and embedding weaknesses", "", r"vector (database|store)|embedding|\bRAG\b"),
         ("LLM09", "Misinformation", "", r"hallucinat|misinformation|disinformation|deepfake"),
         ("LLM10", "Unbounded consumption", "AML.T0034", r"LLMjacking|denial.of.wallet|token theft|unbounded consumption"))


def build(data_path: Path, out: Path, now: dt.datetime | None = None) -> None:
    now = now or dt.datetime.now(dt.timezone.utc)
    stories = json.loads(data_path.read_text(encoding="utf-8")).get("stories") or []
    cut = (now - dt.timedelta(days=30)).strftime("%Y-%m-%d")
    recent = sorted([s for s in stories if s.get("date", "")[:10] >= cut and str(s.get("link", "")).startswith("http")], key=lambda s: s["date"], reverse=True)
    toc, blocks = [], []
    for code, name, atlas, rx in RISKS:
        hit = [s for s in recent if re.search(rx, s.get("title", ""), re.I)]
        toc.append(f'<a href="#{code}">{code} {esc(name)} ({len(hit)})</a>')
        ref = f' · MITRE ATLAS <a href="https://atlas.mitre.org/techniques/{atlas}">{atlas}</a>' if atlas else ""
        rows = "".join(f'<tr><td>{s["date"][:10]}</td><td><a href="{esc(s["link"])}" target="_blank" rel="noopener">{esc(s["title"])}</a></td></tr>' for s in hit[:20])
        blocks.append(f'<h2 id="{code}">{code} · {esc(name)}</h2><p>OWASP {code}:2025{ref}</p>'
                      + (f"<table><tr><th>Date</th><th>Story</th></tr>{rows}</table>" if rows else "<p>No headline in the last 30 days.</p>"))
    page = ('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>AI risks by OWASP and MITRE ATLAS · AI Threat Watch</title><meta name="description" content="The last 30 days of AI security stories, sorted by OWASP Top 10 for LLM applications.">'
            '<link rel="canonical" href="https://aithreatwatch.net/risks.html"><style>body{background:#0a0d12;color:#e6edf3;font:15px/1.6 Inter,Segoe UI,Arial,sans-serif;max-width:900px;margin:0 auto;padding:32px 20px 60px}'
            'a{color:#a78bfa;text-decoration:none}a:hover{text-decoration:underline}h1{font-size:30px;margin:6px 0}h2{font-size:19px;margin:30px 0 4px;border-left:4px solid #7c3aed;padding-left:10px}p{color:#8b949e}'
            'table{width:100%;border-collapse:collapse;font-size:14px}td,th{text-align:left;padding:7px 6px;border-bottom:1px solid #222c39;vertical-align:top;overflow-wrap:anywhere}.toc{display:flex;flex-wrap:wrap;gap:8px 16px;font-size:14px}</style></head><body>'
            '<p><a href="./">← AI Threat Watch</a></p><h1>AI risks: OWASP and MITRE ATLAS</h1>'
            f'<p>Stories of the last 30 days under the <a href="https://genai.owasp.org/llm-top-10/">OWASP Top 10 for LLM applications</a>. Sorted automatically from headline words: it is a reading aid, not an analysis of each incident. A story can be missed or appear twice. Updated {now:%d %B %Y, %H:%M} UTC.</p>'
            f'<p class="toc">{" ".join(toc)}</p>{"".join(blocks)}</body></html>')
    (out / "risks.html").write_text(page, encoding="utf-8")
