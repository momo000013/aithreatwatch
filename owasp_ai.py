"""Page « risques » : les sujets des 30 derniers jours rangés selon l'OWASP Top 10 des applications LLM (2026)
et celui des applications agentiques (2026), avec les sujets MCP et AIVSS,
avec la technique MITRE ATLAS voisine. Classement automatique sur les mots du titre (26.12.2026)."""
import datetime as dt
import html
import json
import re
from pathlib import Path

esc = lambda t: html.escape(str(t), quote=True)
# Édition 2026 (publiée le 3 août 2026)
RISKS = (("LLM01", "Prompt injection", "AML.T0051", r"prompt.injection|jailbr(eak|oken)"),
         ("LLM02", "Sensitive information disclosure", "AML.T0085.002", r"(chatbot|chatgpt|copilot|claude|gemini|\bLLM|AI (agent|assistant|model|app)).{0,60}(leak|expos|exfiltrat)|(leak|expos).{0,60}(chats?\b|conversations?|prompts?|chatbot|\bLLM)"),
         ("LLM03", "Excessive agency", "AML.T0053", r"(agent|agentic).{0,40}(delet|wipe|hack|abus|escap|rogue|unauthori)|rogue (AI )?agent|excessive agency"),
         ("LLM04", "Supply chain", "AML.T0010", r"supply.chain|squatting|(malware|malicious|trojani[sz]ed|backdoored|typosquat\w*).{0,40}(model|package|skill|extension|plugin|librar|repositor|hugging ?face|\bnpm\b|\bPyPI\b)|(\bnpm\b|\bPyPI\b|hugging ?face).{0,40}(malware|malicious|trojan|backdoor|typosquat)"),
         ("LLM05", "Data and model poisoning", "AML.T0020", r"poison|backdoored model"),
         ("LLM06", "Unbounded consumption", "AML.T0034", r"LLMjacking|denial.of.wallet|token theft|unbounded consumption"),
         ("LLM07", "Misinformation", "", r"hallucinat|misinformation|disinformation|deepfake"),
         ("LLM08", "Hidden context exposure", "AML.T0085.003", r"system prompt|hidden (context|instructions?)|tool schema"),
         ("LLM09", "Vector and embedding weaknesses", "", r"vector (database|store)|embedding|\bRAG\b"),
         ("LLM10", "Improper output handling", "", r"remote code execution|\bRCE\b|code injection|\bXSS\b|SQL injection"))
# OWASP Top 10 for Agentic Applications 2026 : seulement les titres qui parlent d'un agent, d'un assistant de code ou de MCP
AGENT = r"\bagent(s|ic)?\b|\bMCP\b|model context protocol|copilot|claude code|\bcursor\b|\bcodex\b"
AGENTIC = (("ASI01", "Agent goal hijack", r"prompt.injection|hijack|hidden (prompt|instruction)|jailbr(eak|oken)"),
           ("ASI02", "Tool misuse and exploitation", r"tool (misuse|abuse|poison)|(delet|wip)(e|es|ed|ing)\b|(abus|misus)\w+ .{0,30}tools?"),
           ("ASI03", "Identity and privilege abuse", r"credential|privilege|\bOAuth\b|token|\bidentit(y|ies)\b|authenticat|permission"),
           ("ASI04", "Agentic supply chain vulnerabilities", r"supply.chain|(malicious|backdoored|poisoned|trojani[sz]ed|rogue|fake|typosquat\w*).{0,40}(skill|plugin|extension|package|server|marketplace|\bMCP\b)"),
           ("ASI05", "Unexpected code execution", r"remote code execution|\bRCE\b|code (execution|injection)|command injection|sandbox (escape|bypass)|arbitrary (code|command)"),
           ("ASI06", "Memory and context poisoning", r"(memory|context|\bRAG\b).{0,25}poison|poison\w*.{0,25}(memory|context|\bRAG\b)"),
           ("ASI07", "Insecure inter-agent communication", r"inter.agent|agent.to.agent|\bA2A\b|multi.agent"),
           ("ASI08", "Cascading failures", r"cascad"),
           ("ASI09", "Human-agent trust exploitation", r"(approval|consent|human.in.the.loop).{0,30}(bypass|fatigue|trick)|(trick|bypass)\w*.{0,40}(approval|consent|human)"),
           ("ASI10", "Rogue agents", r"rogue (AI )?agent|agent.{0,25}(went|goes|gone|going) rogue|autonomous(ly)? .{0,25}(attack|hack)"))
MCP = r"\bMCP\b|model context protocol"
AIVSS = ('<h2 id="aivss">AIVSS 1.0 · scoring flaws in AI agents</h2><p>The <a href="https://aivss.owasp.org/">OWASP Agentic AI Vulnerability Scoring System</a>, '
         'version 1.0 of 22 December 2026, rates flaws in software that plans, uses tools and acts on its own. It keeps the CVSS 4.0 score unchanged and shows a second score beside it, '
         'never lower than the CVSS one. Score a flaw yourself with the <a href="https://aivss.owasp.org/calculator/">official calculator</a>. We do not publish AIVSS scores of our own.</p>')


def rows_of(hit: list) -> str:
    if not hit:
        return "<p>No headline in the last 30 days.</p>"
    return "<table><tr><th>Date</th><th>Story</th></tr>" + "".join(
        f'<tr><td>{s["date"][:10]}</td><td><a href="{esc(s["link"])}" target="_blank" rel="noopener">{esc(s["title"])}</a></td></tr>' for s in hit[:20]) + "</table>"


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
        blocks.append(f'<h2 id="{code}">{code} · {esc(name)}</h2><p>OWASP {code}:2026{ref}</p>' + rows_of(hit))
    toc2, blocks2 = [], []
    agent = [s for s in recent if re.search(AGENT, s.get("title", ""), re.I)]
    for code, name, rx in AGENTIC:
        hit = [s for s in agent if re.search(rx, s.get("title", ""), re.I)]
        toc2.append(f'<a href="#{code}">{code} {esc(name)} ({len(hit)})</a>')
        blocks2.append(f'<h2 id="{code}">{code} · {esc(name)}</h2>' + rows_of(hit))
    mcp = [s for s in recent if re.search(MCP, s.get("title", ""), re.I)]
    toc2 += [f'<a href="#mcp">MCP servers ({len(mcp)})</a>', '<a href="#aivss">AIVSS 1.0</a>']
    extra = ('<h2 id="agentic">AI agents: OWASP Top 10 for Agentic Applications 2026</h2><p>Same stories, only those whose headline names an AI agent, a coding assistant or MCP, under the '
             '<a href="https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/">agentic list</a>.</p>'
             f'<p class="toc">{" ".join(toc2)}</p>{"".join(blocks2)}<h2 id="mcp">MCP servers and tools</h2>'
             '<p>Stories about the Model Context Protocol, which connects AI agents to tools and data.</p>' + rows_of(mcp) + AIVSS)
    try:   # recherche et réalité, glossaire
        import reality_ai
        more = reality_ai.add(data_path)
    except Exception as e:  # noqa: BLE001
        more = ""
        print(f"recherche et réalité : {e}")
    page = ('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>AI risks by OWASP and MITRE ATLAS · AI Threat Watch</title><meta name="description" content="The last 30 days of AI security stories, sorted by OWASP Top 10 for LLM applications.">'
            '<link rel="canonical" href="https://aithreatwatch.net/risks.html"><style>body{background:#0a0d12;color:#e6edf3;font:15px/1.6 Inter,Segoe UI,Arial,sans-serif;max-width:900px;margin:0 auto;padding:32px 20px 60px}'
            'a{color:#a78bfa;text-decoration:none}a:hover{text-decoration:underline}h1{font-size:30px;margin:6px 0}h2{font-size:19px;margin:30px 0 4px;border-left:4px solid #7c3aed;padding-left:10px}p{color:#8b949e}'
            'table{width:100%;border-collapse:collapse;font-size:14px}td,th{text-align:left;padding:7px 6px;border-bottom:1px solid #222c39;vertical-align:top;overflow-wrap:anywhere}.toc{display:flex;flex-wrap:wrap;gap:8px 16px;font-size:14px}</style></head><body>'
            '<p><a href="./">← AI Threat Watch</a></p><h1>AI risks: OWASP and MITRE ATLAS</h1>'
            f'<p>Stories of the last 30 days under the <a href="https://genai.owasp.org/llm-top-10/">OWASP Top 10 for LLM applications 2026</a>, then for AI agents. Sorted automatically from headline words: it is a reading aid, not an analysis of each incident. A story can be missed or appear twice. Updated {now:%d %B %Y, %H:%M} UTC.</p>'
            f'<p class="toc">{" ".join(toc)} <a href="#agentic">AI agents ↓</a>{" <a href='#reality'>Research and reality ↓</a> <a href='#glossary'>Glossary ↓</a>" if more else ""}</p>{"".join(blocks)}{extra}{more}</body></html>')
    (out / "risks.html").write_text(page, encoding="utf-8")
