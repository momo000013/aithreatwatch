"""Deux rubriques de la page risks.html : « Research and reality » (ce qui est vu dans les cas documentés, à côté des prépublications récentes) et le glossaire.
Les cas sont comptés sur des mots précis ; chaque nombre ouvre la liste comptée (étiquette r: du registre). Rien n'est déduit d'un zéro."""
from __future__ import annotations

import html
import json
import re
from pathlib import Path

esc = lambda t: html.escape(str(t or ""), quote=True)  # noqa: E731
# clé, sujet, mots cherchés dans le titre et le résumé d'un cas, mots cherchés dans le titre d'une prépublication
TOPICS = (("inject", "Prompt injection", r"prompt.injection|injected (?:prompt|instruction)s?", r"prompt.injection|injection attack|hidden instruction"),
          ("jail", "Jailbreaks (getting round a model's safeguards)", r"jail.?br(?:eak|oke)", r"jail.?br(?:eak|oke)|safety (?:bypass|alignment)|red.team"),
          ("mcp", "MCP servers and agent tools", r"\bMCP\b|model context protocol", r"\bMCP\b|model context protocol|tool (?:poison|misuse|call)"),
          ("poison", "Poisoned data or models", r"(?:data|model|training|memory|RAG|knowledge base)[ -]poison\w*|poisoned (?:model|data|dataset|training|memory)|backdoored (?:model|AI)", r"poison|backdoor"),
          ("steal", "Stolen access to AI services", r"LLM.?jacking|stolen (?:AI|LLM|API) (?:accounts?|keys?|credentials|access)|(?:AI|LLM) API keys?", r"LLM.?jacking|api key"),
          ("extract", "Copying a model through its answers", r"distillation (?:attack|campaign)|model (?:extraction|theft|stealing)", r"distillation attack|model (?:extraction|steal)|extraction attack"),
          ("fake", "Deepfake voice or video", r"deep.?fake|voice.clon|cloned voice", r"deep.?fake|voice.clon|synthetic (?:voice|speech|video)"),
          ("runtime", "Malware that asks a model for commands while it runs", r"(?:malware|ransomware|stealer|backdoor|trojan|botnet|worm)[^.]{0,80}(?:queries|calls|asks|contacts|uses)[^.]{0,40}(?:\bLLM\b|language model|Gemini|\bGPT|Claude|DeepSeek|Qwen|\bAI model)[^.]{0,60}(?:at runtime|while (?:it )?run|to (?:generate|write|rewrite|decide|classify))", r"malware|ransomware"))
CASE = [(k, re.compile(a, re.I)) for k, _, a, _ in TOPICS]
NAMES = {k: n for k, n, _, _ in TOPICS}

GLOSSARY = (("AI agent", "A program that uses a model to choose its next steps and act through tools, instead of only answering.", "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/", "OWASP"),
            ("AI-orchestrated attack", "An attack where AI agents carry out several steps by themselves. A person may still choose the target.", "methodology.html", "our method"),
            ("Deepfake", "Sound, image or video made or changed by AI to look like a real person.", "https://attack.mitre.org/techniques/T1588/007/", "MITRE ATT&amp;CK"),
            ("Excessive agency", "An AI tool that is allowed to do more than its task needs, so one mistake or one trick has large effects.", "https://genai.owasp.org/llm-top-10/", "OWASP"),
            ("Guardrail", "A rule or filter around a model that blocks some requests or answers. It lowers the risk, it does not remove it.", "https://www.nist.gov/itl/ai-risk-management-framework", "NIST"),
            ("Hallucination", "An answer that sounds right but is made up. Invented package names can be registered by attackers.", "https://genai.owasp.org/llm-top-10/", "OWASP"),
            ("Jailbreak", "A request written to make a model ignore its safety rules.", "https://atlas.mitre.org/techniques/AML.T0054", "MITRE ATLAS"),
            ("LLM", "Large language model: the kind of model behind ChatGPT, Claude or Gemini.", "https://www.nist.gov/itl/ai-risk-management-framework", "NIST"),
            ("LLMjacking", "Using stolen keys or accounts to run AI services at the owner's expense.", "https://atlas.mitre.org/techniques/AML.T0034", "MITRE ATLAS"),
            ("MCP", "Model Context Protocol: an open standard that connects AI applications to tools and data.", "https://modelcontextprotocol.io/", "MCP"),
            ("Model distillation", "Training a model on the answers of another one. Without permission it can be a way to copy it.", "https://atlas.mitre.org/techniques/AML.T0024", "MITRE ATLAS"),
            ("Model poisoning", "Changing training data or a model so that it behaves badly later.", "https://atlas.mitre.org/techniques/AML.T0020", "MITRE ATLAS"),
            ("Prompt injection", "Instructions hidden in a text, page, file or e-mail that the AI follows as if they came from its user.", "https://atlas.mitre.org/techniques/AML.T0051", "MITRE ATLAS"),
            ("RAG", "Retrieval-augmented generation: the model looks up documents before it answers. A false document can change the answer.", "https://genai.owasp.org/llm-top-10/", "OWASP"),
            ("Red teaming", "Attacking your own system, with permission, to find its weaknesses first.", "https://www.nist.gov/itl/ai-risk-management-framework", "NIST"))


def tags(x: dict) -> list:
    t = f'{x["title"]}. {x.get("summary") or ""}'
    return [f"r:{k}" for k, rx in CASE if rx.search(t)]


def section(cases: list, papers: list) -> str:
    n = {k: 0 for k in NAMES}
    for x in cases:
        for g in tags(x):
            n[g[2:]] += 1
    rows = ""
    for k, name, _, rx in TOPICS:
        P = [p for p in papers if re.search(rx, p.get("title", ""), re.I) and str(p.get("link", "")).startswith("http")]
        last = f' · <a href="{esc(P[0]["link"])}" target="_blank" rel="noopener">{esc(P[0]["title"])}</a>' if P else ""
        seen = f'<a href="register.html#cases&amp;g=r:{k}">{n[k]}</a>' if n[k] else "0"
        rows += f'<tr><td>{esc(name)}</td><td>{seen}</td><td>{len(P) or "none"}{last}</td></tr>'
    return ('<h2 id="reality">Research and reality</h2>'
            f'<p>What researchers test is not always what attackers do. For each subject: the documented real cases that name it, whether it was used, attacked or only tried (out of {len(cases):,}, since the first one listed) and the recent preprints whose title names it. '
            'A preprint is an experiment that has not been reviewed yet: it does not show that the attack happened. A zero means that none of our cases names it, not that it never happens.</p>'
            f'<table><tr><th>Subject</th><th>Real cases</th><th>Recent preprints</th></tr>{rows}</table>'
            '<p>Cases: <a href="https://www.ully.com/en/ai-hacking-incidents/">Frank Ully, AI hacking incidents</a>, <a href="https://creativecommons.org/licenses/by/4.0/">CC BY 4.0</a>; counted by us from the words of each case. Preprints: arXiv.</p>')


def glossary() -> str:
    return ('<h2 id="glossary">Glossary</h2><table><tr><th>Word</th><th>In plain words</th><th>More</th></tr>'
            + "".join(f'<tr><td><b>{esc(w)}</b></td><td>{esc(d)}</td><td><a href="{esc(u)}">{s}</a></td></tr>' for w, d, u, s in GLOSSARY) + "</table>")


def add(data_path: Path) -> str:
    papers = json.loads(data_path.read_text(encoding="utf-8")).get("papers") or []
    cases = json.loads((data_path.parent / "cases_ully.json").read_text(encoding="utf-8")).get("cases") or []
    return section(cases, sorted(papers, key=lambda p: str(p.get("date", "")), reverse=True)) + glossary()
