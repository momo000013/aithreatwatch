"""Page AI Threat Watch, sur le même gabarit qu'ExploitWatch (ew.css) + fond « réseau neuronal » (ai.css)."""
from __future__ import annotations

import datetime as dt
import html
import json
import random
import re
from pathlib import Path

import alerts_ai
import collect_ai
from ai_role import ROLES

esc = html.escape
NOW = dt.datetime.now(dt.timezone.utc)

GUIDES = [
    ("MIT AI Incident Tracker", "https://airisk.mit.edu/ai-incident-tracker", "Incidents from the AI Incident Database, classified by risk domain and severity.", "reference"),
    ("OECD AI Incidents Monitor", "https://oecd.ai/en/incidents", "International monitor of AI incidents and hazards reported in the media.", "reference"),
    ("Huntr", "https://huntr.com/", "Bug bounty platform for AI and machine learning: disclosed vulnerabilities in open-source AI.", "reference"),
    ("MIT AI Risk Repository", "https://airisk.mit.edu/", "Database of AI risks classified by cause and domain.", "reference"),
    ("OWASP Top 10 for LLM Applications", "https://genai.owasp.org/llm-top-10/", "Reference list of risks for LLM apps: prompt injection, data leakage, excessive agency.", "guide"),
    ("OWASP Top 10 for Agentic Applications", "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/", "Risks specific to autonomous AI agents, tools and memory.", "guide"),
    ("OWASP AIVSS 1.0", "https://aivss.owasp.org/", "Severity scoring for flaws in AI agents, shown beside the CVSS score, with an official calculator.", "guide"),
    ("OWASP AI Exchange", "https://owaspai.org/", "Open, detailed guidance on AI threats and controls, feeding EU and ISO standards.", "reference"),
    ("MITRE ATLAS", "https://atlas.mitre.org/", "ATT&CK-style matrix of real attack techniques and case studies against AI systems.", "reference"),
    ("NIST AI Risk Management Framework", "https://www.nist.gov/itl/ai-risk-management-framework", "Framework to map, measure and manage AI risk.", "reference"),
    ("NIST AI 600-1 · Generative AI profile", "https://airc.nist.gov/docs/NIST.AI.600-1.GenAI-Profile.ipd.pdf", "NIST risk profile dedicated to generative AI (PDF).", "reference"),
    ("Google Secure AI Framework (SAIF)", "https://saif.google/", "Google's framework and risk map for securing AI systems end to end.", "guide"),
    ("CISA · Artificial intelligence", "https://www.cisa.gov/ai", "US guidance: deploying AI securely, AI data security, joint advisories.", "guide"),
    ("NCSC (UK) · Secure AI system development", "https://www.ncsc.gov.uk/collection/guidelines-secure-ai-system-development", "Joint guidance from 20+ agencies on designing, building and running AI securely.", "guide"),
    ("Swiss NCSC · hot topics", "https://www.bacs.admin.ch/en/hot-topics", "First confirmed AI-agent attacks in Switzerland and current advice.", "guide"),
    ("EU AI Act", "https://artificialintelligenceact.eu/", "Text, timeline and obligations of the European AI regulation.", "reference"),
    ("ISO/IEC 42001", "https://www.iso.org/standard/81230.html", "Management-system standard for organisations that build or use AI.", "reference"),
    ("AI Incident Database", "https://incidentdatabase.ai/", "Searchable record of real-world AI failures and harms.", "reference"),
    ("AVID · AI Vulnerability Database", "https://avidml.org/", "Open database of AI model vulnerabilities and failure modes.", "reference"),
]
TOOLS = [
    ("huntr", "https://huntr.com/", "Bug bounty platform for AI and machine-learning software.", "purple"),
    ("garak", "https://github.com/NVIDIA/garak", "LLM vulnerability scanner (NVIDIA): jailbreaks, prompt injection, data leakage.", "red"),
    ("0DIN AI Scanner", "https://github.com/0din-ai/ai-scanner", "Open-source web app by Mozilla's 0DIN team, built on garak: scan models for jailbreaks and prompt injection, with reports.", "purple"),
    ("PyRIT", "https://github.com/Azure/PyRIT", "Microsoft's red-teaming framework for generative AI systems.", "red"),
    ("promptfoo", "https://github.com/promptfoo/promptfoo", "Test and red-team LLM apps and agents, also in CI.", "purple"),
    ("Inspect (UK AI Security Institute)", "https://github.com/UKGovernmentBEIS/inspect_ai", "Evaluation framework used by AISI to test model safety and security.", "purple"),
    ("PurpleLlama · LlamaFirewall / Prompt Guard", "https://github.com/meta-llama/PurpleLlama", "Meta's tools to detect prompt injection and secure LLM apps.", "blue"),
    ("LLM Guard", "https://github.com/protectai/llm-guard", "Input/output scanners for LLM apps: injection, secrets, PII, toxicity.", "blue"),
    ("NeMo Guardrails", "https://github.com/NVIDIA/NeMo-Guardrails", "Programmable guardrails to keep LLM apps on safe paths.", "blue"),
    ("mcp-scan", "https://github.com/invariantlabs-ai/mcp-scan", "Scans MCP servers and agent configs for tool poisoning and injection.", "blue"),
    ("ModelScan", "https://github.com/protectai/modelscan", "Detects malicious code hidden in model files (pickle, H5, SavedModel).", "blue"),
    ("Giskard", "https://github.com/Giskard-AI/giskard", "Open-source scanner for LLM and ML model weaknesses.", "purple"),
    ("Adversarial Robustness Toolbox", "https://github.com/Trusted-AI/adversarial-robustness-toolbox", "Library to attack and defend ML models (evasion, poisoning, extraction).", "purple"),
    ("Counterfit", "https://github.com/Azure/counterfit", "Microsoft CLI to assess ML model security.", "red"),
    ("Gandalf (Lakera)", "https://gandalf.lakera.ai/", "Prompt-injection training game: learn by breaking an LLM's defences.", "purple"),
    ("Microsoft AI Red Team", "https://learn.microsoft.com/en-us/security/ai-red-team/", "How Microsoft red-teams AI: methods, lessons and resources.", "purple"),
    ("Agentic Radar", "https://github.com/splx-ai/agentic-radar", "Maps the tools, agents and data flows of agentic apps and flags risky ones.", "blue"),
    ("ps-fuzz (Prompt Fuzzer)", "https://github.com/prompt-security/ps-fuzz", "Fuzzes your system prompt against dozens of injection and jailbreak attacks.", "red"),
    ("Vigil", "https://github.com/deadbits/vigil-llm", "Detects prompt injection and jailbreak attempts in LLM inputs.", "blue"),
    ("Microsoft Presidio", "https://github.com/microsoft/presidio", "Finds and masks personal data before it reaches an LLM.", "blue"),
    ("HarmBench", "https://github.com/centerforaisafety/HarmBench", "Standard benchmark to evaluate automated red-teaming and model refusals.", "purple"),
    ("MITRE ATLAS Arsenal", "https://github.com/mitre-atlas/arsenal", "CALDERA plugin that emulates ATLAS attacks on AI systems.", "red"),
    ("Damn Vulnerable LLM Agent", "https://github.com/WithSecureLabs/damn-vulnerable-llm-agent", "Deliberately vulnerable agent to practise prompt-injection attacks (WithSecure).", "red"),
    ("AI Goat", "https://github.com/orcasecurity-research/AIGoat", "Vulnerable AI infrastructure lab mapped to the OWASP ML Top 10.", "red"),
    ("DeepTeam", "https://github.com/confident-ai/deepteam", "Open-source red-teaming framework covering 40+ LLM vulnerabilities and attack methods.", "red"),
    ("LLMFuzzer", "https://github.com/mnns/LLMFuzzer", "Fuzzing framework for LLM APIs and integrations.", "red"),
    ("Rebuff", "https://github.com/protectai/rebuff", "Self-hardening prompt-injection detector (heuristics, LLM check, canary tokens).", "blue"),
    ("Fickling", "https://github.com/trailofbits/fickling", "Trail of Bits tool to decompile and audit Python pickle files used for models.", "blue"),
    ("Picklescan", "https://github.com/mmaitre314/picklescan", "Scans pickle model files (Hugging Face, PyTorch) for dangerous imports.", "blue"),
    ("Azure AI Content Safety · Prompt Shields", "https://learn.microsoft.com/en-us/azure/ai-services/content-safety/concepts/jailbreak-detection", "Microsoft service that detects direct and indirect prompt injection.", "blue"),
    ("Google Model Armor", "https://cloud.google.com/security-command-center/docs/model-armor-overview", "Google Cloud filter for prompts and responses: injection, data leaks, harmful content.", "blue"),
    ("Amazon Bedrock Guardrails", "https://aws.amazon.com/bedrock/guardrails/", "AWS guardrails for prompt attacks, sensitive data and denied topics.", "blue"),
    ("PortSwigger · LLM attacks labs", "https://portswigger.net/web-security/llm-attacks", "Free hands-on labs on attacking LLM-integrated web apps.", "purple"),
    ("Crucible (Dreadnode)", "https://crucible.dreadnode.io/", "AI hacking challenges: prompt injection, model evasion, data extraction.", "purple"),
    ("Spikee (WithSecure)", "https://github.com/WithSecureLabs/spikee", "Prompt-injection test kit for LLM apps and pipelines, with reusable datasets.", "red"),
    ("promptmap", "https://github.com/utkusen/promptmap", "Automated prompt-injection scanner for your own LLM applications.", "red"),
    ("Agentic Security", "https://github.com/msoedov/agentic_security", "Open-source vulnerability scanner for LLM and agent endpoints (jailbreak, fuzzing).", "red"),
    ("Cisco MCP Scanner", "https://github.com/cisco-ai-defense/mcp-scanner", "Scans MCP servers and tools for poisoning, hidden instructions and risky capabilities.", "blue"),
    ("OWASP Top 10 for Agentic Applications", "https://genai.owasp.org/", "OWASP GenAI project: Top 10 for LLMs and for agentic applications, with mitigations.", "blue"),
    ("AgentDojo (ETH Zurich)", "https://github.com/ethz-spylab/agentdojo", "Benchmark of prompt-injection attacks and defences on AI agents that use tools (e-mail, bank, travel).", "purple"),
    ("NIST Dioptra", "https://github.com/usnistgov/dioptra", "NIST test platform to measure how AI models resist attacks, with reproducible experiments.", "purple"),
    ("OWASP AI Testing Guide", "https://github.com/OWASP/www-project-ai-testing-guide", "OWASP method to test the security of AI systems, step by step.", "purple"),
    ("Damn Vulnerable MCP Server", "https://github.com/harishsg993010/damn-vulnerable-MCP-server", "Deliberately vulnerable MCP server to practise tool poisoning and agent attacks.", "purple"),
    ("Guardrails AI", "https://github.com/guardrails-ai/guardrails", "Validates LLM inputs and outputs (injection, PII, toxic content) with ready-made checks.", "blue"),
    ("Invariant Guardrails", "https://github.com/invariantlabs-ai/invariant", "Rule-based guardrails for agents and MCP tool calls (data flows, secrets, dangerous actions).", "blue"),
    ("FuzzyAI (CyberArk)", "https://github.com/cyberark/FuzzyAI", "Automated LLM fuzzer to find jailbreaks in your own models and apps.", "red"),
    ("BrokenHill (Bishop Fox)", "https://github.com/BishopFox/BrokenHill", "Generates adversarial jailbreak prompts (GCG attack) against open-weight models.", "red"),
    ("ARES (IBM)", "https://github.com/IBM/ares", "IBM framework to run automated red-team scenarios against AI apps and agents.", "red"),
    ("AI-Infra-Guard (Tencent)", "https://github.com/Tencent/AI-Infra-Guard", "Scans AI services, MCP servers and agent skills for known CVEs and risks, and tests models against jailbreaks.", "purple"),
    ("SingGuard-NSFA (Ant Group)", "https://github.com/inclusionAI/SingGuard-NSFA", "Guardrail models that check agent prompts, tool calls and answers against 185 risk types, in real time.", "blue"),
    ("OpenAI Guardrails (OpenAI)", "https://github.com/openai/openai-guardrails-python", "Wraps your LLM calls with configurable checks on inputs and outputs: jailbreak, PII, off-topic and hallucination.", "blue"),
    ("Sage (Gen Digital)", "https://github.com/avast/sage", "Checks the shell commands, URL fetches and file writes of your AI agents and blocks malware, phishing and supply-chain threats.", "blue"),
    ("OpenGuardrails", "https://github.com/openguardrails/openguardrails", "Write one policy and enforce it on the inputs, outputs and tool calls of your AI agents.", "blue"),
    ("zizmor (CI of AI repos)", "https://github.com/zizmorcore/zizmor", "Audit the GitHub Actions of your AI repos: model and token theft often goes through CI.", "blue"),
]
FRAUD_RE = re.compile(r"\b(scam\w*|fraud\w*|deepfakes?|swindl\w*|impersonat\w*|arnaque\w*|escroqu\w*|fraude\w*|Betrug\w*|truffa|estafa)\b", re.I)
SUSPECT_RE = re.compile(r"\b(suspected|alleged(ly)?|reportedly|possibly|may have|might have|soupçon\w*|présumée?|vermutlich|mutmaßlich)\b", re.I)
CONFIRMED_RE = re.compile(r"\bconfirm(s|ed|e|é|ée|a|ó)\b|\bbest[äa]tigt\b|\bconferm(a|ato)\b", re.I)
DENIED_RE = re.compile(r"unconfirmed|not (yet )?(been )?confirmed|pas (encore )?(été )?confirm|nicht bestätigt|yet to confirm", re.I)
PROTECT_RE = re.compile(r"\b(protect\w*|defen[cs]e|safeguard|detection|anti-?(ia|ai|scam|fraud|phishing|deepfake)|filtre|filter|protéger|schützen)\b", re.I)


def evidence(s: dict) -> str:
    """Niveau de preuve d'une attaque, comme sur ExploitWatch : Confirmed (autorité ou victime), Reported (presse), Suspected."""
    t = s["title"]
    if not DENIED_RE.search(t) and (s.get("status") == "confirmed" or (CONFIRMED_RE.search(t) and not SUSPECT_RE.search(t))):
        return "Confirmed"
    if s.get("status") == "suspected" or SUSPECT_RE.search(t):
        return "Suspected"
    return "Reported"


def sub_tags(s: dict) -> str:
    """Précise la catégorie : fraude à l'IA ou incident suspecté pour une attaque, mesure de protection pour le reste."""
    t, k = s["title"], s["topic"]
    out = []
    if k == "attack":
        out.append(evidence(s))
        if s.get("ai_role") in ("used", "target", "suspected"):
            out.append(ROLES[s["ai_role"]])
        if FRAUD_RE.search(t):
            out.append("AI fraud")
    elif k == "research" and PROTECT_RE.search(t):
        out.append("Protection")
    return "".join(f'<span class="tag">{x}</span>' for x in out)


CAT = {"attack": ("incident", "Attack"), "vuln": ("advisory", "Vulnerability"), "policy": ("policy", "Policy"), "research": ("threat", "Research")}
ICON = ('<svg viewBox="0 0 32 32" aria-hidden="true"><rect x="8" y="8" width="16" height="16" rx="3" fill="none" stroke="currentColor" stroke-width="1.6"/>'
        '<path d="M12 4v4M16 4v4M20 4v4M12 24v4M16 24v4M20 24v4M4 12h4M4 16h4M4 20h4M24 12h4M24 16h4M24 20h4" stroke="currentColor" stroke-width="1.4"/>'
        '<circle cx="13" cy="13" r="1.6" fill="currentColor"/><circle cx="19" cy="19" r="1.6" fill="var(--red)"/><path d="M13 13l6 6M19 13l-6 6" stroke="currentColor" stroke-width="1" opacity=".6"/></svg>')


# Neuf thèmes, reconnus sur le titre ; une histoire peut en porter plusieurs
THEMES = [
    ("against", "Attacks against AI", r"prompt injection|jailbreak|model (theft|poisoning|extraction)|data poisoning|LLMjacking|(flaw|vulnerab|CVE-|RCE|exploit)\w*.{0,60}\b(AI|LLM|Copilot|ChatGPT|Ollama|Langflow|LangChain|vLLM|ComfyUI|MCP|model)\b|\b(AI|LLM|Copilot|ChatGPT|Ollama|Langflow|LangChain|vLLM|ComfyUI|MCP)\b.{0,60}(flaw|vulnerab|hijack|exploit)"),
    ("powered", "AI-powered attacks", r"AI[- ](powered|driven|generated|assisted|enabled|written)|(hackers?|attackers?|criminals?|threat actors?|scammers?).{0,60}\b(use|using|used|abus\w+|weaponi\w+)\b.{0,40}\b(AI|ChatGPT|Claude|Gemini|LLMs?)\b|voice clon|WormGPT|FraudGPT"),
    ("agents", "Agents", r"\bagentic\b|\b(AI )?agents?\b|agent d'IA|KI-Agent"),
    ("mcp", "MCP", r"\bMCP\b|model context protocol"),
    ("supply", "Supply chain", r"supply.chain|\b(npm|PyPI)\b|malicious (package|model|skill|extension)|Hugging ?Face|typosquat|backdoor\w* (package|model)"),
    ("fraud", "Deepfakes & fraud", r"deep-?fake|voice clon|\bscams?\b|\bfraud|arnaque|escroqu|Betrug|truffa|impersonat"),
    # hors des cyberattaques : un filtre de lecture, qui ne change aucun compteur
    ("political", "Political disinformation", r"(deep-?fakes?|AI[- ](generated|made|fake)|fake (video|audio|image)|voice clon\w*|cloned voice|bots?\b|chatbots?).{0,80}\b(elections?|candidates?|president|prime minister|senator|campaign|voters?|politician|propaganda|parliament|chancellor|référendum|élections?|Wahl\w*|elecciones|elezioni)\b|\b(elections?|candidates?|president|prime minister|senator|politician|voters?|propaganda|élections?|Wahl\w*|elecciones|elezioni)\b.{0,80}(deep-?fakes?|AI[- ](generated|made|fake)|voice clon)|\b(dis|mis)information\b|désinformation|Desinformation|desinformación|disinformazione|influence operations?"),
    ("leak", "Data leakage", r"data (leak|exposure|breach)|\bleak(s|ed)?\b|exposed|fuite|Datenleck|exfiltrat"),
    ("governance", "Governance", r"regulat|\bAI Act\b|\blaw\b|guidance|framework|standard|\bban(s|ned)?\b|govern|NIST|ENISA|NCSC|CISA|policy|réglement|Gesetz"),
]
THEME_RX = [(k, re.compile(rx, re.I)) for k, _, rx in THEMES]


def themes(title: str) -> str:
    return " ".join(k for k, rx in THEME_RX if rx.search(title))


def cases_line() -> str:
    """Renvoi vers les cas documentés de Frank Ully (compteur à part du registre de presse)."""
    try:
        n = len(json.loads((Path(__file__).resolve().parent / "data" / "cases_ully.json").read_text(encoding="utf-8"))["cases"])
    except (OSError, ValueError, KeyError):
        return ""
    return f' <a href="register.html#cases">{n:,} documented cases, each with its own page (Frank Ully, CC BY 4.0) →</a>'


def ago(iso: str) -> str:
    try:
        d = NOW - dt.datetime.fromisoformat(iso.replace("Z", "+00:00"))
    except ValueError:
        return ""
    h = int(d.total_seconds() // 3600)
    return "just now" if h < 1 else f"{h} h ago" if h < 24 else "yesterday" if h < 48 else f"{h // 24} days ago"


def neural(w: int = 1400, h: int = 520, n: int = 70, seed: int = 7) -> str:
    """Fond réseau neuronal (SVG statique, animé en CSS)."""
    r = random.Random(seed)
    pts = [(r.uniform(0, w), r.uniform(0, h)) for _ in range(n)]
    lines = []
    for i, (x, y) in enumerate(pts):
        near = sorted(range(n), key=lambda j: (pts[j][0] - x) ** 2 + (pts[j][1] - y) ** 2)[1:3]
        for j in near:
            if i < j or i not in sorted(range(n), key=lambda k: (pts[k][0] - pts[j][0]) ** 2 + (pts[k][1] - pts[j][1]) ** 2)[1:3]:
                lines.append(f'<line x1="{x:.0f}" y1="{y:.0f}" x2="{pts[j][0]:.0f}" y2="{pts[j][1]:.0f}"/>')
    dots = "".join(f'<circle cx="{x:.0f}" cy="{y:.0f}" r="{r.choice([1.6, 2.2, 3])}" style="animation-delay:{r.uniform(0, 6):.1f}s"/>' for x, y in pts)
    return f'<svg class="neural" viewBox="0 0 {w} {h}" preserveAspectRatio="xMidYMid slice" aria-hidden="true"><g class="ln">{"".join(lines)}</g><g class="nd">{dots}</g></svg>'


def world_map(stories: list, countries: dict) -> str:
    """Carte en points des pays cités dans les sujets IA (30 jours)."""
    mp = Path(__file__).parent / "maps_world.json"
    if not mp.exists():
        return ""
    m = json.loads(mp.read_text())["world"]
    W = max(x for x, _ in m["dots"]) + 2
    H = max(y for _, y in m["dots"]) + 2
    proj = lambda lat, lon: ((lon - m["lon0"]) * m["kx"] / m["step"], (m["lat1"] - lat) / m["step"])
    return '''<div class="seg" id="aireg" style="margin-bottom:12px;flex-wrap:wrap"><button data-v="" class="on">World</button><button data-v="eu">Europe</button><button data-v="na">North America</button><button data-v="la">Latin America</button><button data-v="as">Asia</button><button data-v="me">Middle East</button><button data-v="af">Africa</button><button data-v="oc">Oceania</button></div>
<div class="you" id="aihome" hidden></div>
<div class="card"><div id="aiworld" class="aiworld"><div class="empty">Loading map…</div></div>
<p class="src">Countries named in AI security stories over the selected period (victims, attackers, affected services, authorities). Darker = more stories. The colour is not the origin of an attack. <span style="color:#f85149">Red arrows</span>: attacks that the press attributes to a state or a state-linked group (attacker → target), not measured traffic. <b>Click a country</b> to see its stories. Map: Natural Earth.</p></div>
<div class="card" style="margin-top:16px"><h3>Most cited countries · <span class="pp">7 days</span></h3><div id="cleg" class="cleg"></div></div>'''


VER = NOW.strftime("%Y%m%d%H%M")
CVE_ROWS = 600   # lignes de la table des failles sur l'accueil


def render(data_path: Path, cfg: dict) -> str:
    import datetime as _d
    NOW_Y = _d.datetime.now(_d.timezone.utc).year
    d = json.loads(data_path.read_text(encoding="utf-8")) if data_path.exists() else {"stories": [], "cves": [], "sources": [], "generated": NOW.isoformat()}
    st, cv = d["stories"], d["cves"]
    if sum(str(c.get("published") or "").startswith(str(NOW_Y)) for c in cv) < 15:   # début d'année : moins de 15 failles, la liste finale de l'an passé
        NOW_Y -= 1
    alerts_js = json.dumps(alerts_ai.build(d, dt.datetime.fromisoformat(d["generated"].replace("Z", "+00:00"))), ensure_ascii=False).replace("</", "<\\/")
    flows_js = json.dumps({"f": [{k: x[k] for k in ("from", "to", "date", "title")} for x in d.get("flows", [])], "p": d.get("flow_pts", {})}, ensure_ascii=False).replace("</", "<\\/")
    age = lambda s: (NOW - dt.datetime.fromisoformat(s["date"].replace("Z", "+00:00"))).total_seconds() / 86400
    week, day = [s for s in st if age(s) < 7], [s for s in st if age(s) < 1]
    expl, crit = [c for c in cv if c["exploited"]], [c for c in cv if (c["cvss"] or 0) >= 9]
    attacks = [s for s in st if s["topic"] == "attack"]
    n_read = collect_ai.sources_read(d["sources"])
    count = f"{n_read} sources OK" if n_read else "Number of sources not available"
    mapsec = world_map(st, d.get("countries", {}))

    def kpi(label, value, sub, color):
        return f'<div class="kpi" style="--c:{color}"><div class="l">{label}</div><div class="v">{value}</div><div class="s">{sub}</div></div>'

    tk = [("incident", "AI ATTACK", s["title"], s["link"]) for s in attacks[:6]] + \
         [("kev", "AI CVE", f'{c["cve"]} · {c["product"]} · CVSS {c["cvss"]} · published {c["published"][8:10]}.{c["published"][5:7]}.{c["published"][:4]}', f'https://nvd.nist.gov/vuln/detail/{c["cve"]}') for c in crit[:6]] + \
         [("advisory", "AI SECURITY", s["title"], s["link"]) for s in st[:6] if s["topic"] != "attack"]
    tkh = "".join(f'<a href="{esc(u)}" target="_blank" rel="noopener"><span class="k {k}">{esc(l)}</span>{esc(t)}</a>' for k, l, t, u in tk)
    now_rows = []
    if attacks:
        now_rows.append(f'<a class="row" href="{esc(attacks[0]["link"])}" target="_blank" rel="noopener"><span class="l">Latest AI-driven attack · {ago(attacks[0]["date"])}</span><b>{esc(attacks[0]["title"])}</b></a>')
    if crit:
        c = sorted(crit, key=lambda c: c["published"], reverse=True)[0]
        now_rows.append(f'<a class="row" href="https://nvd.nist.gov/vuln/detail/{c["cve"]}" target="_blank" rel="noopener"><span class="l">Latest critical flaw in an AI tool · {esc(c["published"])}</span><b>{c["cve"]} · {esc(c["product"])} · CVSS {c["cvss"]}</b></a>')
    ch = next((s for s in st if s.get("swiss")), None)
    if ch:
        now_rows.append(f'<a class="row" href="{esc(ch["link"])}" target="_blank" rel="noopener"><span class="l">Switzerland · {ago(ch["date"])}</span><b>{esc(ch["title"])}</b></a>')
    now_rows.append(f'<a class="row" href="#news"><span class="l">AI security stories in the last 24 h</span><b class="big2">{len(day)}</b></a>')

    # chiffres sur 7 jours écrits dans la page : visibles sans JavaScript (même calcul que le script)
    # mêmes fenêtres que le dashboard (dash.js) : articles = 7 × 24 h avant la collecte ; failles (sans heure) = 7 dates, aujourd'hui compris
    gen = dt.datetime.fromisoformat((d.get("generated") or NOW.isoformat()).replace("Z", "+00:00"))
    w7 = gen - dt.timedelta(days=7)
    s7 = [s for s in st if (s.get("date") or "") >= w7.strftime("%Y-%m-%dT%H:%M:%SZ")]
    c7 = [c for c in d.get("cves") or [] if (c.get("published") or "")[:10] > w7.strftime("%Y-%m-%d")]
    k = [len(s7), sum(1 for s in s7 if s.get("topic") == "attack"), len(c7),
         sum(1 for c in c7 if (c.get("cvss") or 0) >= 9), sum(1 for c in c7 if c.get("exploited"))]
    items = "".join(f'''<div class="it" data-g="{themes(s["title"])}" data-t="{s["topic"]}"{f' data-r="{s.get("ai_role") or "unclear"}"' if s["topic"] == "attack" else ''} data-d="{s["date"][:10]}" data-h="{s["date"]}" data-cc="{",".join(s.get("cc") or [])}"><span class="cat {CAT[s["topic"]][0]}">{CAT[s["topic"]][1]}</span>
<div><a class="title" href="{esc(s["link"])}" target="_blank" rel="noopener">{esc(s["title"])}</a>{'<span class="tag vs">CH</span>' if s.get("swiss") else ''}{sub_tags(s)}
<div class="sub">{esc(", ".join(s["sources"]))}</div></div><span class="when">{ago(s["date"])}</span></div>''' for s in st)
    rows = "".join(f'''<tr class="{'hl' if c["exploited"] else ''}" data-d="{c["published"]}" data-x="{1 if c["exploited"] else 0}" data-c="{c["cvss"] or 0}"><td><a href="https://nvd.nist.gov/vuln/detail/{c["cve"]}" target="_blank" rel="noopener">{c["cve"]}</a>{' <span class="tag zd">exploited</span>' if c["exploited"] else ''}</td>
<td><b>{esc(c["product"])}</b><div class="desc">{esc(c["desc"])}</div></td><td class="num"><span class="sev {'c' if (c["cvss"] or 0) >= 9 else 'h' if (c["cvss"] or 0) >= 7 else 'm'}">{c["cvss"] if c["cvss"] is not None else "–"}</span></td><td class="num">{(str(round(c["epss"] * 100, 1)) + " %") if c.get("epss") is not None else "–"}</td><td class="num">{c["published"]}</td></tr>''' for c in cv[:CVE_ROWS])
    # compteurs : toutes les failles [date, CVSS, exploitée], pas seulement les lignes de la table (coupée à 600)
    cv_js = json.dumps([[c["published"][:10], c["cvss"] or 0, 1 if c["exploited"] else 0] for c in cv if c.get("published")], separators=(",", ":")).replace("</", "<\\/")
    cut_note = f'<p class="src">The table shows the first {CVE_ROWS} of {len(cv)} flaws. The figures at the top of the page count all of them.</p>' if len(cv) > CVE_ROWS else ""
    aiid_html = "".join(f'<div class="it"><span class="cat incident">INCIDENT</span><div><a class="title" href="{esc(x["link"])}" target="_blank" rel="noopener">{esc(x["title"])}</a><div class="sub">AI Incident Database{(" · #" + esc(x["id"])) if x.get("id") else ""}</div></div><span class="when">{esc(x["date"])}</span></div>' for x in (d.get("aiid") or [])[:30]) or '<div class="empty">Unavailable on the last run.</div>'
    atlas_html = "".join(f'<div class="it"><span class="cat threat">{esc(str(x["type"]).upper()[:9] or "CASE")}</span><div><a class="title" href="https://atlas.mitre.org/studies/{esc(x["id"])}" target="_blank" rel="noopener">{esc(x["name"])}</a><div class="sub">{esc((x.get("target") or "") + (" · reported by " + x["reporter"] if x.get("reporter") else ""))}</div></div><span class="when">{esc(x["date"][:7])}</span></div>' for x in (d.get("atlas") or [])) or '<div class="empty">Unavailable on the last run.</div>'
    papers_html = "".join(f'<div class="it"><span class="cat threat">PREPRINT</span><div><a class="title" href="{esc(x["link"])}" target="_blank" rel="noopener">{esc(x["title"])}</a><div class="sub">arXiv:{esc(x["id"])} · not peer reviewed</div></div><span class="when">{esc(x["date"])}</span></div>' for x in (d.get("papers") or [])[:5])
    papers_sec = f'''<section id="research"><div class="sec-head"><h2>AI security research · preprints</h2><p>The five latest papers on attacks against AI models and agents, and how to defend them. Preprints have not been peer reviewed: treat the results as provisional. They are not counted in the figures above.</p></div>
<div class="card"><div class="list">{papers_html}</div><p class="src">Selected by keywords from arXiv, Cryptography and Security. Thank you to arXiv for use of its open access interoperability. <a href="https://arxiv.org/list/cs.CR/recent" target="_blank" rel="noopener">All recent papers ↗</a></p></div></section>''' if papers_html else ""
    tl = lambda L: "".join(f'<a class="tl" data-team="{k}" href="{esc(u)}" target="_blank" rel="noopener"><b>{esc(n)} ↗</b><p>{esc(t)}</p><div class="tg"><span class="{k}">{k}</span></div></a>' for n, u, t, k in L)

    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self' data:; connect-src 'self' https://exploitwatch.net https://aithreatwatch.net https://buttondown.com; form-action 'self' https://buttondown.com https://exploitwatch.net; base-uri 'self'; object-src 'none'">
<meta name="referrer" content="strict-origin-when-cross-origin"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Live AI Security Threats &amp; Prompt Injection Attacks | AI Threat Watch</title>
<meta name="description" content="AI-driven attacks, prompt injection, deepfake fraud and exploited flaws in AI tools (LLM, MCP, agents). Free, worldwide, updated every hour.">
<link rel="canonical" href="https://aithreatwatch.net/">
<script type="application/ld+json">{{"@context":"https://schema.org","@type":"WebSite","name":"AI Threat Watch","url":"https://aithreatwatch.net/","description":"Live AI security threat intelligence: AI-driven attacks, prompt injection, deepfake fraud and vulnerabilities in AI tools.","inLanguage":"en","isPartOf":{{"@type":"WebSite","name":"The Threat Watch","url":"https://thethreatwatch.com/"}}}}</script>
<meta property="og:title" content="AI Threat Watch · Live AI security threats"><meta property="og:description" content="How AI is attacked and how attackers use AI. Updated every hour."><meta property="og:url" content="https://aithreatwatch.net/"><meta property="og:type" content="website"><meta property="og:image" content="https://aithreatwatch.net/og.png"><meta property="og:image:width" content="1200"><meta property="og:image:height" content="630"><meta name="twitter:card" content="summary_large_image"><meta name="twitter:image" content="https://aithreatwatch.net/og.png"><link rel="apple-touch-icon" href="icon.png">
<link rel="alternate" type="application/rss+xml" title="AI Threat Watch" href="feed.xml">
<link rel="stylesheet" href="/fonts/fonts.css">
<link rel="stylesheet" href="ew.css?v={VER}"><link rel="stylesheet" href="ai.css?v={VER}">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%230d1117'/%3E%3Crect x='9' y='9' width='14' height='14' rx='3' fill='none' stroke='%23a78bfa' stroke-width='2'/%3E%3Ccircle cx='19' cy='19' r='2' fill='%23f85149'/%3E%3C/svg%3E">
</head><body class="ai">
<header class="top"><a class="brand" href="./" title="Back to top" style="text-decoration:none">{ICON}<div><strong>AI Threat Watch</strong><span>AI × cybersecurity</span></div></a>
<nav id="nav"><a href="#overview">Overview</a><a href="#map">Map</a><a href="#alerts">Alerts <b class="badge" id="alert-count"></b></a><a href="#news">Latest</a><a href="#incidents">Incidents</a><a href="#cves">AI CVEs</a><a href="#guides">Guidance</a><a href="#tools">Test your AI</a><div class="dd"><button type="button">Archive <span class="car">▾</span></button><div class="ddm"><a href="register.html">Register of attacks</a><a href="brief/">Past weekly briefs</a><a href="retro/">Monthly retrospectives</a><a href="top/{NOW_Y}.html">Top 15 · {NOW_Y}</a></div></div><a href="dashboard.html" class="navbtn dash">Dashboard</a><a href="brief.html" class="navbtn">Weekly brief</a><a href="#subscribe">Subscribe</a></nav>
<div class="tright"><button class="sbtn" id="sbtn" title="Search (Ctrl+K)"><svg viewBox="0 0 24 24" width="16" height="16"><circle cx="11" cy="11" r="7" fill="none" stroke="currentColor" stroke-width="2"/><path d="m20 20-4-4" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg><span>Search</span><kbd>Ctrl K</kbd></button>
<button class="sbtn" id="wallbtn" title="Wall mode: full screen, views rotate every 20 s (Esc to exit)"><svg viewBox="0 0 24 24" width="16" height="16"><rect x="3" y="4" width="18" height="12" rx="1.5" fill="none" stroke="currentColor" stroke-width="2"/><path d="M8 20h8M12 16v4" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg><span>Wall</span></button>
<div class="pulse ok"><i></i><span>{count} · {ago(d.get("generated", NOW.isoformat()))}</span></div></div></header>
<div class="ticker"><span class="tk-label">LIVE</span><div class="tk-track"><div class="tk-move" style="--tk-dur:{max(40, len(tk) * 7)}s">{tkh}{tkh}</div></div></div>
<main>
<section class="hero ai-hero" id="overview">{neural()}
<p class="eyebrow">AI threat intelligence · updated every hour</p>
<div class="hero-top"><div>
<h1>AI under <em>attack</em>.<br>AI on the <em>attack</em>.</h1>
<p class="lede"><b>How AI is attacked, and how attackers use it.</b> Refreshed every hour, every item linked to its source.</p>
<div class="hero-actions"><a class="btn" href="dashboard.html">Open the dashboard →</a><a class="btn ghost" href="https://exploitwatch.net/#check" target="_blank" rel="noopener" style="border:1px solid #c98a1b;color:var(--text)">🔎 Was my data leaked? Check now</a><a class="btn ghost" href="brief.html">Weekly AI brief</a>{('<a class="btn ghost" href="#subscribe">✉ Subscribe by e-mail</a>') if (cfg.get("newsletter") or {}).get("username") else '<a class="btn ghost" href="https://exploitwatch.net/#subscribe" target="_blank" rel="noopener">✉ Subscribe by e-mail</a>'}<a class="btn ghost" href="#tools">Test your AI</a></div>
<div class="fam"><a href="https://thethreatwatch.com/"><i style="background:#e6edf3"></i>The Threat Watch</a><a href="https://exploitwatch.net/"><i style="background:#58a6ff"></i>ExploitWatch</a><a href="https://swissthreatwatch.ch/"><i style="background:#2dd4bf"></i>Swiss Threat Watch</a><a href="https://cyberlabx.ch/"><i style="background:#10b981"></i>CyberLabX</a><a href="#our-sites">Five sites, one project ↓</a></div>
</div><aside class="now"><h3><span class="livedot"></span> Right now</h3>{"".join(now_rows)}</aside></div>
<div class="period" style="margin-top:22px"><span>Period</span><div class="seg" id="period"><button data-v="1">24 hours</button><button data-v="7" class="on">7 days</button><button data-v="30">30 days</button><button data-v="60">60 days</button><button data-v="90">90 days</button><button data-v="180">6 months</button><button data-v="365">1 year</button></div></div>
<div class="kpis" id="kpis">{kpi('AI security stories · <span class="pp">7d</span>', '<span id="k1">' + str(k[0]) + '</span>', "worldwide, de-duplicated", "var(--violet)")}{kpi('AI-driven attacks · <span class="pp">7d</span>', '<span id="k2">' + str(k[1]) + '</span>', "reported by the press", "var(--red)")}{kpi('CVEs in AI tools · <span class="pp">7d</span>', '<span id="k3">' + str(k[2]) + '</span>', "LangChain, Ollama, MCP, Copilot…", "var(--amber)")}{kpi('Critical · CVSS ≥ 9 · <span class="pp">7d</span>', '<span id="k4">' + str(k[3]) + '</span>', "in AI tools", "var(--red)")}{kpi('Exploited in the wild · <span class="pp">7d</span>', '<span id="k5">' + str(k[4]) + '</span>', "AI-tool CVEs in CISA KEV", "var(--teal)")}</div>
</section>
<section id="map"><div class="sec-head"><h2><span class="livedot"></span> Where AI threats hit</h2><p>Where AI security stories happen, over the selected period. Click a country on the map or in the list to filter the stories below.</p></div>{mapsec}
<style>.cexp{{display:flex;flex-direction:column;align-items:center;text-align:center;gap:12px;margin-top:16px;padding:16px 20px;border:1px solid var(--line);border-radius:14px;background:var(--panel)}}.cexp h3{{margin:0;font-size:17px}}.cexp p{{margin:2px 0 0;color:var(--muted);font-size:14px}}.cexp .cpick select{{min-height:44px;min-width:210px}}</style>
<div class="cexp" id="explore"><div><h3>Explore AI threats by country</h3><p>One page per country: AI-driven attacks, deepfakes and fraud, charts, and each reported attack with its sources.</p></div><label class="cpick"><span>Country</span> <select id="c-pick" autocomplete="off"><option value="">Choose a country…</option>{"".join(f'<option value="{c}">{esc(v["name"])}</option>' for c, v in sorted((d.get("countries") or {}).items(), key=lambda x: x[1]["name"]))}</select></label></div></section>
<section id="alerts">
    <div class="sec-head"><h2><span class="livedot"></span> Active alerts</h2><p>Raised automatically over the last 7 days: flaws in AI tools that are exploited in the wild, critical flaws in AI tools with a high exploitation probability, and attacks that use or target AI, confirmed or reported by several sources.</p></div>
    <div class="chips" id="alert-chips"></div>
    <div class="alerts" id="alert-list"></div>
    <button class="more" id="alert-more" type="button" hidden>Show all</button>
  </section>

  <section id="news"><div class="sec-head"><h2>Latest</h2><p>AI security stories from the professional press, vendors, CERTs and specialist AI researchers.</p></div>
<div class="seg" id="aiseg"><button data-v="all" class="on">All</button><button data-v="attack">Attacks</button><button data-v="vuln">Vulnerabilities</button><button data-v="policy">Policy</button><button data-v="research">Research</button></div>
<div class="seg" id="airole" style="margin-top:8px;flex-wrap:wrap" role="group" aria-label="Part played by AI in the attacks">{"".join(f'<button data-v="{r}" aria-pressed="false">{esc(n)} · <i style="font-style:normal">{sum((s.get("ai_role") or "unclear") == r for s in attacks)}</i></button>' for r, n in ROLES.items())}</div>
<div class="seg" id="aitheme" style="margin-top:8px;flex-wrap:wrap"><button data-v="all" class="on">All themes</button>{"".join(f'<button data-v="{k}">{esc(n)}</button>' for k, n, _ in THEMES)}</div>
<div class="aisearch"><input id="aiq" type="search" placeholder="Search stories and CVEs (e.g. Copilot, Ollama, deepfake, MCP)…" aria-label="Search"><span class="cnt" id="aicnt"></span></div>
<div id="cchip" class="cchip" hidden></div><div class="list" id="ailist" style="margin-top:14px">{items or '<div class="empty">Collecting…</div>'}</div><button class="more" id="aimore" hidden onclick="NL+=15;apply()">Show more</button></section>
{('<form class="subscribe" id="subscribe" method="post" target="_blank" action="https://buttondown.com/api/emails/embed-subscribe/' + esc(cfg["newsletter"]["username"]) + '"><div><b>AI Threat Watch weekly, by e-mail</b><span class="desc">Every Friday: AI-driven attacks, critical flaws in AI tools, prompt injection research, regulation. Free.</span></div><input type="email" name="email" placeholder="you@company.com" required aria-label="E-mail"><input type="hidden" name="embed" value="1"><button type="submit">Subscribe</button></form>') if (cfg.get("newsletter") or {}).get("username") else ''}
<section id="incidents"><div class="sec-head"><h2>Documented AI incidents</h2><p>Real cases, documented by independent databases: security-related entries of the AI Incident Database (deepfake fraud, AI-driven attacks, prompt injection, data leaks) and MITRE ATLAS case studies of attacks against AI systems.{cases_line()}</p></div>
<div class="grid-2"><div class="card"><h3>AI Incident Database · latest security-related incidents</h3><div class="list" data-page="7">{aiid_html}</div><button class="more" hidden></button></div>
<div class="card"><h3>MITRE ATLAS · case studies</h3><div class="list" data-page="7">{atlas_html}</div><button class="more" hidden></button><p class="src">{len(d.get("atlas") or [])} case studies documented by MITRE. <a href="https://atlas.mitre.org/" target="_blank" rel="noopener">All case studies ↗</a></p></div></div></section>
{papers_sec}
<section id="cves"><div class="sec-head"><h2>Vulnerabilities in AI tools · <span class="pp">7 days</span></h2><p>LangChain, Langflow, LlamaIndex, Ollama, vLLM, MLflow, ComfyUI, Open WebUI, Flowise, MCP servers, Copilot and more, from NIST NVD. CVSS = severity; EPSS = probability of exploitation within 30 days (FIRST). Exploited ones come first. <a href="https://exploitwatch.net/check.html#affected" target="_blank" rel="noopener">Check your own versions and dependencies ↗</a></p></div>
<div class="card table-wrap"><table id="aicves"><thead><tr><th>CVE</th><th>Product · description</th><th class="num">CVSS</th><th class="num">EPSS</th><th class="num">Published</th></tr></thead><tbody>{rows or '<tr><td colspan="5"><div class="empty">No CVE yet.</div></td></tr>'}</tbody></table>{cut_note}</div><button class="more" id="cmore" hidden onclick="CL=CL>10?10:1e9;apply()">Show all</button></section>
<a class="promo" href="https://exploitwatch.net/" target="_blank" rel="noopener"><svg viewBox="0 0 32 32" aria-hidden="true"><circle cx="16" cy="16" r="13.5" fill="none" stroke="currentColor" stroke-width="1.6"/><circle cx="16" cy="16" r="8.5" fill="none" stroke="currentColor" stroke-width="1.2" opacity=".5"/><path d="M16 16 L27.5 9 A13.5 13.5 0 0 0 16 2.5z" fill="currentColor" opacity=".35"/><circle cx="22.5" cy="11" r="2" fill="var(--red)"/></svg><div><b>ExploitWatch · all cyber threats, Switzerland &amp; worldwide</b><p>Exploited vulnerabilities, zero-days, Patch Tuesday, ransomware, data breaches, phishing and live attack map, updated every 30 minutes.</p></div><span class="btn">Open ExploitWatch →</span></a>
<section id="guides"><div class="sec-head"><h2>Frameworks &amp; guidance</h2><p><a href="risks.html">Recent stories by OWASP and MITRE ATLAS →</a> · <a href="risks.html#reality">Research and reality →</a> · <a href="risks.html#glossary">Glossary →</a> · <a href="cloud-ai.html">Managed AI services: Bedrock, Azure OpenAI, Gemini →</a> · The references to secure AI systems, assess AI risk and follow regulation (OWASP, MITRE, NIST, ISO, EU, CISA, NCSC).</p></div><div class="tools">{tl(GUIDES)}</div></section>
<section id="tools"><div class="sec-head"><h2>Test your AI</h2><p>Tools to attack, test and protect LLM apps, agents and models, by team: blue = protection, purple = testing and training, red = offensive testing. Authorised testing only.</p></div>
<div class="seg" id="teamseg" style="margin-bottom:14px"><button data-v="all" class="on">All teams · {len(TOOLS)}</button><button data-v="blue">Blue · protect · {sum(1 for x in TOOLS if x[3] == "blue")}</button><button data-v="purple">Purple · test &amp; learn · {sum(1 for x in TOOLS if x[3] == "purple")}</button><button data-v="red">Red · attack · {sum(1 for x in TOOLS if x[3] == "red")}</button></div>
<div class="tools" id="aitools">{tl(TOOLS)}</div><button class="more" id="tmore" hidden></button></section>
<style>.five{{border:1px solid var(--line);border-radius:14px;background:var(--panel);padding:18px 22px;margin:34px 0 16px}}.five h2{{font-size:18px;margin:0 0 6px}}.five>p{{margin:0 0 14px;font-size:14px;line-height:1.6;color:var(--muted)}}.five ul{{list-style:none;margin:0;padding:0;display:grid;grid-template-columns:repeat(5,1fr);gap:12px}}.five li{{margin:0;padding:0}}.five li a,.five li>span{{display:block;height:100%;box-sizing:border-box;border:1px solid var(--line);border-radius:10px;padding:12px 14px;color:var(--text);text-decoration:none}}.five li a:hover{{border-color:var(--muted);text-decoration:none}}.five i{{display:inline-block;width:7px;height:7px;border-radius:50%;margin-right:7px;vertical-align:middle}}.five b{{font-size:14px}}.five small{{display:block;margin-top:5px;font-size:12.5px;line-height:1.45;color:var(--muted)}}.five li>span{{border-color:var(--green,#3fb950);background:color-mix(in srgb,var(--green,#3fb950) 8%,transparent)}}.five li>span em{{color:var(--green,#3fb950);font-weight:700}}.five h2,.five>p{{text-align:center}}.five em{{display:block;margin-top:6px;font-style:normal;font-size:12px;color:var(--muted)}}.csafe{{display:grid;grid-template-columns:auto 1fr auto;gap:16px;align-items:center;background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:18px 20px;margin:0 0 26px;color:var(--text);text-decoration:none}}.csafe:hover{{border-color:var(--muted);text-decoration:none}}.csafe svg{{color:#a78bfa}}.csafe b{{display:block;font-size:17px}}.csafe div span{{color:var(--muted);font-size:14px}}.csafe .go{{border:1px solid var(--line);border-radius:10px;padding:9px 14px;font-size:14px;font-weight:600;white-space:nowrap}}@media(max-width:1000px){{.five ul{{grid-template-columns:repeat(2,1fr)}}}}@media(max-width:860px){{.csafe{{grid-template-columns:auto 1fr}}.csafe .go{{grid-column:1/-1;text-align:center}}}}@media(max-width:520px){{.five ul{{grid-template-columns:1fr}}}}</style>
<section class="five" id="our-sites">
<h2>One project, five free sites</h2>
<p>AI Threat Watch is part of a family of five free sites about cybersecurity. Each one covers one subject, and The Threat Watch brings them together.</p>
<ul><li><a href="https://thethreatwatch.com/"><i style="background:#e6edf3"></i><b>The Threat Watch</b><small>The entry page: the world, Europe and Switzerland at a glance.</small></a></li><li><a href="https://exploitwatch.net/"><i style="background:#58a6ff"></i><b>ExploitWatch</b><small>Attacks, ransomware and exploited flaws worldwide.</small></a></li><li><span aria-current="true"><i style="background:#a78bfa"></i><b>AI Threat Watch</b><small>Attacks that use AI, and flaws in AI tools.</small><em>● You are here</em></span></li><li><a href="https://swissthreatwatch.ch/"><i style="background:#2dd4bf"></i><b>Swiss Threat Watch</b><small>Cyber threats in Switzerland, canton by canton.</small></a></li><li><a href="https://cyberlabx.ch/"><i style="background:#10b981"></i><b>CyberLabX</b><small>Practical guides, commands and scripts for IT and security.</small></a></li></ul>
</section>
<a class="csafe" href="https://thethreatwatch.com/child-online-safety/"><svg viewBox="0 0 24 24" width="34" height="34" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round" aria-hidden="true"><path d="M12 3l7.5 2.8v5.6c0 4.6-3.1 7.900-7.5 9.600-4.400-1.700-7.500-5-7.500-9.600V5.800z"/><path d="M8.800 12l2.300 2.300 4.200-4.500"/></svg><div><b>We support the fight against child abuse online</b><span>Report illegal content, help Europol identify an object, or find help.</span></div><span class="go">See how you can help →</span></a>
<section id="about-data" style="border:1px solid var(--line);border-radius:14px;background:var(--panel);padding:18px 22px;margin:34px 0 26px">
<h2 style="font-size:18px;margin:0 0 8px">About our data</h2>
<p style="margin:0 0 8px;font-size:14px;line-height:1.6;color:var(--muted)"><b>Where it comes from.</b> Public sources only: official bodies (CISA, NIST NVD, FIRST EPSS), security organisations (AI Incident Database, MITRE ATLAS, specialist AI security researchers) and the press. Every item links to its original source.</p>
<p style="margin:0 0 8px;font-size:14px;line-height:1.6;color:var(--muted)"><b>What can be wrong.</b> Collection and sorting are automatic. An item can be missing, late, counted twice or placed in the wrong category or country. Totals can also differ between our sites: they do not all refresh at the same minute, and two views may cover a different period or scope.</p>
<p style="margin:0;font-size:14px;line-height:1.6;color:var(--muted)"><b>What we do about it.</b> We check the data every day and correct confirmed errors as quickly as we can. Seen something wrong? <a href="mailto:contact@aithreatwatch.net?subject=Correction%20AI%20Threat%20Watch">Tell us</a>. How we count: <a href="methodology.html">methodology</a>.</p>
</section>
</main>
<footer class="ff">
  <div class="fcols">
<div class="fc"><h2>Attacks</h2><ul><li><a href="register.html">Register of attacks</a></li><li><a href="#news">Latest</a></li><li><a href="#incidents">Documented AI incidents</a></li><li><a href="#map">Map</a></li></ul></div>
<div class="fc"><h2>Vulnerabilities</h2><ul><li><a href="#cves">AI CVEs</a></li><li><a href="top/{NOW_Y}.html">Top 15 · {NOW_Y}</a></li><li><a href="artex.html">ARTEX explained</a></li><li><a href="risks.html">Risks: OWASP and ATLAS</a></li><li><a href="cloud-ai.html">Managed AI services</a></li></ul></div>
<div class="fc"><h2>Tools and data</h2><ul><li><a href="dashboard.html">Dashboard</a></li><li><a href="#tools">Test your AI</a></li><li><a href="#guides">Frameworks &amp; guidance</a></li></ul></div>
<div class="fc"><h2>Read</h2><ul><li><a href="brief.html">This week</a></li><li><a href="brief/">Weekly briefs</a></li><li><a href="retro/">Monthly retrospectives</a></li></ul></div>
<div class="fc"><h2>About</h2><ul><li><a href="methodology.html">Methodology</a></li><li><a href="https://thethreatwatch.com/about.html">About</a></li><li><a href="changelog.html">Changelog</a></li><li><a href="mailto:contact@aithreatwatch.net?subject=AI%20Threat%20Watch%20%E2%80%94%20error%20report">Report an error</a></li><li><a href="https://thethreatwatch.com/sponsors.html">Partners &amp; Supporters</a></li></ul></div>
  </div>
  <div class="fend">
  <span data-ref="our-sites" style="font-weight:600">Our sites: <a href="https://thethreatwatch.com/">The Threat Watch</a> · <a href="https://exploitwatch.net/">ExploitWatch</a> · <a href="https://aithreatwatch.net/">AI Threat Watch</a> · <a href="https://swissthreatwatch.ch/">Swiss Threat Watch</a> · <a href="https://cyberlabx.ch/">CyberLabX</a> · <a href="https://thethreatwatch.com/child-online-safety/">🛡 Child Online Safety</a></span>
  <span class="fsoc"><a aria-label="Follow The Threat Watch on X" href="https://x.com/TheThreatWatch" target="_blank" rel="noopener me" style="display:inline-block;padding:3px 10px;border:1px solid currentColor;border-radius:999px;text-decoration:none;font-weight:600">𝕏 Follow</a> <a aria-label="The Threat Watch on LinkedIn" href="https://www.linkedin.com/company/147140078/" target="_blank" rel="noopener me" style="display:inline-block;padding:3px 10px;border:1px solid currentColor;border-radius:999px;text-decoration:none;font-weight:600">in Follow</a> <a aria-label="The Threat Watch on Mastodon" href="https://mastodon.social/@thethreatwatch" target="_blank" rel="noopener me" style="display:inline-block;padding:3px 10px;border:1px solid currentColor;border-radius:999px;text-decoration:none;font-weight:600">Mastodon</a> <a aria-label="The Threat Watch on Bluesky" href="https://bsky.app/profile/thethreatwatch.bsky.social" target="_blank" rel="noopener me" style="display:inline-block;padding:3px 10px;border:1px solid currentColor;border-radius:999px;text-decoration:none;font-weight:600">Bluesky</a> <a class="bmc" href="https://buymeacoffee.com/thethreatwatch" target="_blank" rel="noopener" style="display:inline-block;padding:3px 10px;border:1px solid currentColor;border-radius:999px;text-decoration:none;font-weight:600">🍕 Support us · helps cover hosting costs</a></span>
  <span style="display:none" data-ref="ttw-ai">ttw-ai-aithreatwatch</span><span>AI Threat Watch · <a href="mailto:contact@aithreatwatch.net">contact@aithreatwatch.net</a></span>
  <span><a href="privacy.html">Privacy &amp; disclaimer</a> · <a href="privacy.html#terms">Terms of use</a> · Headlines © their publishers · No cookies, anonymous visit count</span>
  <p class="srcnote">Content is collected automatically from public sources and depends on their accuracy and availability; always check the original source before acting. This product uses the NVD API but is not endorsed or certified by the NVD.</p>
  </div>
</footer>
<button id="totop" aria-label="Back to top">↑</button>
<dialog id="gdlg"><div id="gdlg-body"></div><form method="dialog"><button class="more">Close</button></form></dialog>
<script>
let G='all',T='all',R='',Q='',P=7,CC='',RG='',NL=7,CL=7;
const RS={{na:'US CA',me:'TR IL AE SA IR QA',oc:'AU NZ',eu:'AL AD AT BA BE BG BY CH CY CZ DE DK EE ES FI FR GB GR HR HU IE IS IT LI LT LU LV MC MD ME MK MT NL NO PL PT RO RS SE SI SK SM UA XK',as:'CN JP KR IN SG TW HK ID TH VN MY PH PK BD LK NP KZ KH MM',af:'ZA NG EG MA LY KE DZ TN GH CI SN CM ET TZ UG RW AO MU ZM ZW',la:'MX BR AR CL CO PE VE EC UY PY BO GT CR PA DO CU'}};
const RBOX={{na:[[74,-170],[15,-50]],me:[[43,24],[11,65]],oc:[[-8,110],[-48,180]],eu:[[71.5,-12],[34.5,42]],as:[[56,58],[-12,150]],af:[[38,-20],[-36,55]],la:[[34,-118],[-56,-34]]}};
const inRG=c=>!RG||(' '+RS[RG]+' ').includes(' '+c+' ');const FL={flows_js};
const CVK={cv_js};const inP=d=>d&&(GEN-new Date(d+'T12:00:00Z'))/864e5<=P;
/* 24 h : heure exacte de l'article ; au-dela, la date suffit */const GEN=Date.parse('{d.get("generated") or NOW.strftime("%Y-%m-%dT%H:%M:%SZ")}');const inE=e=>e.dataset.h?GEN-Date.parse(e.dataset.h)<=P*864e5:inP(e.dataset.d);const inK=x=>x&&x>new Date(GEN-P*864e5).toISOString().slice(0,10);const PL=()=>P===1?'24 hours':P+' days';let HT=null;const inF=f=>{{if(P!==1)return inP(f.date);if(!HT){{HT={{}};document.querySelectorAll('#ailist .it').forEach(i=>HT[i.querySelector('a.title').textContent]=i)}}return HT[f.title]?inE(HT[f.title]):inP(f.date)}};
function apply(){{const q=Q.toLowerCase();let n=0,a=0,all=0;document.querySelectorAll('#ailist .it').forEach(i=>{{const p=inE(i);if(p){{all++;if(i.dataset.t==='attack')a++}}const ok=p&&(T==='all'||i.dataset.t===T)&&(!R||i.dataset.r===R)&&(G==='all'||(' '+i.dataset.g+' ').includes(' '+G+' '))&&(!CC||(','+i.dataset.cc+',').includes(','+CC+','))&&(!RG||(i.dataset.cc||'').split(',').some(inRG))&&(!q||i.textContent.toLowerCase().includes(q));i.hidden=!ok||n>=NL;if(ok)n++}});{{const mb=document.getElementById('aimore');if(mb){{mb.hidden=n<=NL;mb.textContent=`Show more · ${{n-NL}} more`}}}}mapUpd();
let m=0,c=0,cr=0,x=0;CVK.forEach(r=>{{if(inK(r[0])){{c++;if(r[1]>=9)cr++;if(r[2])x++}}}});document.querySelectorAll('#aicves tbody tr').forEach(r=>{{const p=inK(r.dataset.d);const ok=p&&(!q||r.textContent.toLowerCase().includes(q));if(ok)m++;r.hidden=!ok||m>CL}});{{const cb=document.getElementById('cmore');if(cb){{cb.hidden=m<=10;cb.textContent=CL>10?'Show fewer':`Show all ${{m}} vulnerabilities`}}}}
[['k1',all],['k2',a],['k3',c],['k4',cr],['k5',x]].forEach(([k,v])=>{{const e=document.getElementById(k);if(e)e.textContent=v}});
document.querySelectorAll('.pp').forEach(e=>e.textContent=e.closest('h2')||e.closest('h3')?PL():P===1?'24h':P+'d');
document.getElementById('aicnt').textContent=q?`${{n}} stories · ${{m}} CVEs`:''}}
let TM='all',TL=12;function tools(){{const L=[...document.querySelectorAll('#aitools .tl')].filter(t=>TM==='all'||t.dataset.team===TM);document.querySelectorAll('#aitools .tl').forEach(t=>t.hidden=true);L.forEach((t,i)=>t.hidden=i>=TL);const mb=document.getElementById('tmore'),left=L.length-Math.min(TL,L.length);mb.hidden=left<=0;mb.textContent=`Show more · ${{Math.min(left,12)}} of ${{left}} remaining`}}
document.querySelectorAll('#teamseg button').forEach(b=>b.onclick=()=>{{document.querySelectorAll('#teamseg button').forEach(x=>x.classList.toggle('on',x===b));TM=b.dataset.v;TL=12;tools()}});
document.getElementById('tmore').onclick=()=>{{TL+=12;tools()}};tools();
document.querySelectorAll('#period button').forEach(b=>b.onclick=()=>{{document.querySelectorAll('#period button').forEach(x=>x.classList.toggle('on',x===b));P=+b.dataset.v;NL=7;CL=7;apply()}});
document.querySelectorAll('#aireg button').forEach(b=>b.onclick=()=>{{document.querySelectorAll('#aireg button').forEach(x=>x.classList.toggle('on',x===b));RG=b.dataset.v;NL=7;if(CC)setCC('');apply()}});
function setCC(cc,name){{CC=cc;const ch=document.getElementById('cchip');if(cc){{ch.hidden=false;ch.innerHTML=`Country: <b>${{name}}</b> <button aria-label="Clear country filter">✕ clear</button>`;ch.querySelector('button').onclick=()=>setCC('');document.getElementById('news').scrollIntoView({{behavior:'smooth'}})}}else ch.hidden=true;apply()}}
let WM=null;const DN=(()=>{{try{{return new Intl.DisplayNames(['en'],{{type:'region'}})}}catch(e){{return null}}}})();const cname=c=>(DN&&DN.of(c))||c;
/* une page par pays */{{const el=document.getElementById('c-pick');if(el){{el.onchange=()=>{{if(el.value)location.href='country.html?c='+el.value}};addEventListener('pageshow',e=>{{if(e.persisted)el.value=''}})}}}}
/* pays du visiteur (Cloudflare) en jaune ; inconnu = aucun ; rien n'est conserve */let HOME='';fetch('/cdn-cgi/trace',{{cache:'no-store'}}).then(r=>r.ok?r.text():'').then(t=>{{const c=(/^loc=([A-Z]{{2}})$/m.exec(t)||[])[1];if(c&&c!=='XX'){{HOME=c;const o=document.querySelector(`#c-pick option[value="${{c}}"]`);if(o){{o.textContent+=' (your country)';o.parentNode.insertBefore(o,o.parentNode.options[1])}}mapUpd()}}}}).catch(()=>{{}});
function homeMark(){{const sv=document.querySelector('#aiworld svg'),p=HOME&&sv&&sv.querySelector(`.wc[data-cc="${{HOME}}"]`),l=document.getElementById('aihome');if(l&&HOME){{const n={{}};document.querySelectorAll('#ailist .it').forEach(i=>{{if(inE(i)&&i.dataset.cc)new Set(i.dataset.cc.split(',')).forEach(c=>n[c]=(n[c]||0)+1)}});const k=n[HOME]||0,rk=Object.values(n).filter(v=>v>k).length+1;l.hidden=false;l.innerHTML=`<span>Your country: <span class="yc"></span></span><span>${{k?`<b>${{k}}</b> AI stor${{k>1?'ies':'y'}} · ${{P===1?'24 h':P+' days'}} · <b>#${{rk}}</b> worldwide`:`not named in an AI story · ${{P===1?'24 h':P+' days'}}`}}</span>${{k?'<button type="button">See the stories →</button>':''}}<a${{k?' style="margin-left:0"':''}} href="https://thethreatwatch.com/country.html?c=${{HOME}}">Full country page →</a>`;l.querySelector('.yc').textContent=cname(HOME);if(k)l.querySelector('button').onclick=()=>setCC(HOME,cname(HOME))}}if(p){{p.classList.add('home');sv.insertBefore(p,sv.querySelector('#flows'))}}}}
fetch('world.json').then(r=>r.json()).then(j=>{{WM=j;const el=document.getElementById('aiworld');el.innerHTML=`<svg viewBox="0 0 ${{j.W}} ${{j.H}}" role="img" aria-label="AI security stories by country">${{Object.entries(j.countries).map(([c,d])=>`<path class="wc" data-cc="${{c}}" d="${{d}}"><title></title></path>`).join('')}}</svg>`;el.querySelectorAll('.wc').forEach(p=>p.onclick=()=>{{if(p.dataset.n>0)setCC(p.dataset.cc,cname(p.dataset.cc))}});mapUpd()}}).catch(()=>{{}});
function mapUpd(){{const cnt={{}};document.querySelectorAll('#ailist .it').forEach(i=>{{if(!inE(i)||!i.dataset.cc)return;new Set(i.dataset.cc.split(',')).forEach(c=>{{if(inRG(c))cnt[c]=(cnt[c]||0)+1}})}});
const top=Object.entries(cnt).sort((a,b)=>b[1]-a[1]);const mx=top.length?top[0][1]:1;
document.querySelectorAll('#aiworld .wc').forEach(p=>{{const n=cnt[p.dataset.cc]||0;p.dataset.n=n;p.style.fill=n?`rgba(167,139,250,${{(.25+.75*Math.sqrt(n/mx)).toFixed(2)}})`:'';p.classList.toggle('on',n>0);p.classList.toggle('sel',p.dataset.cc===CC);p.querySelector('title').textContent=cname(p.dataset.cc)+(n?` · ${{n}} stor${{n>1?'ies':'y'}}`:' · no story')}});
const L=document.getElementById('cleg');if(L){{L.innerHTML=top.length?top.filter((x,i)=>i<7||x[0]===HOME).map(([c,n])=>`<a class="hbar${{c===CC?' on':''}}${{c===HOME?' hl':''}}" href="#news" data-cc="${{c}}"><span class="n">${{cname(c)}}</span><span class="t"><i style="width:${{n/mx*100}}%"></i></span><span class="c">${{n}}</span></a>`).join(''):'<div class="empty">No country named in this period</div>';L.querySelectorAll('a').forEach(a=>a.onclick=e=>{{e.preventDefault();setCC(a.dataset.cc,cname(a.dataset.cc))}})}}
homeMark();const sv=document.querySelector('#aiworld svg');if(!sv||!WM)return;
if(RG){{const[a,b]=RBOX[RG].map(q=>[(q[1]+180)*WM.S,(WM.latmax-q[0])*WM.S]);sv.setAttribute('viewBox',`${{a[0]}} ${{a[1]}} ${{b[0]-a[0]}} ${{b[1]-a[1]}}`)}}else sv.setAttribute('viewBox',`0 0 ${{WM.W}} ${{WM.H}}`);const og=sv.querySelector('#flows');if(og)og.remove();
const agg={{}};(FL.f||[]).forEach(f=>{{if(!inF(f)||!FL.p[f.from]||!FL.p[f.to]||!(inRG(f.from)||inRG(f.to)))return;const k=f.from+'>'+f.to;(agg[k]=agg[k]||[]).push(f.title)}});
const pt=c=>[(FL.p[c][1]+180)*WM.S,(WM.latmax-FL.p[c][0])*WM.S];const ks=Object.keys(agg);
let fl=document.getElementById('aiflows');if(!fl){{fl=document.createElement('div');fl.id='aiflows';fl.style.margin='0 0 12px';const m=document.getElementById('aiworld');m.parentNode.insertBefore(fl,m)}}
const esc=x=>String(x||'').replace(/[&<>"]/g,c=>({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}})[c]);
const src={{}};(FL.f||[]).forEach(f=>{{(src[f.title]=src[f.title]||new Set()).add(f.from)}});
const att=[...document.querySelectorAll('#ailist .it')].filter(i=>{{const cc=(i.dataset.cc||'').split(',');return i.dataset.t==='attack'&&inE(i)&&(!RG||cc.some(inRG))&&(!CC||cc.includes(CC))}}).map(i=>{{const t=i.querySelector('a.title');return {{t:t.textContent,u:t.href,s:[...(src[t.textContent]||[])],c:(i.dataset.cc||'').split(',').filter(Boolean)}}}});
const top3=m=>Object.entries(m).sort((a,b)=>b[1]-a[1]).slice(0,5).map(([c,n])=>`${{esc(cname(c))}} ${{n}}`).join(' · ');const tg={{}},by={{}};att.forEach(x=>{{x.c.filter(c=>!x.s.includes(c)).forEach(c=>tg[c]=(tg[c]||0)+1);x.s.forEach(c=>by[c]=(by[c]||0)+1)}});const geo=att.length?`<div style="font-size:13px;margin:6px 0"><b>Countries concerned:</b> ${{top3(tg)||'none named'}}<br><b style="color:#f85149">Named as attacker:</b> ${{top3(by)||'no state named'}}</div>`:'';
const oth=[...document.querySelectorAll('#ailist .it')].filter(i=>{{const cc=(i.dataset.cc||'').split(',').filter(Boolean);return cc.length&&i.dataset.t!=='attack'&&inE(i)&&(!RG||cc.some(inRG))&&(!CC||cc.includes(CC))}});
const named=att.filter(x=>x.s.length);const list=named.concat(att.filter(x=>!x.s.length)).slice(0,5);
fl.innerHTML=`<h3 style="margin:0 0 4px;font-size:15px">Who is behind it${{CC?' · '+esc(cname(CC)):''}} · ${{PL()}}</h3>`+(att.length?`<div style="opacity:.75;font-size:13px">${{att.length}} attack stor${{att.length>1?'ies':'y'}} · ${{named.length}} with a state named by the press · ${{att.length-named.length}} with no state named (criminal, insider or unknown: the headline does not say)</div>`+geo+list.map(x=>`<div style="margin:6px 0;font-size:13px">${{x.s.length?`<b style="color:#f85149">From ${{esc(x.s.map(cname).join(', '))}} (state-linked)</b>`:'<b style="opacity:.7">No state named</b>'}} · <a href="${{esc(x.u)}}" target="_blank" rel="noopener">${{esc(x.t)}}</a></div>`).join(''):'<div style="opacity:.75;font-size:13px">No attack story here in this period.'+(oth.length?' The countries are coloured because of these stories:':'')+'</div>'+oth.slice(0,5).map(i=>{{const t=i.querySelector('a.title'),k=i.querySelector('.cat');return `<div style="margin:6px 0;font-size:13px"><b style="opacity:.7">${{esc(k?k.textContent:'Story')}}, not an attack</b> · <a href="${{esc(t.href)}}" target="_blank" rel="noopener">${{esc(t.textContent)}}</a></div>`}}).join(''));
if(!ks.length)return;const vb=sv.viewBox.baseVal,z=vb.width/WM.W,still=matchMedia('(prefers-reduced-motion: reduce)').matches;
const mg=16*z,vis=p=>p[0]>=vb.x+mg&&p[0]<=vb.x+vb.width-mg&&p[1]>=vb.y+mg&&p[1]<=vb.y+vb.height-mg;
const f=v=>v.toFixed(1),done=new Set();
const label=(x,y,t)=>{{if(done.has(t))return '';done.add(t);const an=x<vb.x+vb.width*.15?'start':x>vb.x+vb.width*.85?'end':'middle',yy=y+19*z>vb.y+vb.height-4*z?y-11*z:y+19*z;return `<text x="${{f(x)}}" y="${{f(yy)}}" text-anchor="${{an}}" font-size="${{f(13*z)}}" font-weight="700" fill="#ff7b72" stroke="#0d1117" stroke-width="${{f(3.5*z)}}" stroke-linejoin="round" paint-order="stroke">${{t}}</text>`}};
const g=document.createElementNS('http://www.w3.org/2000/svg','g');g.id='flows';
g.innerHTML=ks.map((k,i)=>{{const [a,b]=k.split('>'),[x1,y1]=pt(a),[x2,y2]=pt(b),dx=x2-x1,dy=y2-y1,d=Math.hypot(dx,dy),cx=(x1+x2)/2-dy*.25,cy=(y1+y2)/2+dx*.25-d*.1,n=agg[k].length;
const at=t=>[(1-t)*(1-t)*x1+2*(1-t)*t*cx+t*t*x2,(1-t)*(1-t)*y1+2*(1-t)*t*cy+t*t*y2];
let run=[],pts=[];for(let j=0;j<=160;j++){{const p=at(j/160);if(vis(p))run.push(p);else{{if(run.length>pts.length)pts=run;run=[]}}}}if(run.length>pts.length)pts=run;
const inA=vis([x1,y1]),inB=vis([x2,y2]);if(inB)pts=pts.filter(p=>Math.hypot(p[0]-x2,p[1]-y2)>6*z);
if(pts.length<3)return '';
const tip=pts[pts.length-1],H=Math.min(19*z,d*.4),HW=H*.6;
let q=pts.length-1;while(q>0&&Math.hypot(tip[0]-pts[q][0],tip[1]-pts[q][1])<H)q--;
const l=Math.hypot(tip[0]-pts[q][0],tip[1]-pts[q][1])||1,ux=(tip[0]-pts[q][0])/l,uy=(tip[1]-pts[q][1])/l;
const sh=pts.slice(0,q+1).concat([[tip[0]-ux*H*.75,tip[1]-uy*H*.75]]),W=(4+Math.min(n,5)*.7)*z,L=[],R=[];
sh.forEach((p,j)=>{{const o=sh[Math.max(j-1,0)],e=sh[Math.min(j+1,sh.length-1)],m=Math.hypot(e[0]-o[0],e[1]-o[1])||1,nx=-(e[1]-o[1])/m,ny=(e[0]-o[0])/m,w=(.5*z+(W-.5*z)*j/(sh.length-1))/2;L.push(f(p[0]+nx*w)+','+f(p[1]+ny*w));R.unshift(f(p[0]-nx*w)+','+f(p[1]-ny*w))}});
const line='M'+pts.map(p=>f(p[0])+','+f(p[1])).join(' L'),bx=tip[0]-ux*H,by=tip[1]-uy*H;
const dot=(x,y)=>`<circle cx="${{f(x)}}" cy="${{f(y)}}" r="${{f(5*z)}}" fill="#f85149" fill-opacity=".25" stroke="#f85149" stroke-width="${{f(1.4*z)}}"/><circle cx="${{f(x)}}" cy="${{f(y)}}" r="${{f(1.8*z)}}" fill="#ffb4ae"/>`;
return `<g><title>${{cname(a)}} → ${{cname(b)}} · ${{n}} attributed report${{n>1?'s':''}}: ${{agg[k].slice(0,3).join(' | ').replace(/</g,'&lt;')}}</title><linearGradient id="ag${{i}}" gradientUnits="userSpaceOnUse" x1="${{f(pts[0][0])}}" y1="${{f(pts[0][1])}}" x2="${{f(tip[0])}}" y2="${{f(tip[1])}}"><stop offset="0" stop-color="#f85149" stop-opacity=".25"/><stop offset="1" stop-color="#ff6a61"/></linearGradient><path d="${{line}}" fill="none" stroke="#f85149" stroke-opacity=".14" stroke-width="${{f(W*2.8)}}" stroke-linecap="round"/><polygon points="${{L.concat(R).join(' ')}}" fill="url(#ag${{i}})"/><path d="M${{f(tip[0])}},${{f(tip[1])}} L${{f(bx-uy*HW)}},${{f(by+ux*HW)}} L${{f(tip[0]-ux*H*.7)}},${{f(tip[1]-uy*H*.7)}} L${{f(bx+uy*HW)}},${{f(by-ux*HW)}} Z" fill="#ff6a61" stroke="#ff6a61" stroke-width="${{f(1.2*z)}}" stroke-linejoin="round"/>${{still?'':`<circle r="${{f(2.4*z)}}" fill="#fff1f0"><animateMotion dur="2.6s" repeatCount="indefinite" path="${{line}}"/></circle>`}}${{inA?dot(x1,y1):''}}${{inB?dot(x2,y2):''}}${{inA?label(x1,y1,cname(a)):label(pts[0][0],pts[0][1],'from '+cname(a))}}${{inB?label(x2,y2,cname(b)):label(tip[0],tip[1],'to '+cname(b))}}</g>`}}).join('');sv.appendChild(g);}}
apply();
document.querySelectorAll('#aitheme button').forEach(b=>b.onclick=()=>{{document.querySelectorAll('#aitheme button').forEach(x=>x.classList.toggle('on',x===b));G=b.dataset.v;NL=7;apply()}});
const segs=()=>{{document.querySelectorAll('#aiseg button').forEach(x=>x.classList.toggle('on',x.dataset.v===T));document.querySelectorAll('#airole button').forEach(x=>{{const o=x.dataset.v===R;x.classList.toggle('on',o);x.setAttribute('aria-pressed',o)}})}};
document.querySelectorAll('#aiseg button').forEach(b=>b.onclick=()=>{{T=b.dataset.v;R='';segs();NL=7;apply()}});
document.querySelectorAll('#airole button').forEach(b=>b.onclick=()=>{{R=R===b.dataset.v?'':b.dataset.v;T='attack';segs();NL=7;apply()}});
const qi=document.getElementById('aiq');qi.oninput=()=>{{Q=qi.value.trim();NL=7;apply()}};
const go=()=>{{document.getElementById('news').scrollIntoView({{behavior:'smooth'}});setTimeout(()=>qi.focus(),400)}};document.getElementById('sbtn').onclick=go;if(location.hash==='#search')setTimeout(go,700);
addEventListener('keydown',e=>{{if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'){{e.preventDefault();go()}}if(e.key==='Escape')wall(false)}});
let wt=null;function wall(on){{document.body.classList.toggle('wall',on);clearInterval(wt);if(!on){{if(document.fullscreenElement)document.exitFullscreen().catch(()=>{{}});return}}
try{{document.documentElement.requestFullscreen()}}catch(e){{}}const v=['#overview','#map','#news','#cves'];let i=0;const g=()=>{{document.querySelector(v[i%v.length]).scrollIntoView({{behavior:'smooth'}});i++}};g();wt=setInterval(g,20000);
setTimeout(()=>location.reload(),1800000)}}
document.getElementById('wallbtn').onclick=()=>wall(!document.body.classList.contains('wall'));
document.addEventListener('fullscreenchange',()=>{{if(!document.fullscreenElement&&document.body.classList.contains('wall'))wall(false)}});
{{const sp=new URLSearchParams(location.search),cv=(sp.get('cve')||'').toUpperCase(),dq=sp.get('q');const E=x=>String(x||'').replace(/[&<>"]/g,c=>({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}})[c]);
const dlg=document.getElementById('gdlg'),body=document.getElementById('gdlg-body');
let QSET=false;const spot=el=>{{if(!el)return;el.hidden=false;el.classList.add('spot');el.scrollIntoView({{block:'center',behavior:'smooth'}});let seen=false,io=null,tm=0;
const down=e=>{{if(!el.contains(e.target))off()}};
const off=()=>{{el.classList.remove('spot');document.removeEventListener('pointerdown',down,true);if(io)io.disconnect();clearTimeout(tm);if(QSET){{QSET=false;qi.value='';Q='';apply()}}if(/[?&](q|cve)=/.test(location.search))history.replaceState(null,'',location.pathname+location.hash)}};
setTimeout(()=>document.addEventListener('pointerdown',down,true),400);
if('IntersectionObserver' in window){{io=new IntersectionObserver(es=>{{if(es[0].isIntersecting)seen=true;else if(seen)off()}});setTimeout(()=>io&&io.observe(el),1200)}}tm=setTimeout(off,60000)}};
const spotAfter=f=>dlg.addEventListener('close',()=>setTimeout(()=>spot(f()),50),{{once:true}});
const fallback=v=>{{const bs=[...document.querySelectorAll('#period button')].sort((a,b)=>+b.dataset.v-+a.dataset.v);if(bs[0])bs[0].click();qi.value=v;Q=v;NL=50;apply();}};
if(cv){{const r=[...document.querySelectorAll('#aicves tbody tr')].find(t=>t.cells[0].textContent.trim().toUpperCase().startsWith(cv));
if(r){{const c=r.cells,prod=c[1].querySelector('b'),desc=c[1].querySelector('.desc');
body.innerHTML=`<h3>${{E(cv)}}</h3><p><b>${{E(prod&&prod.textContent)}}</b></p><p class="desc">${{E(desc&&desc.textContent)}}</p>
<div class="drow"><span>Severity (CVSS)</span><span>${{E(c[2].textContent.trim())}}</span></div><div class="drow"><span>Probability of exploitation · 30 days (EPSS)</span><span>${{E(c[3].textContent.trim())}}</span></div>
<div class="drow"><span>Published</span><span>${{E(c[4].textContent.trim())}}</span></div><div class="drow"><span>Exploited in the wild</span><span>${{r.dataset.x==='1'?'yes · patch first':'not reported'}}</span></div>
<p class="src"><a href="https://nvd.nist.gov/vuln/detail/${{E(cv)}}" target="_blank" rel="noopener">NIST NVD →</a> · <a href="https://github.com/advisories?query=${{E(cv)}}" target="_blank" rel="noopener">GitHub advisory →</a> · <a href="#cves" onclick="document.getElementById('gdlg').close()">All AI CVEs →</a></p>`;
document.getElementById('cves').scrollIntoView();dlg.showModal();spotAfter(()=>r);}}else{{fallback(cv);document.getElementById('cves').scrollIntoView();}}}}
else if(dq){{const n=dq.trim().toLowerCase(),it=[...document.querySelectorAll('#ailist .it')].find(i=>(i.querySelector('.title')||{{}}).textContent.trim().toLowerCase()===n)||[...document.querySelectorAll('#ailist .it')].find(i=>i.textContent.toLowerCase().includes(n));
if(it){{const t=it.querySelector('.title'),cat=it.querySelector('.cat'),sub=it.querySelector('.sub'),cc=(it.dataset.cc||'').split(',').filter(Boolean).map(c=>cname(c)).join(', ');
body.innerHTML=`<h3 style="text-transform:none">${{E(t.textContent)}}</h3><p class="desc">${{E(cat&&cat.textContent)}}${{cc?' · '+E(cc):''}} · ${{E(it.dataset.d)}}</p>
<div class="drow"><span>Reported by</span><span>${{E(sub&&sub.textContent)}}</span></div>
<p class="src"><a href="${{E(t.href)}}" target="_blank" rel="noopener">Read the article →</a> · <a href="#news" onclick="document.getElementById('gdlg').close()">All AI news →</a></p>`;
document.getElementById('news').scrollIntoView();dlg.showModal();spotAfter(()=>{{if(it.hidden){{fallback(t.textContent.trim());QSET=true}}return it}});}}else{{fallback(dq);document.getElementById('news').scrollIntoView();}}}}}}
document.querySelectorAll('.list[data-page]').forEach(l=>{{const its=[...l.querySelectorAll(':scope > .it')],btn=l.nextElementSibling;let n=+l.dataset.page;
const show=()=>{{its.forEach((x,i)=>x.hidden=i>=n);const r=its.length-n;btn.hidden=r<=0;btn.textContent=`Show more · ${{r}} more`}};btn.onclick=()=>{{n+=10;show()}};show()}});
const tt=document.getElementById('totop');addEventListener('scroll',()=>tt.classList.toggle('show',scrollY>900),{{passive:true}});tt.onclick=()=>scrollTo({{top:0,behavior:'smooth'}});
</script><script src="alerts.js?v={VER}"></script><script>showAlerts({alerts_js},{json.dumps(d.get("generated"))})</script><script src="counts.js?v={VER}"></script><script src="xmas.js?v=202612302030" defer></script></body></html>'''
