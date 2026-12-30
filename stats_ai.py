"""Chiffres des cas documentés : outils d'IA et fabricants nommés, secteurs des victimes. Lus dans le texte de l'auteur, rien n'est déduit.
Un cas peut nommer plusieurs outils ; un cas sans mot reconnu compte comme « not named »."""
from __future__ import annotations

import html
import re
from collections import Counter

esc = lambda s: html.escape(str(s or ""), quote=True)  # noqa: E731
# clé, nom affiché, fabricant, mots reconnus
TOOLS = (("claudecode", "Claude Code", "Anthropic", r"\bClaude Code\b"), ("claude", "Claude (other or not stated)", "Anthropic", r"\bClaude\b(?! Code)|\bAnthropic['’]s (?:model|chatbot|AI)"),
         ("chatgpt", "ChatGPT and GPT models", "OpenAI", r"\bChatGPT\b|\bGPT-?[345o]\w*|\bOpenAI['’]s (?:model|chatbot|AI)"), ("codex", "Codex", "OpenAI", r"\bCodex\b"), ("sora", "Sora", "OpenAI", r"\bSora\b"),
         ("gemini", "Gemini", "Google", r"\bGemini\b"), ("copilot", "Copilot", "Microsoft and GitHub", r"\bCopilot\b"), ("grok", "Grok", "xAI", r"\bGrok\b"),
         ("deepseek", "DeepSeek", "DeepSeek", r"\bDeep[Ss]eek\b"), ("qwen", "Qwen", "Alibaba", r"\bQwen\w*"), ("kimi", "Kimi", "Moonshot AI", r"\bKimi\b"), ("llama", "Llama", "Meta", r"\bLl?a[Mm][Aa]\b(?!\.cpp)|\bLLaMA\b"),
         ("mistral", "Mistral", "Mistral AI", r"\bMistral\b"), ("cursor", "Cursor", "Anysphere", r"\bCursor\b"), ("opencode", "OpenCode", "", r"\bOpenCode\b"), ("openclaw", "OpenClaw", "", r"\bOpenClaw\b"),
         ("hexstrike", "HexStrike AI", "", r"\bHex[Ss]trike\b"), ("eleven", "ElevenLabs", "ElevenLabs", r"\bElevenLabs\b"),
         ("artex", "ARTEX", "", r"\bARTEX\b"), ("cairn", "Cairn", "", r"\bCairn\b"), ("cyberstrike", "CyberStrikeAI", "", r"\bCyberStrike ?AI\b"), ("pentestgpt", "PentestGPT", "", r"\bPentestGPT\b"),
         ("crime", "Criminal chatbots (WormGPT, FraudGPT…)", "", r"\b(?:Worm|Fraud|Ghost|Dark|Evil|Xanthorox)\s?GPT\b|\bXanthorox\b"))
TRX = [(k, re.compile(rx)) for k, _, _, rx in TOOLS]
TNAME = {k: n for k, n, _, _ in TOOLS}
MAKER = {k: m for k, _, m, _ in TOOLS}
SECTORS = (("public", "Public administration", r"government|ministr(?:y|ies)|municipal|\bcity of\b|\bcounty\b|public administration|state agenc|federal agenc|\bcouncil\b|parliament|embass|electoral|tax (?:authority|agency)|social security"),
           ("finance", "Finance and insurance", r"\bbanks?\b|\bbanking (?:customers|group|sector)|insur(?:er|ance)|\bfintech|credit union|stock exchange|payment (?:processor|provider|firm)|financial (?:institution|services|firm)"),
           ("crypto", "Crypto", r"crypto(?:currency)?\b|\bDeFi\b|bitcoin|ethereum|\bwallets?\b|blockchain"),
           ("tech", "Software and technology", r"software (?:company|maker|vendor|developer|firm|supply)|developers?\b|open-source project|\bnpm\b|PyPI|GitHub|cloud provider|tech(?:nology)? (?:company|firm|giant)|start-?up|hosting"),
           ("health", "Health", r"hospitals?\b|\bclinics?\b|health ?care|health (?:system|service|department|insur)|pharma|medical (?:center|centre|practice|device)"),
           ("telecom", "Telecom", r"telecom|mobile operator|internet provider"), ("energy", "Energy and water", r"\benergy (?:company|firm|sector|supplier)|power (?:grid|plant|company|utility)|utilit(?:y|ies)\b|\bwater (?:utility|system|supply)|\boil and gas\b"),
           ("education", "Education", r"universit(?:y|ies)|\bschools?\b|\bcollege\b"), ("retail", "Retail and consumer", r"retailer|\bsupermarket|online (?:shop|store)|e-commerce|restaurant|hotel"),
           ("industry", "Industry and transport", r"manufactur|automak|carmaker|aerospace|airline|airport|railway|shipping|logistics"), ("media", "Media", r"\bnewspaper|broadcaster|news (?:agency|outlet|site)|journalists?\b"))
SRX = [(k, re.compile(rx, re.I)) for k, _, rx in SECTORS]
SNAME = {k: n for k, n, _ in SECTORS}


def tools(x: dict) -> list:
    t = f'{x["title"]} {x.get("summary") or ""}'
    return [k for k, rx in TRX if rx.search(t)]


def sectors(x: dict) -> list:
    """Titre et première phrase : la suite du résumé cite souvent d'autres secteurs."""
    # « according to… », « police say » : la source de l'information, pas la victime
    first = re.split(r"(?<=[a-z0-9)”’])[.!?] (?=[A-Z])", x.get("summary") or "", maxsplit=1)[0]
    first = re.sub(r",? (?:according to|as reported by|reports?|reported|says?|said|writes?|wrote)\b.*", "", first)
    return [k for k, rx in SRX if rx.search(x["title"] if k in ("media", "public") else f'{x["title"]} {first}')]


def section(L: list) -> str:
    """Trois tableaux repliés au-dessus de la liste des cas documentés."""
    T, F, Z, none_t, none_s = Counter(), Counter(), Counter(), 0, 0
    for x in L:
        t, s = tools(x), sectors(x)
        T.update(t)
        F.update({MAKER[k] for k in t if MAKER[k]})
        Z.update(s)
        none_t += not t
        none_s += not s
    n = max(1, len(L))
    tab = lambda head, rows: (f'<table class="st"><tr><th>{head}</th><th>Cases</th><th>Share</th></tr>'  # noqa: E731
                              + "".join(f"<tr><td>{esc(a)}</td><td>{b}</td><td>{100 * b / n:.1f} %</td></tr>" for a, b in rows) + "</table>")
    return (f'<details class="stat"><summary><b>Figures: AI tools, makers and sectors</b></summary><p class="m">Counted in the {len(L):,} documented cases, from the names and words written in each case. '
            "One case can name several tools or sectors, so the lines do not add up to 100 %. A tool that is used more, or whose maker publishes more reports, is also named more: this is not a ranking of safety.</p>"
            f'<h2>AI tools named</h2>{tab("Tool", [(TNAME[k], c) for k, c in T.most_common()] + [("No tool named", none_t)])}'
            f'<h2>Makers</h2>{tab("Maker", F.most_common())}<h2>Sectors named</h2>{tab("Sector", [(SNAME[k], c) for k, c in Z.most_common()] + [("Not stated", none_s)])}</details>')


CSS = ".stat{margin:0 0 16px;border:1px solid #2a3340;border-radius:10px;padding:10px 14px}.stat summary{cursor:pointer}.stat h2{font-size:17px;margin:18px 0 6px}.st td:nth-child(n+2),.st th:nth-child(n+2){text-align:right;white-space:nowrap}.st td:first-child{white-space:normal}"
