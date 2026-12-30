"""Chiffres des cas documentés : outils d'IA et fabricants nommés, secteurs des victimes. Lus dans le texte de l'auteur, rien n'est déduit.
Un cas peut nommer plusieurs outils ; un cas sans mot reconnu compte comme « not named »."""
from __future__ import annotations

import html
import re
from collections import Counter
from urllib.parse import quote

import reality_ai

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


def tags(x: dict) -> list:
    """Étiquettes d'un cas : t outil, m fabricant, s secteur, a pays de l'attaquant. Le registre filtre dessus, donc un chiffre ouvre exactement sa liste."""
    t, s = tools(x), sectors(x)
    return ([f"t:{k}" for k in t] or ["t:-"]) + sorted({f"m:{MAKER[k]}" for k in t if MAKER[k]}) + ([f"s:{k}" for k in s] or ["s:-"]) + [f"a:{c}" for c in x.get("attacker_countries") or []] + reality_ai.tags(x)


def labels(L: list, name=str) -> dict:
    """Nom affiché de chaque étiquette présente."""
    n = {"t:-": "No tool named", "s:-": "Sector not stated", **{f"t:{k}": v for k, v in TNAME.items()}, **{f"s:{k}": v for k, v in SNAME.items()}, **{f"r:{k}": v for k, v in reality_ai.NAMES.items()}}
    return {g: n.get(g) or (f"Attacker linked to {name(g[2:])}" if g[0] == "a" else g[2:]) for g in sorted({g for x in L for g in tags(x)})}


def section(L: list, name=str) -> str:
    """Tableaux repliés au-dessus de la liste des cas documentés. Chaque nombre est un lien vers les cas comptés."""
    G = Counter(g for x in L for g in tags(x))
    Y, M = Counter(x["date"][:4] for x in L), Counter(x["date"][:7] for x in L)
    V = Counter(c for x in L for c in set(x.get("victim_countries") or []))
    lab, n = labels(L, name), max(1, len(L))
    last = max(Y, default="")
    mname = lambda m: ("January February March April May June July August September October November December".split()[int(m[5:]) - 1] + " " + m[:4])  # noqa: E731
    line = lambda text, key, c: f'<tr><td>{esc(text)}</td><td><a href="#cases&amp;{esc(key)}">{c:,}</a></td><td>{100 * c / n:.1f} %</td></tr>'  # noqa: E731
    tab = lambda head, rows: f'<table class="st"><tr><th>{head}</th><th>Cases</th><th>Share</th></tr>' + "".join(line(*r) for r in rows) + "</table>"  # noqa: E731
    kind = lambda p: [(lab[g], f"g={quote(g)}", c) for g, c in G.most_common() if g[:2] == p and g[2:] != "-"] + ([(lab[p + "-"], f"g={p}-", G[p + "-"])] if G[p + "-"] else [])  # noqa: E731
    return (f'<details class="stat"><summary><b>Figures: months, countries, AI tools, makers and sectors</b></summary><p class="m">Counted in the {len(L):,} documented cases, from the names and words written in each case. Select a number to open exactly these cases. '
            "One case can name several countries, tools or sectors, so the lines do not add up to 100 %. A tool that is used more, or whose maker publishes more reports, is also named more: this is not a ranking of safety.</p>"
            f'<h2>By year</h2><p class="m">Date of the first report. The author follows recent months more closely: a rise is not only a rise in attacks.</p>{tab("Year", [(y, "g=d:" + y, Y[y]) for y in sorted(Y, reverse=True)])}'
            f'<h2>By month, {esc(last)}</h2>{tab("Month", [(mname(m), "fm=" + m, M[m]) for m in sorted(M, reverse=True) if m[:4] == last])}'
            f'<h2>Victims in</h2>{tab("Country", [(name(c), "fc=" + c, k) for c, k in V.most_common(20)])}<p class="m">The 20 countries named most often. The others are in the country list below.</p>'
            f'<h2>Attackers linked to</h2><p class="m">As stated or suspected in the sources of each case. Most cases name no country.</p>{tab("Country", [(name(g[2:]), "g=" + g, c) for g, c in G.most_common() if g[0] == "a"])}'
            f'<h2>AI tools named</h2>{tab("Tool", kind("t:"))}<h2>Makers</h2>{tab("Maker", kind("m:"))}<h2>Sectors named</h2>{tab("Sector", kind("s:"))}</details>')


CSS = ".stat{margin:0 0 16px;border:1px solid #2a3340;border-radius:10px;padding:10px 14px}.stat summary{cursor:pointer}.stat h2{font-size:17px;margin:18px 0 6px}.st td:nth-child(n+2),.st th:nth-child(n+2){text-align:right;white-space:nowrap}.st td:first-child{white-space:normal}"
