"""Registre des accidents d'agents IA et de MCP : une action non voulue par l'utilisateur, sans attaquant. Liste relue à la main
(data/agent_incidents.json), textes écrits par nous d'après les sources citées. Compteur à part : jamais ajouté aux attaques."""
from __future__ import annotations

import html
import json
import re
from collections import Counter
from pathlib import Path

esc = lambda s: html.escape(str(s or ""), quote=True)  # noqa: E731
KIND = {"deletion": "Data deleted", "outage": "Service interrupted", "exposure": "Data exposed", "access": "Access without permission"}
SEV = {"high": ("High", "a live service or the data of another organisation was hit"), "medium": ("Medium", "one person or one project lost data"), "low": ("Low", "exposure found, no misuse known")}
STATUS = {"confirmed": "Confirmed by the maker or the organisation hit", "reported": "Reported by the person hit", "disputed": "Cause disputed by the maker"}
AUTO = {"alone": "Acted without asking", "approved": "A person had approved or launched the command", "advice": "A person followed its advice", "none": "Software flaw, no agent decision"}
FIELDS = ("date", "title", "tool", "maker", "kind", "severity", "status", "autonomy", "what", "result", "lesson", "sources")


def load(root: Path) -> list:
    """Toute la liste ou une erreur : une fiche incomplète ne passe jamais en ligne."""
    L = json.loads((root / "data" / "agent_incidents.json").read_text(encoding="utf-8"))["incidents"]
    for x in L:
        bad = [f for f in FIELDS if not x.get(f)] + [f for f, t in (("kind", KIND), ("severity", SEV), ("status", STATUS), ("autonomy", AUTO)) if x.get(f) not in t]
        if bad or not re.fullmatch(r"20\d\d-\d\d(-\d\d)?", x["date"]) or not all(re.match(r"https://", s["url"]) and s.get("name") for s in x["sources"]):
            raise ValueError(f"agent incident {x.get('title')!r}: {bad or 'date or source'}")
    return sorted(L, key=lambda x: x["date"], reverse=True)


def day(d: str) -> str:
    return ".".join(reversed(d.split("-")))


def section(L: list) -> str:
    tools, kinds = Counter(x["tool"] for x in L), Counter(x["kind"] for x in L)
    stat = ", ".join(f"{esc(KIND[k]).lower()} {n}" for k, n in kinds.most_common())
    top = ", ".join(f"{esc(t)} {n}" for t, n in tools.most_common() if n > 1)
    rows = "".join(
        f'<tr><td>{day(x["date"])}</td><td><b>{esc(x["title"])}</b><br><span class="m">{esc(x["tool"])} · {esc(x["maker"])}{" · model: " + esc(x["model"]) if x.get("model") else ""}</span>'
        f'<p>{esc(x["what"])}</p><p><b>Result.</b> {esc(x["result"])}</p><p><b>To prevent it.</b> {esc(x["lesson"])}</p>'
        f'<p class="m">Sources: {" · ".join(f"""<a href="{esc(s["url"])}" target="_blank" rel="noopener">{esc(s["name"])}</a>""" for s in x["sources"])}</p></td>'
        f'<td>{esc(KIND[x["kind"]])}<br><span class="m">Severity: {SEV[x["severity"]][0]}</span></td><td class="m">{esc(AUTO[x["autonomy"]])}<br><br>{esc(STATUS[x["status"]])}</td></tr>' for x in L)
    rule = "; ".join(f"{a.lower()}: {b}" for a, b in SEV.values())
    return (f'<div id="acc" hidden><p class="sub">An AI agent, or the MCP software that links it to tools, did something nobody wanted. <b>There is no attacker here</b>, so these {len(L)} incidents are never added to the attacks. '
            f'A short, reviewed list, not a count of everything that happens: most accidents are never made public. By type: {stat}. By tool, when named more than once: {top or "none"}. A tool that is used more is also reported more.</p>'
            f'<table id="acct"><tr><th>Date</th><th>What happened</th><th>Type</th><th>Autonomy and status</th></tr>{rows}</table><p class="m">Severity is our own rule. {rule[0].upper() + rule[1:]}. '
            'Summaries by AI Threat Watch from the sources named. <a href="mailto:contact@aithreatwatch.net?subject=Agent%20incident">Report a case or an error</a></p></div>')


CSS = ("#acct td p{margin:7px 0 0}#acct td:nth-child(2){overflow-wrap:anywhere}#acct td:nth-child(3){min-width:120px}#acct td:nth-child(4){min-width:150px}"
       "@media(max-width:640px){#acct,#acct tbody,#acct tr,#acct td{display:block}#acct th{display:none}#acct td{border:0;padding:2px 0}#acct tr{padding:12px 0;border-bottom:1px solid #18202b}}")
