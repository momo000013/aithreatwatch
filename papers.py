"""Rubrique « AI security research » : prépublications arXiv (catégorie cs.CR) sur la sécurité de l'IA.

Rubrique à part : ces articles n'entrent jamais dans les actualités, les compteurs, la carte ou la newsletter, car une
prépublication n'est pas relue par des pairs. Titres et résumés arXiv : métadonnées sous CC0 ; seul le titre est affiché,
avec le lien vers la page arXiv. Un seul appel par passage (flux RSS officiel, mis à jour du lundi au vendredi).
Le flux est vide certains jours : les articles des 14 derniers jours sont relus dans papers.json, publié avec le site.
"""
from __future__ import annotations

import calendar
import datetime as dt
import html
import re

import feedparser

FEED = "https://rss.arxiv.org/rss/cs.CR"
LIVE = "https://aithreatwatch.net/papers.json"
KEEP_DAYS, SHOW = 14, 5

# le TITRE doit parler d'IA et de sécurité offensive ou défensive
AI = re.compile(r"\b(LLMs?|VLMs?|MLLMs?|(large |vision[- ])?language models?|agentic|(AI|LLM|coding|web|autonomous|multi)[- ]agents?|agents?|"
                r"prompts?|jailbreak\w*|MCP|model context protocol|RAG|retrieval[- ]augmented|deepfakes?|voice clon\w*|"
                r"generative AI|GenAI|foundation models?|diffusion models?|chatbots?|AI (assistants?|models?|systems?|coding))\b", re.I)
SEC = re.compile(r"(attack|inject|jailbreak|poison|backdoor|hijack|exfiltrat|leak|extraction|adversar|malicious|exploit|vulnerab|"
                 r"\bsecur|threat|deepfake|\bsteal|red[- ]?team|guardrail|voice clon)", re.I)
# « agent » ou « prompt » seuls ne suffisent pas : il faut aussi un mot d'IA dans le titre ou au début du résumé
STRONG = re.compile(r"\b(LLMs?|VLMs?|MLLMs?|language models?|agentic|AI|GenAI|MCP|model context protocol|jailbreak\w*|"
                    r"prompt injection|deepfakes?|retrieval[- ]augmented|diffusion models?|foundation models?)\b", re.I)


# à date égale, les attaques directes contre des modèles ou des agents passent en premier
DIRECT = re.compile(r"(prompt injection|jailbreak|backdoor|poison|hijack|adversar|red[- ]?team|exfiltrat|deepfake|\battacks?\b)", re.I)


def relevant(title: str, abstract: str = "") -> bool:
    return bool(AI.search(title) and SEC.search(title) and STRONG.search(f"{title} {abstract[:500]}"))


def parse(content: bytes, now: dt.datetime) -> tuple[list[dict], int]:
    f = feedparser.parse(content)
    rows = []
    for e in f.entries:
        if str(e.get("arxiv_announce_type", "new")).startswith("replace"):   # nouvelle version d'un ancien article
            continue
        title = re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>|\$", "", e.get("title", "")))).strip()
        abstract = re.sub(r"^.*?Abstract:\s*", "", re.sub(r"<[^>]+>", " ", e.get("summary", "")), flags=re.S)
        m = re.search(r"arxiv\.org/abs/(\d{4}\.\d{4,5})", e.get("link", ""))
        if not m or not relevant(title, abstract):
            continue
        tp = e.get("published_parsed")
        when = dt.datetime.fromtimestamp(calendar.timegm(tp), dt.timezone.utc) if tp else now
        rows.append({"id": m.group(1), "title": title, "link": f"https://arxiv.org/abs/{m.group(1)}", "date": when.strftime("%Y-%m-%d")})
    return rows, len(f.entries)


def merge(new: list[dict], old: list[dict], now: dt.datetime) -> list[dict]:
    lim = (now - dt.timedelta(days=KEEP_DAYS)).strftime("%Y-%m-%d")
    seen, out = set(), []
    for p in new + old:
        if not re.fullmatch(r"\d{4}\.\d{4,5}", str(p.get("id", ""))) or p["id"] in seen or str(p.get("date", "")) < lim:
            continue
        seen.add(p["id"])
        out.append({"id": p["id"], "title": str(p["title"]), "link": f"https://arxiv.org/abs/{p['id']}", "date": str(p["date"])[:10]})
    return sorted(out, key=lambda p: (p["date"], bool(DIRECT.search(p["title"])), p["id"]), reverse=True)[:60]


def collect(http, robots_allowed, now: dt.datetime) -> tuple[list[dict], dict]:
    """Retourne (articles, ligne pour la liste des sources). Une panne d'arXiv ne vide jamais la rubrique."""
    old: list = []
    try:
        r = http.get(LIVE, timeout=20)
        old = r.json() if r.status_code == 200 else []
    except Exception:  # noqa: BLE001
        pass
    src = {"name": "arXiv · AI security preprints", "ok": False}
    new: list = []
    if not robots_allowed(FEED):
        src |= {"robots_blocked": True}
    else:
        try:
            r = http.get(FEED, timeout=60)
            r.raise_for_status()
            new, n = parse(r.content, now)
            src |= {"ok": True, "items": len(new)}
            print(f"source OK : arXiv cs.CR · {n} entrées, {len(new)} gardées")
        except Exception as e:  # noqa: BLE001
            src |= {"error": str(e)[:120]}
            print(f"source KO : arXiv · {str(e)[:80]}")
    return merge(new, old if isinstance(old, list) else [], now), src
