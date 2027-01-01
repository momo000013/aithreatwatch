"""Corrections vérifiées à la source: ne jamais compter un bilan agrégé comme un incident individuel.

Les cas sont bornés par date et intitulé pour ne pas absorber une nouvelle attaque.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import re

AGGREGATES = (
    (re.compile(r"le bilan des attaques d.agents ia autonomes sur des systèmes suisses double en une semaine", re.I),
     "2026-12-02", "2026-12-05"),
    (re.compile(r"pirates armés d.ia ont percé deux infrastructures vitales", re.I),
     "2026-11-24", "2026-12-01"),
)
# L'OFCS indique plusieurs organisations, sans identification individuelle:
# https://www.bacs.admin.ch/en/26-ki-agenten-1-en
# https://www.swissinfo.ch/eng/best-of-srg-content/ten-reported-cases-ai-hacks-into-swiss-systems/92473254

TRANSA = {
    "title": "Transa hit by a cyberattack, AI assistance suspected",
    "date": "2026-12-18T18:31:07Z",
    "link": "https://www.watson.ch/schweiz/digital/357588854-auch-transa-gehackt-moeglicherweise-sind-kundendaten-abgeflossen",
    "summary": "Transa reported unauthorised access; the retailer suspects AI assistance. This aspect has not been confirmed.",
    "sources": ["Watson"],
    "topic": "attack",
    "status": "suspected",
    "swiss": True,
    "cc": ["CH"],
}
_TRANSA_ALIAS = re.compile(
    r"^mehr cyberangriffe in europa: transa opfer eines ki-gestützten hacks$|"
    r"^auch transa gehackt: möglicherweise sind kundendaten abgeflossen$|"
    r"^transa hit by a cyberattack, ai assistance suspected$", re.I,
)


def day(s: dict) -> str:
    return (s.get("date") or s.get("first") or "")[:10]


def is_aggregate(s: dict) -> bool:
    return any(a <= day(s) <= b and rx.search(s.get("title", "")) for rx, a, b in AGGREGATES)


def is_transa(s: dict) -> bool:
    return "2026-12-18" <= day(s) <= "2026-12-25" and (
        s.get("link") == TRANSA["link"] or bool(_TRANSA_ALIAS.search(s.get("title", "")))
    )


def partition(stories: list[dict]) -> tuple[list[dict], list[dict]]:
    """Exclut de la fusion automatique les deux bilans et les reprises Transa vérifiées."""
    ordinary, aggregates = [], {}
    for s in stories:
        if is_aggregate(s):
            # Deux articles distincts peuvent documenter la vague; ce sont des actualités.
            key = " ".join(s["title"].lower().split())
            aggregates.setdefault(key, dict(s, topic="research"))
        elif not is_transa(s):
            ordinary.append(s)
    return ordinary, list(aggregates.values())


def restore(stories: list[dict], aggregates: list[dict], now: dt.datetime) -> list[dict]:
    """Cas vérifié dans la presse, daté de son premier signalement par cette source.
    Il reste disponible même si le RSS de la presse ne renvoie plus son article.
    Ne jamais transformer le registre historique complet en attaques récentes.
    """
    result = stories + aggregates
    date = dt.datetime.fromisoformat(TRANSA["date"].replace("Z", "+00:00"))
    if dt.timedelta(0) <= now - date <= dt.timedelta(days=365):
        result.append(dict(TRANSA, sources=list(TRANSA["sources"]), cc=["CH"]))
    return sorted(result, key=lambda s: s["date"], reverse=True)


# Identifiants de liens déjà publiés, bornés aux reprises relues. Une nouvelle
# attaque contre la même société ne doit jamais rejoindre ce groupe par son nom.
REPLAYS = {
    "CN-payments-2026-12-24": "c159957b8c1a 8bdc3371e774 480bf9de7401 6b0afebc3824 c66b6049b847 361718bc06e2 4a47b73d6f93 333bc70b0325 ab67b7d88547 d68fd5a9ebcd b2a71958c951 35d9245e9bab bb8b60420875 a2279866bd24 10455019c619 b8b9c80fb9ed ad83abfd6e4c",
    "Mistral-Vibe-2026-12": "94ed44e4251f de16727eaa0c 526ffc9a6e30 1949301cdc34 2c5f45bc9ccb 2e5774cab0b7 4fff9688fe47",
    "HelloFresh-2026-12": "986a238c85d8 91bb6b46275d 5c1e523bf33a b3c2868b3ae7 39e6b13e831d c86dace109d9",
    "DoorDash-2026-12": "851f2a51365a 1b16cbe67d9c",
    # relecture complète du registre, 28.12.2026 (titres lus un par un)
    "KR-customs-2026-12": "2ffd733e718d 88730ec671a2 936a57463aaa 22fc81d517f4 c5c170f118fb",
    "Orlando-Health-2026-12": "761015ced627 78e9b1b17bbf 418916524b82",
    "NHG-Health-2026-12": "f30157b65aa1 07dabb282db7 525b4e3d7ac1",
    "Interbank-Peru-2026-12": "4d33b6250edc f0ffc8a5101e fdd0289b5480 4486c9f54211 f92ad24ab348",
    "Munilla-2026-12": "da646a43363d a18fed390728",
    "Robert-Plant-2026-12": "2ca5d5018f4c e99b51ab1061",
    "Fortra-2026-12": "ab56685a011a a4df3bd024a8",
    "Shadow-2026-12": "b53c3aa22164 33c8cc4b96fd",
    "PyMilvus-2026-12": "13db095dc61a 7633dadf49bd",
    # audit Codex 31.12.2026 : même article Transa, redaté du 31.12 par son éditeur
    "Transa-2026-12": "957079de27c4 6d993fa65b0d",
    "Microsoft-30-dollars-2026-12": "1e1f76f48981 47bdeb089b2c",
    "Fireworks-2026-11": "12795b72f4ca 71346ba6c39b",
    "Gym-Australia-2026-08": "b0d6872540f4 73faf98996a1",
    "Mistral-2026-05": "a1f1d33a5584 f7e962e05ad1",
    # audit externe du 29.12.2026 (titres relus un par un)
    "RU-recruitment-2026-12": "7e13b21ea497 939fd99e0e9a af6ea0936221 22e88a50ef4c",
    # audit externe du 30.12.2026, sources lues : même paquet 0.18.1, même enquête du WSJ (FaceStealer), même université (Carnegie Mellon)
    "Zotero-MCP-2026-12": "8efd85fa754c 48e0906f83b3",
    "FaceStealer-2026-12": "bd3b704304e8 d1811f4eb632 c8abf4ba9387",
    "Carnegie-Mellon-2026-12": "d4fcbe10478a a1e374bcc9b5 74e17d91ba0e",
    # audit externe du 31.12.2026, sources lues : descente du 22.12 à Angeles City (22 personnes libérées, six Taïwanais arrêtés), https://globalnation.inquirer.net/353598/nbi-busts-ai-deepfake-scam-hub-in-pampanga-6-taiwanese-nabbed
    "Pampanga-scam-hub-2026-12": "cdaf7d285f56 b28f7609ab26 3218d7916b67 1a1147ad88d5",
    # SIM swapping, 600 millions de pesos, la PME de Quilmes est l'une des victimes : https://datajudicial.com.ar/2026/12/23/megaestafa-millonaria-con-ia-una-pyme-de-quilmes-entre-las-victimas-de-un-golpe-de-mas-de-600-millones-de-pesos/
    "Argentina-SIM-swapping-2026-12": "df10dc0e946d d54bf9ea4a08 2403d061d9e4 c002359fe010",
    # Vimm's Lair est l'un des cinq sites : https://thehackernews.com/2026/12/attacker-uses-ai-to-hijack-five-gaming.html
    "Five-download-sites-2026-12": "f53af1ab990d 68bf267fb777",
    "Dataiku-2026-12": "aa498070825e 7865d578951a",
    "Allstate-2026-12": "2a9bc1f95206 2d6c82d11ca8",
    "Interac-2026-12": "b68d65703cf1 c9c26b8016ba",
    # 224 plages d'adresses ouzbèkes, 16 heures, 37 systèmes : https://www.group-ib.com/blog/caravancrawler-ai-agents-uzbekistan
    "CaravanCrawler-2026-12": "39f9b9584a4b 6a0dbd9b0691 4a0701dc7ba4 74686739578c ea7d1b650576",
    "Ivanti-2026-12": "790ff479f889 d2d7c74dd0a0",
    # agents d'OpenAI contre Hugging Face (11-13.07.2026) : https://en.wikipedia.org/wiki/OpenAI_rogue_agent_breach_of_Hugging_Face
    "OpenAI-HuggingFace-2026-07": "0dacd0de3273 844f34ab5ffe f94683f966a5 7cad8a4c8c09 8122fc4d4a96 c4b96f8b0c82 a792198585d8 e6a3d06ff593 e47f8ef072e7 9a7e2a22c86f bf4105216fe3 61652a088ae4 77d7bfcd5e7d 6b5aca1deebd 5e55ad0fd66a f872dfc9652a e019b6b13cd0",
}

# Article qui nomme la victime : son titre et son lien représentent l'affaire, même quand une reprise plus récente arrive (30.12.2026).
LEAD = {
    "Transa-2026-12": {k: TRANSA[k] for k in ("title", "link", "summary", "status")},
    "Carnegie-Mellon-2026-12": {
        "title": "Carnegie Mellon University dealing with suspected AI-powered cyberattack, email shows",
        "link": "https://news.google.com/rss/articles/CBMi3AFBVV95cUxQVHE3ZXFJSE84WXN5VzFyWnNZU0pCcllYN0E2V3VXWldJX2JMQkJZbHNJempSUzRHVEZGTlo2RTJpQ1dLVldsWEdyOUY3TDBhZWszODJfVHNuU01BV0t5RlgwTzlCcWxWTFFWN25MekdETGw4U3pxaXd2RGJxMEhyWjI5TjJXNzFJOExnVk9WSllELVZ3SmxrNnZ1eFdfR2NGdVJoU01vUzNsdlo2WUZwVUZ0TXk5ZTMyOG5pT2duZWdqNmo2SnFCR2pzX0YxRWVjMkFZXzRVSTRJWFZl0gHwAUFVX3lxTE02NVh4SDBjOGp0eG1acVNxWkZSUkx2STdZTWU3MXc5Z2VuY0FJck4wdDBONGlWdEY3bWd5SkFHV0IzM3lIcHFiWDBwUVU5c2lSbEtLRHRjOXMwaXdrdV9fdGctMHZ2WDNITWc5Q080TDhEYnRWd0dQVEVfeFlqdzIxX3ZXYUcyLXBQQVZwQ25ZUWQ5dG9vQUVBTE1zMmhKa3RyMTNCbjJXQWIyQVN0RGhEV3psMlp0N09rX29BemtvTFRvQlZMUlZvSWlMY0NWdjBmanJ1XzEtbXVzeWg4M0tib0lNelAzQ3p6YWdjYzVRRA?oc=5",
    },
}

# Liens relus un par un : ni attaque ni fraude informatique (films, publicité, conseil, procès, triche à un examen).
NOT_ATTACK = frozenset("780246697a9c 85db6c435e90 736f707eb9cd fa3e3b91dc2e 3d82a1513644 2e0ba09cdc83 e1d369e6ec21 "
                       # audit externe 29.12.2026 : cas annoncés par l'OFCS (28.12, 24.11 et ses reprises), arnaques (28.07), interview (25.12)
                       "af6d13fed43e 85dfba1d46d1 169ac2ba4e44 76e19ac6543e 96f5521eef05 9e4f771886e4 "
                       # audit Codex 31.12.2026 : statistique Cloudflare (+3 000 %), pas un incident
                       "85e98ed53539 "
                       # audit externe 31.12.2026 : triche à un examen (trois), vente de serveurs (Megaspeed), fraude scientifique, sondage de la RBI, interview sur la DGT
                       "188499777df7 b3a0bb1782f8 cd3468e86690 27db85ff09d5 1d5a7c26b866 760e8a5b4aa8 dd70c6617c32 "
                       # 01.01.2027 : données envoyées par erreur par Anthropic à son prestataire Sift (Golem « Malware », page officielle) : ni piratage ni maliciel
                       "3b0d5e7e484c 339c32c64d93".split())


def link_id(link: str) -> str:
    return hashlib.sha1(link.encode()).hexdigest()[:12]


# Avis officiels relus à la main (page de l'entreprise concernée) : leur propre ligne dans les actualités, jamais réunis à une attaque.
NOTICES = frozenset({"339c32c64d93"})


def take_notices(stories: list[dict]) -> tuple[list[dict], list[dict]]:
    """Sépare les avis officiels (à remettre après les réunions) et sort des attaques les liens de NOT_ATTACK avant toute réunion."""
    rest, notices = [], []
    for s in stories:
        k = link_id(s["link"])
        if k in NOT_ATTACK and s.get("topic") == "attack":
            s = dict(s, topic="research")
        (notices if k in NOTICES else rest).append(s)
    return rest, notices


def merge_replays(stories: list[dict]) -> list[dict]:
    """Même affaire relue à la main : une seule ligne aussi dans le flux et le tableau de bord."""
    group_of = {k: g for g, keys in REPLAYS.items() for k in keys.split()}
    lead, out = {}, []
    for s in stories:
        k = link_id(s["link"])
        if k in NOT_ATTACK and s.get("topic") == "attack":
            s = dict(s, topic="research")
        g = group_of.get(k) if s.get("topic") == "attack" else None
        if g and g in lead:
            keep = lead[g]
            remember_merge(keep, s)
            keep["sources"] = list(dict.fromkeys(keep["sources"] + s["sources"]))[:4]
            keep["cc"] = sorted(set(keep.get("cc") or []) | set(s.get("cc") or []))
            keep["swiss"] = keep.get("swiss", False) or s.get("swiss", False)
            continue
        if g:
            if g in LEAD and s["link"] != LEAD[g]["link"]:
                s = dict(s, **LEAD[g], _arts=arts_of(s), _aliases=sorted({*s.get("_aliases", []), s["link"]}))
            lead[g] = s
        out.append(s)
    return out


def arts_of(s: dict) -> list:
    """Articles d'une histoire [date, titre, lien, source, langue] ; seule, elle n'en a qu'un : le sien."""
    return s.get("_arts") or [[s.get("date", ""), s.get("title", ""), s["link"], (s.get("sources") or [""])[0], s.get("lang") or ""]]


def remember_merge(lead, other):
    """Transmettre les liens absorbés au registre, et les articles à la page du pays (country.html)."""
    lead["_n"] = lead.get("_n", 1) + other.get("_n", 1)
    lead["_arts"] = arts_of(lead) + arts_of(other)
    if lead.get("topic") == other.get("topic") == "attack":
        lead["_aliases"] = sorted(set(lead.get("_aliases", [])) |
                                  set(other.get("_aliases", [])) | {other["link"]})
        lead["date"] = min(lead["date"], other["date"])


def reconcile(reg, current, aliases):
    """Conserver une ligne par affaire avec première date et provenance des reprises."""
    groups = [set(keys.split()) for keys in REPLAYS.values()]
    for key, row in reg.items():
        # Une séparation décidée par la collecte doit rester possible.
        members = (set(row.get("aliases", [])) | set(aliases.get(key, []))) - (current if key in current else set())
        if members:
            groups.append(members | {key})
    while groups:
        group = groups.pop()
        while True:
            index = next((i for i, ids in enumerate(groups) if ids & group), None)
            if index is None:
                break
            group.update(groups.pop(index))
        found = sorted(group & reg.keys(), key=lambda k: (k not in current, reg[k]["first"], k))
        if not found:
            continue
        key = found[0]
        lead = reg[key]
        lead["first"] = min(reg[k]["first"] for k in found)
        lead["aliases"] = sorted(group - {key})
        for k in found[1:]:
            del reg[k]
