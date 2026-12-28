"""Corrections vérifiées à la source: ne jamais compter un bilan agrégé comme un incident individuel.

Les cas sont bornés par date et intitulé pour ne pas absorber une nouvelle attaque.
"""
from __future__ import annotations

import datetime as dt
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
    "CN-payments-2026-12-24": "c159957b8c1a 8bdc3371e774 480bf9de7401 6b0afebc3824 c66b6049b847 361718bc06e2 4a47b73d6f93 ab67b7d88547 d68fd5a9ebcd b2a71958c951 35d9245e9bab bb8b60420875 a2279866bd24 10455019c619 b8b9c80fb9ed ad83abfd6e4c",
    "Mistral-Vibe-2026-12": "94ed44e4251f de16727eaa0c 526ffc9a6e30 1949301cdc34 2c5f45bc9ccb 2e5774cab0b7 4fff9688fe47",
    "HelloFresh-2026-12": "986a238c85d8 91bb6b46275d 5c1e523bf33a b3c2868b3ae7 39e6b13e831d c86dace109d9",
    "DoorDash-2026-12": "851f2a51365a 1b16cbe67d9c",
}


def remember_merge(lead, other):
    """Transmettre les liens absorbés au registre, sans publier les liens dans le flux."""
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
