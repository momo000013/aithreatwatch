"""Alertes d'AI Threat Watch, 7 jours glissants, sur le modèle d'ExploitWatch (collector/modules.py, collect_alerts).

- kev  (HIGH)   : faille d'un outil d'IA ajoutée au catalogue CISA KEV, donc exploitée ;
- crit (HIGH)   : faille critique récente d'un outil d'IA (CVSS 9 et plus) avec un risque d'exploitation EPSS d'au moins 10 % ;
- ai   (MEDIUM) : attaque liée à l'IA, confirmée ou reprise par au moins deux sources ; jamais un rôle de l'IA seulement supposé.
"""
from __future__ import annotations

import datetime as dt
import hashlib

DAYS, EPSS = 7, 0.10


def build(d: dict, now: dt.datetime) -> list[dict]:
    since = now - dt.timedelta(days=DAYS)
    day, out = since.strftime("%Y-%m-%d"), []
    for c in d.get("cves") or []:
        base = {"level": "high", "text": c.get("desc") or "", "url": f'https://nvd.nist.gov/vuln/detail/{c["cve"]}'}
        if c.get("exploited") and (c.get("kev_added") or "") > day:
            out.append({"id": "kev:" + c["cve"], "title": f'Exploited in the wild: {c["cve"]} ({c["product"]})', "first": c["kev_added"] + "T00:00:00Z", **base})
        elif (c.get("published") or "") > day and (c.get("cvss") or 0) >= 9 and (c.get("epss") or 0) >= EPSS:
            out.append({"id": "crit:" + c["cve"], "title": f'Critical CVE on {c["product"]}: {c["cve"]} (CVSS {c["cvss"]}, EPSS {c["epss"]:.0%})',
                        "first": c["published"][:10] + "T00:00:00Z", **base})
    for s in d.get("stories") or []:
        if s.get("topic") != "attack" or s["date"] < since.strftime("%Y-%m-%dT%H:%M:%SZ"):
            continue
        if s.get("status") == "suspected" or s.get("ai_role") not in ("used", "target"):
            continue
        if s.get("status") == "confirmed" or len(s.get("sources") or []) >= 2:
            out.append({"id": "ai:" + hashlib.sha1(s["link"].encode()).hexdigest()[:16], "level": "medium", "title": s["title"],
                        "text": ", ".join(s["sources"]), "url": s["link"], "first": s["date"]})
    return sorted(out, key=lambda a: (a["first"], a["level"] == "high"), reverse=True)
