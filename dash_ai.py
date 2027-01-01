"""Données de dashboard.html : dash.json (une ligne courte par histoire et par faille) et dash_list.json (30 derniers jours, avec liens).
Jours comptés depuis t0 ; décimales = heure."""
import datetime as dt
import hashlib
import json

from ai_role import ROLES

DAYS, LIST_DAYS = 90, 30
CASE_ARTS = 12   # articles montrés par affaire, comme ExploitWatch
START = "2026-12-15"   # début de la collecte d'ExploitWatch : avant, il manque des histoires
REG = {"EU": "eu", "AS": "as", "ME": "me", "AF": "af", "OC": "oc"}


def region(cc: str, countries: dict):
    r = (countries.get(cc) or {}).get("region")
    return ("na" if cc in ("US", "CA") else "la") if r == "AM" else None if cc == "RU" else REG.get(r)


def build(ai: dict, themes) -> tuple[dict, dict]:
    now = dt.datetime.fromisoformat(ai["generated"].replace("Z", "+00:00"))
    t0 = (now - dt.timedelta(days=DAYS)).date()
    zero = dt.datetime.combine(t0, dt.time(), dt.timezone.utc)

    def day(s: str) -> float:
        d = dt.datetime.fromisoformat((s if len(s) > 10 else s[:10] + "T00:00:00+00:00").replace("Z", "+00:00"))
        return round(((d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)) - zero).total_seconds() / 86400, 3)

    # la Corée du Nord est citée comme auteur : sur la carte, donc aussi dans le dashboard
    countries, nowd = {"KP": {"name": "North Korea", "region": "AS"}, **(ai.get("countries") or {})}, day(now.isoformat())
    rows, lst, used = [], [], set()
    for s in sorted(ai.get("stories") or [], key=lambda s: s.get("date", ""), reverse=True):
        try:
            d = day(s["date"])
        except (KeyError, ValueError):
            continue
        if not 0 <= d <= nowd + 1:
            continue
        cc = [c for c in s.get("cc") or [] if c in countries]
        used.update(cc)
        rows.append([d, " ".join(cc), s.get("topic") or "research", themes(s["title"])])
        if d >= nowd - LIST_DAYS and str(s.get("link", "")).startswith("http"):
            lst.append([d, " ".join(cc), "", s["title"][:220], s["link"], s.get("topic") or "research"])
    cve = [[int(day(c["published"])), c.get("product") or "Other", int(bool(c.get("exploited")))] for c in ai.get("cves") or [] if len(c.get("published") or "") >= 10]
    full = len(ai.get("cves") or []) < 2000   # liste coupée à 2000 : la comparaison ne serait pas juste
    cve = [c for c in cve if c[0] >= -DAYS - 2]
    return ({"t0": str(t0), "now": ai["generated"], "nowd": nowd, "start": int(day(START)), "ai": rows, "cve": cve,
             "cve0": min((c[0] for c in cve), default=0) if full else 1e9,
             "cc": {c: [countries[c]["name"], region(c, countries)] for c in sorted(used)}}, {"t0": str(t0), "items": lst})


def cases(ai: dict) -> dict:
    """{pays: contenu de cases/XX.json} : les attaques de dash.json, une fois chacune, lues par country.html. Même format que ExploitWatch.
    « a » : les articles réunis par la collecte (reviewed_cases.arts_of). Un fichier par pays suivi, même sans attaque."""
    data, _ = build(ai, lambda t: "")
    zero = dt.datetime.fromisoformat(data["t0"] + "T00:00:00+00:00")
    countries = {"KP": {"name": "North Korea", "region": "AS"}, **(ai.get("countries") or {})}
    by: dict = {c: [] for c in countries}
    for s in sorted(ai.get("stories") or [], key=lambda s: s.get("date", ""), reverse=True):
        cc = [c for c in s.get("cc") or [] if c in countries]
        if s.get("topic") != "attack" or not cc or not s.get("date"):
            continue
        t = dt.datetime.fromisoformat((s["date"] if len(s["date"]) > 10 else s["date"] + "T00:00:00+00:00").replace("Z", "+00:00"))
        d = round(((t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)) - zero).total_seconds() / 86400, 3)   # même arrondi que dash.json
        if not 0 <= d <= data["nowd"] + 1:
            continue
        link = s.get("link", "") if str(s.get("link", "")).startswith(("http://", "https://")) else ""
        arts, seen = [], set()
        for a in sorted(s.get("_arts") or [], key=lambda a: a[0]):
            k = " ".join(a[1].casefold().split())
            if k not in seen and str(a[2]).startswith(("http://", "https://")):   # même titre repris par plusieurs journaux : montré une fois
                seen.add(k)
                arts.append([a[0], a[1][:220], *a[2:5]])
        if len(arts) > CASE_ARTS:   # le premier et les plus récents
            arts = arts[:1] + arts[1 - CASE_ARTS:]
        row = {"id": hashlib.sha1(s.get("link", s["title"]).encode()).hexdigest()[:12], "d": d, "first": s["date"], "last": max([s["date"], *(a[0] for a in arts)]), "title": s["title"][:220], "link": link,
               "lang": s.get("lang") or "", "cc": cc, "n": max(s.get("_n", 1), 1 + len(s.get("_aliases") or []), len(arts)), "src": max(len(set(s.get("sources") or [])), len({a[3] for a in arts})),
               "note": [ROLES[s["ai_role"]]] if s.get("ai_role") in ROLES else [], "a": arts if len(arts) > 1 else []}
        row["note"] += [(s.get("sources") or [""])[0]] if row["src"] == 1 else []
        for c in cc:
            by[c].append(row)
    return {c: {"now": ai["generated"], "nowd": data["nowd"], "cc": c, "names": {k: countries[k]["name"] for k in sorted({k for r in rows for k in r["cc"]})}, "items": rows}
            for c, rows in by.items()}


def spark(ai: dict, n: int = 30) -> dict:
    """Attaques avec l'IA par jour, pour le carré de thethreatwatch.com."""
    today = dt.datetime.fromisoformat(ai["generated"].replace("Z", "+00:00")).date()
    c = dict.fromkeys((str(today - dt.timedelta(days=i)) for i in range(n, -1, -1)), 0)   # n + 1 dates : la première est entamée
    att = [s.get("date", "") for s in ai.get("stories") or [] if s.get("topic") == "attack"]
    lim = (dt.datetime.fromisoformat(ai["generated"].replace("Z", "+00:00")) - dt.timedelta(days=n)).strftime("%Y-%m-%dT%H:%M:%SZ")
    for d in att:
        if d >= lim and d[:10] in c:
            c[d[:10]] += 1
    return {"days": list(c.values()), "total": sum(d >= lim for d in att)}


def write(ai: dict, out, themes) -> None:
    for name, d in zip(("dash.json", "dash_list.json"), build(ai, themes)):
        (out / name).write_text(json.dumps(d, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    (out / "cases").mkdir(exist_ok=True)
    for c, doc in cases(ai).items():
        (out / "cases" / f"{c}.json").write_text(json.dumps(doc, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
