"""Données de dashboard.html : dash.json (une ligne courte par histoire et par faille) et dash_list.json (30 derniers jours, avec liens).
Jours comptés depuis t0 ; décimales = heure."""
import datetime as dt
import json

DAYS, LIST_DAYS = 90, 30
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
            lst.append([d, " ".join(cc), "", s["title"][:220], s["link"]])
    cve = [[int(day(c["published"])), c.get("product") or "Other", int(bool(c.get("exploited")))] for c in ai.get("cves") or [] if len(c.get("published") or "") >= 10]
    full = len(ai.get("cves") or []) < 2000   # liste coupée à 2000 : la comparaison ne serait pas juste
    cve = [c for c in cve if c[0] >= -DAYS - 2]
    return ({"t0": str(t0), "now": ai["generated"], "nowd": nowd, "start": int(day(START)), "ai": rows, "cve": cve,
             "cve0": min((c[0] for c in cve), default=0) if full else 1e9,
             "cc": {c: [countries[c]["name"], region(c, countries)] for c in sorted(used)}}, {"t0": str(t0), "items": lst})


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
