"""Blogs sans flux ni date fiable (Lakera) : on retient les adresses du plan du site ; seule une adresse jamais vue
est un nouvel article, daté du jour où on la découvre. Le premier passage note l'existant et n'affiche rien."""
import datetime as dt
import html
import json
import re
from pathlib import Path

PATH = Path("data/new_pages.json")
BLOGS = (("Lakera", "https://www.lakera.ai/sitemap.xml", "https://www.lakera.ai/blog/"),)
MONTH = r"(?:January|February|March|April|May|June|July|August|September|October|November|December)"


def page(text: str, now: dt.datetime) -> tuple[str, bool]:
    """(titre, ancien) : ancien si la page porte une date de publication de plus de 60 jours (adresse simplement renommée)."""
    m = re.search(r"<meta[^>]+property=[\"']og:title[\"'][^>]+content=\"([^\"]+)\"", text, re.I) or re.search(r"<title[^>]*>(.*?)</title>", text, re.S | re.I)
    title = re.sub(r"\s+", " ", html.unescape(m.group(1))).strip() if m else ""
    title = re.sub(r"\s+[|–-]\s+Lakera.*$", "", title)
    d = re.search(r"\"datePublished\"\s*:\s*\"(\d{4}-\d\d-\d\d)", text)
    day = d.group(1) if d else None
    if not day and (d := re.search(rf"\b({MONTH}) (\d{{1,2}}), (20\d\d)\b", re.sub(r"<[^>]+>", " ", text))):
        day = dt.datetime.strptime(" ".join(d.groups()), "%B %d %Y").strftime("%Y-%m-%d")
    return title, bool(day and day < (now - dt.timedelta(days=60)).strftime("%Y-%m-%d"))


def collect(get, allowed, now: dt.datetime, path: Path = PATH) -> tuple[list, list]:
    """-> (articles, état des sources). get(url) rend le texte ou lève une exception."""
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        state = {}
    out, status = [], []
    for name, sitemap, prefix in BLOGS:
        seen = state.setdefault(name, {})
        first = not seen
        try:
            if not allowed(sitemap):
                status.append({"name": name, "ok": True, "items": 0, "robots_blocked": True})
                continue
            urls = [u for u in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", get(sitemap)) if u.startswith(prefix) and len(u) > len(prefix)]
            if not urls:
                raise RuntimeError("no article in the sitemap")
            fresh = [u for u in urls if u not in seen]
            if first or len(fresh) > 15:   # premier passage, ou refonte du site : on note sans rien afficher
                seen.update({u: {} for u in fresh})
                fresh = []
            for u in fresh[:5]:
                title, old = page(get(u), now) if allowed(u) else ("", True)
                seen[u] = {} if old or not title else {"title": title[:200], "date": now.strftime("%Y-%m-%dT%H:%M:%SZ")}
            status.append({"name": name, "ok": True, "items": sum(bool(v) for v in seen.values())})
        except Exception as e:  # noqa: BLE001
            status.append({"name": name, "ok": False, "error": str(e)[:120]})
        out += [{"name": name, "link": u, **v} for u, v in seen.items() if v]
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(state, ensure_ascii=False, indent=0, sort_keys=True), encoding="utf-8")
    return out, status
