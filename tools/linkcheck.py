"""Vérifie toutes les URL externes du site (toolbox, guides, pages HTML, sources). Affiche uniquement les liens en erreur."""
import concurrent.futures as cf
import re
import sys
from pathlib import Path

import requests
import yaml

ROOT = Path(__file__).resolve().parent.parent
urls = {}
def add(u, where):
    u = u.strip().rstrip(').,;')
    if u.startswith("http") and "{" not in u and "$" not in u:
        urls.setdefault(u, where)
for f in list((ROOT / "config").glob("*.yaml")):
    for u in re.findall(r"https?://[^\s'\"<>]+", f.read_text(encoding="utf-8")):
        add(u, f.name)
for f in list((ROOT / "site").glob("*.html")) + list((ROOT / "site").glob("*/*.html"))[:5] + [p for p in ROOT.glob("*.py")] + list((ROOT / "collector").glob("*.py")):
    for u in re.findall(r"https?://[^\s'\"<>`)]+", f.read_text(encoding="utf-8")):
        add(u, f.name)
skip = re.compile(r"(api\.|fonts\.g|x\.test|example\.|localhost|cvrf|/api/|\.json$|\.csv$|services\.nvd|shodan\.io/shodan|raw\.githubusercontent|w3\.org|schemas|buttondown\.com/api|feeds?/|\.rss|\.xml|rss\b)", re.I)
todo = [u for u in urls if not skip.search(u)]
H = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131 Safari/537.36", "Accept-Language": "en"}
def check(u):
    try:
        r = requests.head(u, headers=H, timeout=20, allow_redirects=True)
        if r.status_code in (403, 405, 400, 429) or r.status_code >= 500:
            r = requests.get(u, headers=H, timeout=25, allow_redirects=True, stream=True)
        return u, r.status_code
    except Exception as e:  # noqa: BLE001
        return u, type(e).__name__
bad = []
with cf.ThreadPoolExecutor(12) as ex:
    for u, st in ex.map(check, todo):
        if not (isinstance(st, int) and st < 400):
            bad.append((u, st))
print(f"LINKCHECK checked {len(todo)} URLs, {len(bad)} problem(s)")
for u, st in sorted(bad, key=lambda x: str(x[1])):
    print(f"LINKCHECK BAD {st} {u} [{urls[u]}]")
