"""Build sitemap.xml and robots.txt from every HTML page of the built site.
Usage: python tools/sitemap.py <site_dir> <base_url>"""
import datetime as dt
import pathlib
import re
import sys

root, base = pathlib.Path(sys.argv[1]), sys.argv[2].rstrip("/")
day = dt.date.today().isoformat()
SKIP = {"404.html"}
urls = []


def listed(page: str, loc: str) -> bool:
    """Reference pages only: no redirect, no page closed to search engines, no copy whose reference is elsewhere."""
    head = page[:page.find("</head>")] if "</head>" in page else page[:4000]
    if re.search(r'<meta[^>]+http-equiv="?refresh', head, re.I) or re.search(r'<meta[^>]+name="?robots"?[^>]+noindex', head, re.I):
        return False
    canon = re.search(r'<link[^>]+rel="?canonical"?[^>]+href="([^"]+)"', head, re.I)
    return not canon or canon.group(1) == loc


for f in sorted(root.rglob("*.html")):
    rel = f.relative_to(root).as_posix()
    if f.name in SKIP or rel.startswith((".", "_")) or f.name.startswith("newsletter"):
        continue
    if rel == "index.html":
        loc, freq, prio = base + "/", "hourly", "1.0"
    elif rel.endswith("/index.html"):
        loc, freq, prio = f"{base}/{rel[:-10]}", "weekly", "0.7"
    else:
        loc = f"{base}/{rel}"
        freq, prio = ("hourly", "0.9") if rel == "brief.html" else ("monthly", "0.5")
    if not listed(f.read_text(encoding="utf-8", errors="replace"), loc):
        continue
    urls.append(f"<url><loc>{loc}</loc><lastmod>{day}</lastmod><changefreq>{freq}</changefreq><priority>{prio}</priority></url>")
(root / "sitemap.xml").write_text("<?xml version='1.0' encoding='UTF-8'?>\n<urlset xmlns='http://www.sitemaps.org/schemas/sitemap/0.9'>\n"
                                  + "\n".join(urls) + "\n</urlset>\n", encoding="utf-8")
(root / "robots.txt").write_text(f"User-agent: *\nAllow: /\nSitemap: {base}/sitemap.xml\n", encoding="utf-8")
print(f"sitemap: {len(urls)} URLs")
