"""Add the GoatCounter visit counter (no cookies) to every HTML page. Usage: python tools/stats.py <dir>"""
import pathlib
import sys

TAG = '<script data-goatcounter="https://thethreatwatch.goatcounter.com/count" async src="https://gc.zgo.at/count.js"></script>'
HOST = "https://thethreatwatch.goatcounter.com"
n = 0
for f in pathlib.Path(sys.argv[1]).rglob("*.html"):
    page = f.read_text(encoding="utf-8")
    if f.name.startswith(("newsletter", "x-connect")) or "data-goatcounter" in page or "</body>" not in page:
        continue
    page = page.replace("script-src 'self'", "script-src 'self' https://gc.zgo.at", 1)
    page = page.replace("connect-src 'self'", f"connect-src 'self' {HOST}", 1)
    i = page.rindex("</body>")
    f.write_text(page[:i] + TAG + "\n" + page[i:], encoding="utf-8")
    n += 1
print(f"stats: {n} pages")
