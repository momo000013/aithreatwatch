"""Lakera : premier passage muet, puis seulement les vraies nouveautés."""
import datetime as dt
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import new_pages as n  # noqa: E402

p, now, b = Path(tempfile.mkdtemp()) / "x.json", dt.datetime(2026, 12, 29, tzinfo=dt.timezone.utc), "https://www.lakera.ai/blog/"
site = {"a": "<title>A</title>", "b": "<title>B</title>"}
get = lambda u: "".join(f"<loc>{b}{k}</loc>" for k in site) + "<loc>https://www.lakera.ai/contact</loc>" if "sitemap" in u else site[u[len(b):]]
run = lambda: n.collect(get, lambda u: True, now, p)
assert run()[0] == []
site["new"] = '<meta property="og:title" content="Agents &amp; tools under attack | Lakera – x">'
site["renamed"] = "<title>Old</title><p>November 21, 2025</p>"
got, st = run()
assert [(x["link"], x["title"]) for x in got] == [(b + "new", "Agents & tools under attack")] and st[0]["ok"]
assert len(run()[0]) == 1
site.update({f"r{i}": "<title>R</title>" for i in range(20)})
assert len(run()[0]) == 1
print("fail=0")
