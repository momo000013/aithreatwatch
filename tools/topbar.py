"""Same bar at the top of every secondary page: site name on the left, Home and the main pages on the right.
Usage: python tools/topbar.py <dir> <site host>   (pages with their own menu, newsletters and mail pages are left alone)"""
import pathlib
import re
import sys

SITES = {
    "exploitwatch.net": ("ExploitWatch", "#58a6ff", "#countries", "retro/"),
    "aithreatwatch.net": ("AI Threat Watch", "#a78bfa", "#map", "retro/"),
    "swissthreatwatch.ch": ("Swiss Threat Watch", "#2dd4bf", "#cantons", "retro/"),
    "thethreatwatch.com": ("The Threat Watch", "#58a6ff", "#map", None),
}
CSS = """html{padding-top:54px;scroll-padding-top:66px}#tb{position:fixed;inset:0 0 auto 0;z-index:30;height:54px;box-sizing:border-box;margin:0;padding:0 16px;display:flex;align-items:center;justify-content:center;gap:14px;background:#0d1219;border-bottom:1px solid #232c38;font:14px/1 Inter,Segoe UI,Arial,sans-serif}
#tb a{display:inline-flex;align-items:center;height:34px;padding:0 11px;border-radius:8px;color:#aab4bf;text-decoration:none;white-space:nowrap;font-weight:500}#tb a:hover{color:#fff;background:#1a222d}
#tb .tbn{padding-left:0;color:#e6edf3;font-weight:700;font-size:15px}#tb .tbn:hover{background:none}#tb .tbn i{width:11px;height:11px;border-radius:50%;margin-right:9px;background:ACC;flex:none}#tb .tbl{display:flex;gap:4px;overflow-x:auto;scrollbar-width:none}#tb .tbh{color:ACC;border:1px solid ACC}
@media(max-width:640px){#tb{padding:0 10px;gap:8px}#tb .tbn span{display:none}#tb .tbn{padding-right:0}#tb a{padding:0 9px}}@media print{#tb{display:none}html{padding-top:0}}"""


def bar(host: str) -> str:
    name, acc, where, retro = SITES[host]
    u = f"https://{host}/"
    if retro:
        links = [("Map", u + where), ("Dashboard", u + "dashboard.html"), ("Weekly brief", u + "brief.html"), ("Retrospectives", u + retro)]
    else:
        links = [("Map", u + where), ("Dashboards", u + "#dashboards"), ("Country", u + "country.html"), ("Weekly briefs", u + "#briefs")]
    return (f'<style>{CSS.replace("ACC", acc)}</style><div id="tb" role="navigation" aria-label="Main menu"><a class="tbn" href="{u}" aria-label="{name}, home"><i></i><span>{name}</span></a>'
            f'<div class="tbl"><a class="tbh" href="{u}">Home</a>' + "".join(f'<a href="{h}">{t}</a>' for t, h in links) + "</div></div>")


def add(page: str, host: str) -> str:
    page = re.sub(r'<style>html\{padding-top:54px.*?</style><div id="tb".*?</div></div>', "", page, count=1, flags=re.S)   # older bar: replaced
    m = re.search(r"<body[^>]*>", page)
    if not m or 'class="top"' in page or re.search(r'http-equiv="?refresh', page, re.I):
        return page
    head, rest = page[:m.end()], page[m.end():]
    # only what stands above the page title is cleaned, never a link in the text
    cut = rest.find("</h1>")
    top, rest = (rest[:cut], rest[cut:]) if 0 <= cut < 6000 else (rest[:600], rest[600:])
    # the old « Dashboard » buttons led to the home page: the bar replaces them
    top = re.sub(r'<a (?:class="[^"]*" )?href="(?:(?:\.\./|\./)+|/|https://' + re.escape(host) + r'/)"(?: class="[^"]*")?>(?:←\s*)?(?:Dashboard|The Threat Watch|AI Threat Watch|Swiss Threat Watch|ExploitWatch)</a>(?:\s*·\s*)?', "", top)
    top = re.sub(r'<div class="bar"><a href="index\.html">[^<]*</a><a href="#" onclick="print\(\);return false">Print / PDF</a></div>', "", top)
    # buttons that repeat a link of the bar
    top = re.sub(r'<a (?:class="(?:back|b)" )?href="(?:\.\./)?(?:brief/|retro/|brief\.html)">(?:Weekly briefs|This week|📅 Monthly retrospectives)</a>', "", top)
    return head + bar(host) + top + rest


if __name__ == "__main__":
    root, host, n = pathlib.Path(sys.argv[1]), sys.argv[2], 0
    for f in root.rglob("*.html"):
        rel = f.relative_to(root)
        if f.name.startswith(("newsletter", "x-connect", "google")) or ".git" in f.parts or rel.parts[0] == "child-online-safety":
            continue
        if host == "exploitwatch.net" and rel.parts[0] == "ch":
            site = "swissthreatwatch.ch"   # these pages are copied to the Swiss site
        else:
            site = host
        old = f.read_text(encoding="utf-8")
        new = add(old, site)
        if rel.parent.name == "brief":   # archived briefs keep the links of brief.html, one folder higher
            new = re.sub(r'href="(retro/|brief/)"', r'href="../\1"', new)
        if new != old:
            f.write_text(new, encoding="utf-8")
            n += 1
    print(f"top bar: {n} pages")
