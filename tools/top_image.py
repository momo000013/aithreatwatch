"""Image LinkedIn (1080x1350) du Top 15 à partir du JSON produit par top.py.
Usage : python tools/top_image.py site/top/2026.json site/top/2026.png [--accent "#58a6ff"] [--title "..."] [--brand "EXPLOITWATCH"]
Nécessite playwright (pip install playwright && playwright install chromium)."""
import argparse
import html
import json
from pathlib import Path

from playwright.sync_api import sync_playwright

esc = html.escape

ap = argparse.ArgumentParser()
ap.add_argument("json")
ap.add_argument("png")
ap.add_argument("--accent", default="#58a6ff")
ap.add_argument("--accent2", default="#2f81f7")
ap.add_argument("--title", default=None)
ap.add_argument("--brand", default="EXPLOITWATCH")
ap.add_argument("--domain", default="exploitwatch.net")
ap.add_argument("--sub", default="Confirmed exploited in the wild · ranked by exploitation probability and severity")
a = ap.parse_args()
d = json.loads(Path(a.json).read_text(encoding="utf-8"))
title = a.title or f"The 15 most exploited|vulnerabilities of {d['year']}"


def sev(v):
    if v is None:
        return ""
    c = "#ff7b72" if v >= 9 else "#f0883e" if v >= 7 else "#d29922"
    return f'<span class="sev" style="color:{c};border-color:{c}66">{v:.1f}</span>'


import datetime as _dt


def since(x):
    try:
        m = _dt.date.fromisoformat((x.get("added") or x.get("published") or "")[:10]).strftime("%b")
        return ("since " + m) if x.get("added") else ("published " + m)
    except ValueError:
        return ""


rows = "".join(f"""<div class="r"><div class="n">{x['rank']}</div><div class="t"><div class="cve">{esc(x['cve'])}{'<span class="rw">ransomware</span>' if x.get('ransomware') else ''}{'<span class="rw">exploited</span>' if x.get('exploited') else ''}</div>
<div class="p">{esc((x.get('vendor', '') + ' ' + x.get('product', '')).strip())[:52]}<span class="d"> · {since(x)}</span></div></div><div class="s">{sev(x.get('cvss'))}<div class="e">{'EPSS ' + str(x['epss']) + ' %' if x.get('epss') is not None else ''}</div></div></div>""" for x in d["items"][:15])
nrw = sum(1 for x in d["items"][:15] if x.get("ransomware"))
nex = sum(1 for x in d["items"][:15] if x.get("exploited"))
sub = a.sub + (f" · {nrw} of 15 used by ransomware" if nrw else "") + (f" · {nex} of 15 exploited in the wild" if nex else "")
page = f"""<html><head><link href="https://fonts.googleapis.com/css2?family=Inter:wght@500;600;700;800&display=swap" rel="stylesheet"><style>
body{{margin:0;width:1080px;height:1350px;background:#0a0d12;color:#e6edf3;font-family:Inter,sans-serif;position:relative;overflow:hidden}}
.g{{position:absolute;inset:0;background:radial-gradient(600px 340px at 15% 5%,{a.accent2}44,transparent 70%),radial-gradient(500px 300px at 95% 100%,{a.accent2}33,transparent 70%)}}
.w{{position:relative;padding:50px 64px}}.b{{font-weight:700;font-size:22px;letter-spacing:.14em;color:{a.accent}}}
h1{{font-size:46px;line-height:1.08;margin:12px 0 8px;font-weight:800;letter-spacing:-.02em}}
.sub{{color:#8d99a8;font-size:19px;margin-bottom:16px}}
.r{{display:grid;grid-template-columns:54px 1fr auto;align-items:center;gap:16px;padding:6px 0;border-top:1px solid #1f2834}}
.n{{font-size:26px;font-weight:800;color:{a.accent};text-align:center}}.cve{{font-size:21px;font-weight:700}}.p{{font-size:16.5px;color:#a9b4c2;margin-top:1px}}
.s{{text-align:right}}.e{{font-size:14px;color:#8d99a8;margin-top:4px}}.d{{color:#6e7a89}}
.sev{{font-size:18px;font-weight:700;border:2px solid;border-radius:8px;padding:2px 10px}}
.rw{{font-size:14px;font-weight:600;color:#ff7b72;border:1.5px solid #ff7b7288;border-radius:6px;padding:1px 7px;margin-left:10px;vertical-align:4px}}
.f{{position:absolute;left:64px;right:64px;bottom:36px;display:flex;justify-content:space-between;color:#8d99a8;font-size:18px}}.f b{{color:#e6edf3}}
</style></head><body><div class="g"></div><div class="w"><div class="b">{esc(a.brand)}</div><h1>{esc(title).replace("|", "<br>")}</h1>
<div class="sub">{esc(sub)}</div>{rows}</div>
<div class="f"><span>Sources: CISA KEV · FIRST EPSS · NIST NVD</span><b>{esc(a.domain)}</b></div></body></html>"""
with sync_playwright() as p:
    b = p.chromium.launch()
    pg = b.new_page(viewport={"width": 1080, "height": 1350})
    pg.set_content(page)
    pg.wait_for_timeout(1500)
    pg.screenshot(path=a.png)
    b.close()
print("image:", a.png)
