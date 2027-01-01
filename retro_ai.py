"""Rétrospectives mensuelles AI Threat Watch (janvier 2023 -> dernier mois terminé).

La partie « attaques » vient du registre (register_ai.py) et est refaite à chaque passage, même pour un mois ancien.
Sources à historique complet : NIST NVD (failles des outils IA) et CISA KEV (celles exploitées).
Écrit site/retro/AAAA-MM.html + site/retro/index.html. Les mois déjà générés ne sont pas refaits,
sauf le dernier mois terminé, ou avec --force.
"""
from __future__ import annotations

import datetime as dt
import html
import json
import os
import re
import sys
import time
from collections import Counter
from pathlib import Path

import requests

import register_ai
from collect_ai import AI_PRODUCTS
from countries_ew import COUNTRIES

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "site" / "retro"
START = dt.datetime(2023, 1, 1, tzinfo=dt.timezone.utc)
NOW = dt.datetime.now(dt.timezone.utc)
KEY = os.environ.get("NVD_API_KEY")
esc = lambda s: html.escape(str(s or ""), quote=True)
MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"]
COMPILED = NOW.strftime("%B %Y")
UPDATED = NOW.strftime("%d %b %Y")
S = requests.Session()
S.headers["User-Agent"] = "AI Threat Watch retrospective (+https://aithreatwatch.net)"


def nvd(kw, a, b):
    out, start = [], 0
    while True:
        for i in range(3):
            try:
                r = S.get("https://services.nvd.nist.gov/rest/json/cves/2.0", timeout=60, headers={"apiKey": KEY} if KEY else {},
                          params={"keywordSearch": kw, "pubStartDate": a.strftime("%Y-%m-%dT%H:%M:%S.000"),
                                  "pubEndDate": b.strftime("%Y-%m-%dT%H:%M:%S.000"), "resultsPerPage": 2000, "startIndex": start})
                if r.status_code == 404 and KEY:  # clé refusée : on continue sans
                    r = S.get(r.url, timeout=60)
                r.raise_for_status()
                break
            except Exception as e:  # noqa: BLE001
                if i == 2:
                    print("nvd", kw, a.date(), e, flush=True)
                    return out
                time.sleep(8)
        j = r.json()
        out += j.get("vulnerabilities", [])
        time.sleep(0.8 if KEY else 6.5)
        start += j.get("resultsPerPage", 0)
        if start >= j.get("totalResults", 0) or not j.get("resultsPerPage"):
            return out


def collect():
    kev = {v["cveID"]: v for v in S.get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", timeout=90).json()["vulnerabilities"]}
    cves = {}
    a = START
    while a < NOW:
        b = min(a + dt.timedelta(days=119), NOW)
        for kw in AI_PRODUCTS:
            for v in nvd(kw, a, b):
                c = v["cve"]
                m = c.get("metrics", {})
                score = next((m[k][0]["cvssData"]["baseScore"] for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30") if m.get(k)), None)
                desc = next((x["value"] for x in c.get("descriptions", []) if x["lang"] == "en"), "")
                cves.setdefault(c["id"], {"cve": c["id"], "product": kw, "published": c.get("published", "")[:10], "cvss": score,
                                          "desc": desc[:260], "_full": desc, "kev": c["id"] in kev,
                                          "kev_added": kev.get(c["id"], {}).get("dateAdded")})
        print("window", a.date(), "->", b.date(), len(cves), flush=True)
        a = b
    # même vérification que la page d'accueil : produit lu sur la fiche officielle CVE, hors IA écarté
    import cvecheck
    aff_cache = cvecheck.load()
    cvecheck.prefetch(aff_cache, list(cves))
    for cid in list(cves):
        lab = cvecheck.check(aff_cache, cid, cves[cid]["product"], cves[cid].pop("_full", cves[cid]["desc"]), AI_PRODUCTS)
        if lab is None:
            del cves[cid]
        else:
            cves[cid]["product"] = lab
    cvecheck.save(aff_cache)
    return list(cves.values())


CSS = """body{background:#0a0d12;color:#e6edf3;font:15px/1.6 Inter,Segoe UI,Arial,sans-serif;max-width:980px;margin:0 auto;padding:32px 20px 60px}
a{color:#a78bfa;text-decoration:none}a:hover{text-decoration:underline}header{border-bottom:2px solid #7c3aed;padding-bottom:14px;margin-bottom:18px}
header b{font:600 13px JetBrains Mono,Consolas,monospace;letter-spacing:.1em;color:#a78bfa}h1{font-size:34px;margin:6px 0 4px}h2{font-size:20px;margin:30px 0 10px;border-left:4px solid #7c3aed;padding-left:10px}
.note{background:#1c2330;border:1px solid #d29922;color:#e3b341;border-radius:10px;padding:10px 14px;font-size:14px;margin:14px 0}
.k{display:grid;grid-template-columns:repeat(auto-fill,minmax(170px,1fr));gap:10px;margin:16px 0}.k div{background:#111823;border:1px solid #232c38;border-radius:12px;padding:12px 14px}
.k b{display:block;font-size:26px}.k span{color:#8b949e;font-size:13px}table{width:100%;border-collapse:collapse;font-size:14px}td,th{padding:7px 6px;border-bottom:1px solid #1f2630;text-align:left;vertical-align:top}
th{color:#8b949e;font:600 12px JetBrains Mono,Consolas,monospace;text-transform:uppercase}.t{font-size:12px;padding:1px 7px;border-radius:6px;background:#3d1416;color:#ff7b72;white-space:nowrap}
.sev{font:600 12px JetBrains Mono,Consolas,monospace;padding:1px 7px;border-radius:6px;border:1px solid}.c{color:#ff7b72}.h{color:#f0883e}.m{color:#d29922}
.mut{color:#8b949e}.nav{display:flex;justify-content:space-between;margin-top:36px;font-size:14px}.back{float:right;margin-left:8px;padding:6px 12px;border:1px solid #30363d;border-radius:10px;background:#161b22;color:#e6edf3;font-size:13px}.back:hover{border-color:#a78bfa;text-decoration:none}footer{margin-top:30px;color:#8b949e;font-size:13px}
@media(max-width:1024px){td,th{overflow-wrap:anywhere}.nav{flex-wrap:wrap;gap:8px}}@media(max-width:700px){td:nth-child(4),th:nth-child(4){display:none}}"""


def load_register():
    """Attaques du registre par mois. Registre illisible : on arrête, les pages en ligne restent comme elles sont."""
    reg = json.loads((ROOT / "data" / "register_ai.json").read_text(encoding="utf-8"))
    by = {}
    for v in register_ai.merged(reg, ROOT):
        by.setdefault(v["first"][:7], []).append(v)
    return by


def attacks_kpi(rows):
    return f"<!--atkk--><div><b>{len(rows)}</b><span>AI-driven attacks reported</span></div><!--/atkk-->"


def attacks_html(key, rows):
    """Attaques du mois menées avec l'IA : toutes celles du registre."""
    if not rows:
        return '<!--atk--><h2>AI-driven attacks reported by the press</h2><p class="mut">No attack in the register for this month.</p><!--/atk-->'
    trs = "".join(f'<tr><td class="mut" style="white-space:nowrap">{esc(v["first"])}</td><td><a href="{esc(v["link"])}" target="_blank" rel="noopener">{esc(v["title"])}</a></td>'
                  f'<td>{esc(", ".join(COUNTRIES[c][0] for c in v["cc"] if c in COUNTRIES) or "–")}</td><td class="mut">{esc(", ".join(v["sources"]))}</td></tr>'
                  for v in sorted(rows, key=lambda v: (v["first"], v["title"])))
    return (f'<!--atk--><h2>AI-driven attacks reported by the press</h2><p class="mut">Cyberattacks and scams carried out with AI. <a href="../register.html?m={key}">This month in the register →</a></p>'
            f'<table><tr><th>Date</th><th>Attack</th><th style="white-space:nowrap">Country</th><th>Sources</th></tr>{trs}</table><!--/atk-->')


def refresh(doc, key, rows):
    """Remplace la partie « attaques » d'une page déjà écrite."""
    doc = re.sub(r"<!--atkk-->.*?<!--/atkk-->", lambda _: attacks_kpi(rows), doc, flags=re.S)
    return re.sub(r"<!--atk-->.*?<!--/atk-->", lambda _: attacks_html(key, rows), doc, flags=re.S)


def sev(s):
    return "c" if (s or 0) >= 9 else "h" if (s or 0) >= 7 else "m"


def page(key, rows, prev, nxt, atk):
    y, m = int(key[:4]), int(key[5:])
    label = f"{MONTHS[m - 1]} {y}"
    crit = [r for r in rows if (r["cvss"] or 0) >= 9]
    expl = [r for r in rows if r["kev"]]
    prods = Counter(r["product"] for r in rows).most_common(8)
    rows = sorted(rows, key=lambda r: (not r["kev"], -(r["cvss"] or 0)))
    trs = "".join(f'<tr><td><a href="https://nvd.nist.gov/vuln/detail/{esc(r["cve"])}">{esc(r["cve"])}</a>{" <span class=t>exploited</span>" if r["kev"] else ""}</td>'
                  f'<td><b>{esc(r["product"])}</b></td><td><span class="sev {sev(r["cvss"])}">{r["cvss"] if r["cvss"] is not None else "–"}</span></td><td class="mut">{esc(r["desc"])}</td></tr>' for r in rows[:80])
    kpis = [("CVEs in AI tools", len(rows)), ("Critical · CVSS ≥ 9", len(crit)), ("Exploited in the wild (KEV)", len(expl)), ("Products affected", len(set(r["product"] for r in rows)))]
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{label} · AI security retrospective · AI Threat Watch</title><meta name="description" content="AI-driven attacks reported in {label}, and vulnerabilities in AI tools published that month (LangChain, Ollama, MCP, Copilot…), with severity and exploitation status.">
<link rel="canonical" href="https://aithreatwatch.net/retro/{key}.html"><style>{CSS}</style></head><body>
<header><a class="back" href="../">Dashboard</a><a class="back" href="./">All retrospectives</a><b>AI THREAT WATCH · MONTHLY RETROSPECTIVE</b><h1>{label}</h1>
<div class="mut">AI-driven attacks, vulnerabilities in AI tools and frameworks{f" · <b>month in progress, updated daily (to {UPDATED})</b>" if key == NOW.strftime("%Y-%m") else ""}</div></header>
<div class="k">{attacks_kpi(atk)}{"".join(f"<div><b>{v}</b><span>{esc(k)}</span></div>" for k, v in kpis)}</div>
{attacks_html(key, atk)}
<h2>Vulnerabilities published this month</h2>
{f"<p class=mut>Most affected: {esc(', '.join(f'{p} ({n})' for p, n in prods))}. Exploited ones first, then by severity.</p><table><tr><th>CVE</th><th>Product</th><th>CVSS</th><th>Description</th></tr>{trs}</table>" if rows else "<p class=mut>No vulnerability published for the tracked AI tools this month.</p>"}
<div class="nav"><span>{f'<a href="{prev}.html">← {prev}</a>' if prev else ""}</span><span>{f'<a href="{nxt}.html">{nxt} →</a>' if nxt else '<a href="../brief/">Weekly briefs →</a>'}</span></div>
<footer>Compiled from our <a href="../register.html">register of attacks</a> and public sources (NIST NVD, CISA KEV) · last updated {UPDATED}. Headlines © their publishers.<br>AI Threat Watch · Tracked tools: {esc(", ".join(AI_PRODUCTS))}. This product uses the NVD API but is not endorsed or certified by the NVD.</footer></body></html>"""


def main():
    force = "--force" in sys.argv
    OUT.mkdir(parents=True, exist_ok=True)
    reg = load_register()
    allc = collect()
    keys, y, m = [], 2023, 1
    last = (NOW.year, NOW.month)   # le mois en cours est inclus, marqué « in progress »
    while (y, m) <= last:
        keys.append(f"{y}-{m:02d}")
        y, m = (y, m + 1) if m < 12 else (y + 1, 1)
    summary = []
    for i, k in enumerate(keys):
        rows = [c for c in allc if c["published"].startswith(k)]
        summary.append((k, len(rows), sum((r["cvss"] or 0) >= 9 for r in rows), sum(r["kev"] for r in rows), len(reg.get(k, []))))
        f = OUT / f"{k}.html"
        if f.exists() and not force and i < len(keys) - 2:   # mois en cours + mois précédent toujours refaits
            old = f.read_text(encoding="utf-8")
            if "<!--atk-->" in old:
                new = refresh(old, k, reg.get(k, []))
                if new != old:
                    f.write_text(new, encoding="utf-8")
                continue
        f.write_text(page(k, rows, keys[i - 1] if i else None, keys[i + 1] if i + 1 < len(keys) else None, reg.get(k, [])), encoding="utf-8")
    blocks = []
    for yr in sorted({k[:4] for k in keys}, reverse=True):
        rs = [s for s in summary if s[0].startswith(yr)]
        cells = "".join(f'<tr><td><a href="{k}.html">{MONTHS[int(k[5:]) - 1]}</a>{" <span class=mut>· in progress</span>" if k == NOW.strftime("%Y-%m") else ""}</td><td>{a}</td><td>{n}</td><td>{c}</td><td>{x}</td></tr>' for k, n, c, x, a in rs)
        blocks.append(f'<h2>{yr}</h2><table><tr><th>Month</th><th>Attacks</th><th>CVEs in AI tools</th><th>Critical</th><th>Exploited</th></tr>{cells}'
                      f'<tr><td><b>Total {yr}{" (to date)" if yr == str(NOW.year) else ""}</b></td><td><b>{sum(s[4] for s in rs)}</b></td><td><b>{sum(s[1] for s in rs)}</b></td><td><b>{sum(s[2] for s in rs)}</b></td><td><b>{sum(s[3] for s in rs)}</b></td></tr></table>')
    (OUT / "index.html").write_text(f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Monthly AI security retrospectives · AI Threat Watch</title><meta name="description" content="Month by month since 2023: AI-driven attacks, vulnerabilities in AI tools and frameworks, critical flaws, exploitation.">
<style>{CSS}</style><style>table{{table-layout:fixed}}td:first-child,th:first-child{{width:34%}}</style></head><body><header><a class="back" href="../">Dashboard</a><a class="back" href="../brief/">Weekly briefs</a><b>AI THREAT WATCH</b><h1>Monthly retrospectives</h1>
<div class="mut">Every month since January 2023: which attacks used AI, how many flaws were found in AI tools, how severe, and which were exploited. The few cases reported before 2023 are in the <a href="../register.html">register</a>.</div></header>
{"".join(blocks)}<footer>Compiled from our register of attacks and public sources (NIST NVD, CISA KEV) · last updated {UPDATED}. For the latest weeks, see the <a href="../brief/">weekly briefs</a>.<br>AI Threat Watch · AI Threat Watch</footer></body></html>""", encoding="utf-8")
    print("retro done", len(allc), "CVEs", flush=True)


if __name__ == "__main__":
    main()
