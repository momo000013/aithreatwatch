"""Brief hebdo AI Threat Watch : brief.html + brief.md, et envoi Buttondown le lundi matin (si clé)."""
from __future__ import annotations

import datetime as dt
import html
import json
import os
from pathlib import Path

import requests

esc = html.escape
NOW = dt.datetime.now(dt.timezone.utc)


def build(data_path: Path, out: Path, cfg: dict) -> None:
    d = json.loads(data_path.read_text(encoding="utf-8")) if data_path.exists() else {"stories": [], "cves": []}
    week = NOW - dt.timedelta(days=7)
    st = [s for s in d["stories"] if dt.datetime.fromisoformat(s["date"].replace("Z", "+00:00")) >= week]
    cv0 = sorted((c for c in d["cves"] if c["published"] >= str(week.date()) and (c["cvss"] or 0) >= 8),
                 key=lambda c: (not c.get("exploited"), -(c.get("cvss") or 0)))
    # 2 failles maximum par produit, pour couvrir plus d'outils (sinon 10 lignes Langflow)
    cv, per = [], {}
    for c in cv0:
        if per.get(c["product"], 0) < 2:
            per[c["product"]] = per.get(c["product"], 0) + 1
            cv.append(c)
    more = {p: sum(1 for c in cv0 if c["product"] == p) - n for p, n in per.items() if sum(1 for c in cv0 if c["product"] == p) > n}
    start, end = week.strftime("%d %b"), NOW.strftime("%d %b %Y")
    secs = [("AI-driven attacks", [s for s in st if s["topic"] == "attack"][:8]),
            ("Vulnerabilities & prompt injection", [s for s in st if s["topic"] == "vuln"][:8]),
            ("Policy & regulation", [s for s in st if s["topic"] == "policy"][:5]),
            ("Research", [s for s in st if s["topic"] == "research"][:6])]
    li = lambda s: f'<li><a href="{esc(s["link"])}">{esc(s["title"])}</a> <span>· {esc(", ".join(s["sources"][:2]))}</span></li>'
    body = "".join(f"<section><h2>{t}</h2><ul>{''.join(map(li, L))}</ul></section>" for t, L in secs if L)
    if cv:
        body = ("<section><h2>Critical flaws in AI tools</h2><table><tr><th>CVE</th><th>Product</th><th>CVSS</th></tr>"
                + "".join(f'<tr><td><a href="https://nvd.nist.gov/vuln/detail/{c["cve"]}">{c["cve"]}</a>{" · <b>exploited</b>" if c["exploited"] else ""}</td><td>{esc(c["product"])}</td><td>{c["cvss"]}</td></tr>' for c in cv[:12])
                + "</table></section>") + body
    page = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AI Threat Watch · Weekly brief {end}</title><link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&display=swap" rel="stylesheet">
<style>:root{{--bg:#0a0d12;--panel:#121821;--line:#222c39;--text:#e6edf3;--muted:#8d99a8;--acc:#a78bfa;color-scheme:dark}}
@media print{{:root{{--bg:#fff;--panel:#fff;--line:#d0d7de;--text:#0d1117;--muted:#57606a;--acc:#0969da;color-scheme:light}}}}
body{{font:15px/1.55 Inter,system-ui,sans-serif;background:var(--bg);color:var(--text);max-width:860px;margin:0 auto;padding:40px 24px}}a{{color:var(--acc)}}
.bnav{{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 18px}}.back{{display:inline-block;padding:9px 15px;border:1px solid #30363d;border-radius:10px;background:#161b22;color:#e6edf3;font-size:14px;font-weight:600;text-decoration:none;cursor:pointer;font-family:inherit}}.back:hover{{border-color:#a78bfa;color:#a78bfa}}.bnav .print{{margin-left:auto}}@media print{{.bnav{{display:none}}}}header{{border-bottom:3px solid var(--acc);padding-bottom:14px;margin-bottom:24px}}header b{{font-size:13px;letter-spacing:.14em;color:var(--acc)}}h1{{margin:6px 0 2px;font-size:30px}}header p{{color:var(--muted);margin:0}}
h2{{font-size:18px;margin:26px 0 8px;border-left:4px solid var(--acc);padding-left:10px}}li{{margin:6px 0}}li span{{color:var(--muted);font-size:13px}}
table{{width:100%;border-collapse:collapse}}td,th{{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line)}}footer{{margin-top:36px;color:var(--muted);font-size:13px}}.bar{{display:flex;gap:12px;margin-bottom:18px}}
@media print{{.bar{{display:none}}}}</style></head><body>
<div class="bar"><a href="index.html">← AI Threat Watch</a><a href="#" onclick="print();return false">Print / PDF</a></div>
<div class="bnav"><a class="back" href="./">← Dashboard</a><a class="back" href="brief/">🗂 Past briefs</a><a class="back" href="retro/">📅 Monthly retrospectives</a><button class="back print" onclick="print()">Print / PDF</button></div><header><b>AI THREAT WATCH · WEEKLY BRIEF</b><h1>{start} – {end}</h1><p>AI × cybersecurity, worldwide · generated automatically from professional sources</p></header>
{body or '<p>No AI security story this week.</p>'}
<footer>AI Threat Watch · https://aithreatwatch.net · sister site: ExploitWatch https://exploitwatch.net</footer></body></html>"""
    (out / "brief.html").write_text(page, encoding="utf-8")
    try:
        archive_brief(page, Path(__file__).resolve().parent, out, NOW, "AI Threat Watch")
    except Exception as e:  # noqa: BLE001
        print("archive brief :", e)
    md = [f"**{start} – {end}** · AI × cybersecurity, worldwide.", ""]
    if cv:
        md += ["## Critical flaws in AI tools", ""] + ([f"_Also this week: " + ", ".join(f"{n} more in {p}" for p, n in more.items()) + "._", ""] if more else []) + [f"- **[{c['cve']}](https://nvd.nist.gov/vuln/detail/{c['cve']})** · {c['product']} · CVSS {c['cvss']}" + (" · **exploited**" if c["exploited"] else "") for c in cv[:10]] + [""]
    for t, L in secs:
        if L:
            md += [f"## {t}", ""] + [f"- [{s['title']}]({s['link']}) · {', '.join(s['sources'][:2])}" for s in L] + [""]
    md += ["---", "Live, every hour: [AI Threat Watch](https://aithreatwatch.net/) · all cyber threats: [ExploitWatch](https://exploitwatch.net/)"]
    (out / "brief.md").write_text("\n".join(md), encoding="utf-8")
    try:
        archive_md("\n".join(md), Path(__file__).resolve().parent, NOW, "AI Threat Watch")
    except Exception as e:  # noqa: BLE001
        print("archive md :", e)
    send(out, cfg)


def send(out: Path, cfg: dict) -> None:
    key = os.environ.get("BUTTONDOWN_API_KEY")
    nl = cfg.get("newsletter") or {}
    if not key or NOW.weekday() != int(nl.get("weekday", 0)) or NOW.hour < int(nl.get("hour_utc", 6)):
        return   # le jour prévu, à partir de l'heure prévue ; une exécution manquée est rattrapée l'heure suivante
    hdr = {"Authorization": f"Token {key}", "Content-Type": "application/json"}
    try:
        # déjà envoyé cette semaine ? (évite un double envoi si le site tourne plusieurs fois)
        prev = requests.get("https://api.buttondown.com/v1/emails", headers=hdr, timeout=60, params={"ordering": "-creation_date"})
        prev.raise_for_status()
        for e in (prev.json().get("results") or [])[:5]:
            d = (e.get("creation_date") or e.get("publish_date") or "")[:10]
            if d and (NOW.date() - dt.date.fromisoformat(d)).days < 5:
                print("newsletter already sent this week")
                return
        r = requests.post("https://api.buttondown.com/v1/emails", headers=hdr, timeout=60,
                          json={"subject": f"AI Threat Watch weekly · {NOW.strftime('%d %b %Y')}",
                                "body": (out / "brief.md").read_text(encoding="utf-8"), "status": "draft"})
        r.raise_for_status()
        requests.post(f"https://api.buttondown.com/v1/emails/{r.json()['id']}/publish", headers=hdr, json={}, timeout=60).raise_for_status()
        print("newsletter sent")
    except Exception as e:  # noqa: BLE001
        print(f"newsletter error: {str(e)[:200]}")


def archive_brief(page: str, root, out, now, title: str) -> None:
    """Garde une copie du brief par semaine ISO (data/briefs/AAAA-Wss.html) et publie brief/ (archives)."""
    import shutil
    from pathlib import Path
    d = Path(root) / "data" / "briefs"
    d.mkdir(parents=True, exist_ok=True)
    y, w, _ = now.isocalendar()
    f = d / f"{y}-W{w:02d}.html"
    if not f.exists() and not (now.weekday() == 0 and now.hour < 6):
        f.write_text(page.replace('href="./"', 'href="../"').replace('href="brief/"', 'href="./"'), encoding="utf-8")
    files = sorted(d.glob("*-W*.html"), reverse=True)
    ob = Path(out) / "brief"
    ob.mkdir(parents=True, exist_ok=True)
    for x in files:
        shutil.copy(x, ob / x.name)
    import datetime as _dt
    def label(stem):
        yy, ww = stem.split("-W")
        mon = _dt.date.fromisocalendar(int(yy), int(ww), 1)
        return f"Week {int(ww)} · {mon.strftime('%d %b %Y')} – {(mon + _dt.timedelta(days=6)).strftime('%d %b %Y')}"
    items = "".join(f'<li><a href="{x.name}">{label(x.stem)}</a></li>' for x in files)
    (ob / "index.html").write_text(f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Past briefs · {title}</title><meta name="description" content="Archive of the {title} weekly briefs.">
<style>body{{background:#0a0d12;color:#e6edf3;font:16px/1.6 Inter,Segoe UI,Arial,sans-serif;max-width:760px;margin:40px auto;padding:0 20px}}
a{{color:#a78bfa}}h1{{font-size:30px;margin:6px 0 20px}}ul{{list-style:none;padding:0}}li{{margin:8px 0}}li a{{display:block;padding:14px 16px;border:1px solid #30363d;border-radius:12px;background:#111823;color:#e6edf3;text-decoration:none;font-weight:600}}li a:hover{{border-color:#a78bfa}}.nav{{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 18px}}.b{{display:inline-block;padding:8px 14px;border:1px solid #30363d;border-radius:10px;background:#161b22;color:#e6edf3;font-size:14px;text-decoration:none}}.b:hover{{border-color:#a78bfa;color:#a78bfa}}</style></head><body>
<p class="nav"><a class="b" href="../">← Dashboard</a><a class="b" href="../brief.html">This week</a><a class="b" href="../retro/">📅 Monthly retrospectives since 2023</a></p><h1>Past briefs · {title}</h1>
<ul>{items or '<li>No archived brief yet.</li>'}</ul></body></html>""", encoding="utf-8")


def archive_md(md: str, root, now, title: str) -> None:
    """Copie lisible sur GitHub (Markdown) du brief de la semaine + index README.md."""
    from pathlib import Path
    import datetime as _dt
    d = Path(root) / "data" / "briefs"
    d.mkdir(parents=True, exist_ok=True)
    y, w, _ = now.isocalendar()
    f = d / f"{y}-W{w:02d}.md"
    if not f.exists() and not (now.weekday() == 0 and now.hour < 6):
        f.write_text(md, encoding="utf-8")
    rows = []
    for x in sorted(d.glob("*-W*.md"), reverse=True):
        yy, ww = x.stem.split("-W")
        mon = _dt.date.fromisocalendar(int(yy), int(ww), 1)
        rows.append(f"- [Week {int(ww)} · {mon.strftime('%d %b %Y')} – {(mon + _dt.timedelta(days=6)).strftime('%d %b %Y')}]({x.name})")
    (d / "README.md").write_text(f"# {title} · weekly briefs\n\nOne file per ISO week, archived automatically.\n\n" + "\n".join(rows) + "\n", encoding="utf-8")
