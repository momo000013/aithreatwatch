"""Construit le site statique AI Threat Watch : content/posts/*.md -> _site/."""
from __future__ import annotations

import datetime as dt
import html
import json
import re
import shutil
import time
from email.utils import format_datetime
from pathlib import Path

import markdown
import yaml

ROOT = Path(__file__).parent
OUT = ROOT / "_site"
CFG = yaml.safe_load((ROOT / "config.yaml").read_text(encoding="utf-8"))
esc = html.escape


def load_posts() -> list[dict]:
    posts = []
    for p in sorted((ROOT / "content" / "posts").glob("*.md")):
        raw = p.read_text(encoding="utf-8")
        m = re.match(r"^---\n(.*?)\n---\n(.*)$", raw, re.S)
        meta, body = (yaml.safe_load(m.group(1)), m.group(2)) if m else ({}, raw)
        if meta.get("draft"):
            continue
        slug = re.sub(r"^\d{4}-\d{2}-\d{2}-", "", p.stem)
        date = meta.get("date") or dt.date.today()
        posts.append({"slug": slug, "title": meta.get("title", slug), "date": str(date),
                      "tags": meta.get("tags") or [], "summary": meta.get("summary", ""),
                      "html": markdown.markdown(body, extensions=["fenced_code", "tables", "toc"])})
    return sorted(posts, key=lambda x: x["date"], reverse=True)


def page(title: str, body: str, desc: str = "", notes_link: bool = True, root: str = "") -> str:
    name = CFG["name"]
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(title)}</title><meta name="description" content="{esc(desc or CFG['tagline'])}">
<link rel="alternate" type="application/rss+xml" title="{esc(name)}" href="{root}feed.xml">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%230b0f14'/%3E%3Cpath d='M9 22V10h5a4 4 0 010 8H9m8 4l6-12m0 12l-6-12' stroke='%2322d3ee' stroke-width='2.4' fill='none'/%3E%3C/svg%3E">
<link rel="stylesheet" href="{root}style.css"></head><body>
<header class="top"><a class="brand" href="{root}index.html"><span class="logo">C<b>X</b></span>{esc(name)}</a>
<nav><a href="{root}index.html#news">Latest</a><a href="{root}index.html#cves">AI CVEs</a><a href="{root}index.html#guides">Guidance</a><a href="{root}index.html#tools">Tools</a>{f'<a href="{root}index.html#notes">Notes</a>' if notes_link else ''}</nav></header>
<main>{body}</main>
<footer>{esc(name)} · <a href="mailto:{esc(CFG['contact'])}">{esc(CFG['contact'])}</a></footer>
</body></html>"""


GUIDES = [
    ("OWASP Top 10 for LLM Applications", "https://genai.owasp.org/llm-top-10/", "The reference list of risks for LLM apps: prompt injection, data leakage, excessive agency…"),
    ("OWASP Top 10 for Agentic Applications", "https://genai.owasp.org/", "Risks specific to autonomous AI agents and tool use."),
    ("MITRE ATLAS", "https://atlas.mitre.org/", "ATT&CK-style matrix of real attack techniques against AI systems."),
    ("AI Incident Database", "https://incidentdatabase.ai/", "Public catalogue of real-world AI incidents and harms."),
    ("MIT AI Risk Repository", "https://airisk.mit.edu/", "Structured list of AI risks collected from research and policy work."),
    ("OECD AI Incidents Monitor", "https://oecd.ai/en/incidents", "AI incidents and hazards reported in the news, worldwide."),
    ("huntr", "https://huntr.com/", "Bug bounty platform for vulnerabilities in open-source AI and ML projects."),
    ("NIST AI Risk Management Framework", "https://www.nist.gov/itl/ai-risk-management-framework", "Governance framework to map, measure and manage AI risk."),
    ("NCSC (UK) · Guidelines for secure AI system development", "https://www.ncsc.gov.uk/collection/guidelines-secure-ai-system-development", "Joint guidance from 20+ agencies on building AI systems securely."),
    ("Swiss NCSC · AI agents", "https://www.bacs.admin.ch/en/hot-topics", "Switzerland's National Cyber Security Centre: first confirmed AI-agent attacks and advice."),
]
TOOLS = [
    ("garak", "https://github.com/NVIDIA/garak", "LLM vulnerability scanner (NVIDIA): jailbreaks, prompt injection, data leakage."),
    ("PyRIT", "https://github.com/Azure/PyRIT", "Microsoft's red-teaming framework for generative AI systems."),
    ("promptfoo", "https://github.com/promptfoo/promptfoo", "Test and red-team LLM apps and agents in CI."),
    ("Giskard", "https://github.com/Giskard-AI/giskard", "Open-source scanner for LLM and ML model weaknesses."),
    ("ModelScan", "https://github.com/protectai/modelscan", "Detects malicious code hidden in model files (pickle, H5, SavedModel)."),
    ("Microsoft AI Red Team guidance", "https://learn.microsoft.com/en-us/security/ai-red-team/", "How Microsoft red-teams AI: methods and lessons."),
]


def ago(iso: str) -> str:
    try:
        d = NOW - dt.datetime.fromisoformat(iso.replace("Z", "+00:00"))
    except ValueError:
        return ""
    h = int(d.total_seconds() // 3600)
    return "just now" if h < 1 else f"{h} h ago" if h < 24 else "yesterday" if h < 48 else f"{h // 24} days ago"


NOW = dt.datetime.now(dt.timezone.utc)


def ai_page() -> str:
    path = ROOT / "data" / "ai.json"
    d = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"stories": [], "cves": [], "sources": []}
    st, cv = d["stories"], d["cves"]
    week = [s for s in st if (NOW - dt.datetime.fromisoformat(s["date"].replace("Z", "+00:00"))).days < 7]
    expl = [c for c in cv if c["exploited"]]
    crit = [c for c in cv if (c["cvss"] or 0) >= 9]
    lab = {"attack": "Attack", "vuln": "Vulnerability", "policy": "Policy", "research": "Research"}
    items = "".join(f'''<a class="story" data-t="{s["topic"]}" href="{esc(s["link"])}" target="_blank" rel="noopener">
<span class="pill {s["topic"]}">{lab[s["topic"]]}</span>{'<span class="pill ch">CH</span>' if s.get("swiss") else ''}
<h3>{esc(s["title"])}</h3><p>{esc(s["summary"])}</p><span class="meta">{esc(", ".join(s["sources"]))} · {ago(s["date"])}</span></a>''' for s in st[:80])
    rows = "".join(f'''<tr class="{'x' if c["exploited"] else ''}"><td><a href="https://nvd.nist.gov/vuln/detail/{c["cve"]}" target="_blank" rel="noopener">{c["cve"]}</a>{' <span class="pill attack">exploited</span>' if c["exploited"] else ''}</td>
<td><b>{esc(c["product"])}</b><div class="dim">{esc(c["desc"])}</div></td><td class="n"><span class="sev s{int(c["cvss"] or 0)}">{c["cvss"] if c["cvss"] is not None else "–"}</span></td><td class="n">{c["published"]}</td></tr>''' for c in cv[:40])
    cards = lambda L: "".join(f'<a class="card" href="{esc(u)}" target="_blank" rel="noopener"><h3>{esc(n)} ↗</h3><p>{esc(t)}</p></a>' for n, u, t in L)
    return f'''<section class="hero"><p class="eyebrow"><span class="dot"></span> Live · updated every hour</p><h1>AI Threat Watch</h1>
<p class="lede">How AI is attacked and how attackers use AI: agent-driven intrusions, prompt injection, vulnerable AI tools, deepfake fraud. Worldwide, from professional sources only.</p>
<div class="kpis"><div><b>{len(week)}</b><span>AI security stories · 7 days</span></div><div><b>{len(cv)}</b><span>CVEs in AI tools · 30 days</span></div>
<div><b>{len(crit)}</b><span>critical (CVSS ≥ 9)</span></div><div><b>{len(expl)}</b><span>exploited in the wild</span></div></div></section>
<section id="news"><div class="head"><h2>Latest</h2><div class="chips" id="chips"><button data-t="all" class="on">All</button><button data-t="attack">Attacks</button><button data-t="vuln">Vulnerabilities</button><button data-t="policy">Policy</button><button data-t="research">Research</button></div></div>
<div class="stories" id="stories">{items or '<p class="dim">Collecting…</p>'}</div></section>
<section id="cves"><h2>Vulnerabilities in AI tools · 30 days</h2><p class="dim">LangChain, Langflow, Ollama, vLLM, MLflow, ComfyUI, Open WebUI, MCP servers, Copilot and more (NIST NVD). Exploited ones come first.</p>
<div class="tw"><table><thead><tr><th>CVE</th><th>Product · description</th><th class="n">CVSS</th><th class="n">Published</th></tr></thead><tbody>{rows or '<tr><td colspan="4" class="dim">No CVE yet.</td></tr>'}</tbody></table></div></section>
<section id="guides"><h2>Frameworks &amp; guidance</h2><div class="cards">{cards(GUIDES)}</div></section>
<section id="tools"><h2>Test your AI</h2><p class="dim">Open-source tools to red-team and scan LLM apps and models (authorised testing only).</p><div class="cards">{cards(TOOLS)}</div></section>
<section id="more"><h2>More threat intelligence</h2><div class="cards"><a class="card" href="https://exploitwatch.net/" target="_blank" rel="noopener"><h3>ExploitWatch ↗</h3><p>Exploited vulnerabilities, zero-days, ransomware, breaches and live attacks, Switzerland and worldwide.</p></a></div></section>
<p class="dim small">Updated {ago(d.get("generated", NOW.isoformat()))} · Sources: {esc(", ".join(x["name"] for x in d["sources"] if x.get("ok")))} · NIST NVD.</p>
<script>document.querySelectorAll('#chips button').forEach(b=>b.onclick=()=>{{document.querySelectorAll('#chips button').forEach(x=>x.classList.toggle('on',x===b));document.querySelectorAll('#stories .story').forEach(s=>s.hidden=b.dataset.t!=='all'&&s.dataset.t!==b.dataset.t)}})</script>'''


def build() -> None:
    if OUT.exists():
        shutil.rmtree(OUT)
    shutil.copytree(ROOT / "site", OUT)
    posts = load_posts()
    launched = CFG.get("launched") and posts
    import render_ai
    try:   # gabarit commun : dernière version de la feuille de style d'ExploitWatch
        import urllib.request
        # sans nom de programme, Cloudflare répond 403 et la copie de secours restait en ligne sans que rien ne le dise (31.12.2026)
        css = urllib.request.urlopen(urllib.request.Request(f"https://exploitwatch.net/style.css?v={int(time.time())}", headers={"User-Agent": "Mozilla/5.0 (ThreatWatch build)"}), timeout=20).read()
        if len(css) < 5000 or b"--panel" not in css or b".sec-head" not in css:
            raise ValueError(f"unexpected style sheet, {len(css)} bytes")
        (OUT / "ew.css").write_bytes(css)
        print(f"ew.css: live copy, {len(css)} bytes")
    except Exception as e:  # noqa: BLE001
        print(f"::warning title=ew.css::live style sheet not read ({e}), backup copy used")
    (OUT / "index.html").write_text(render_ai.render(ROOT / "data" / "ai.json", CFG), encoding="utf-8")
    try:   # prépublications arXiv : relues au passage suivant, car le flux d'arXiv est vide certains jours
        _p = json.loads((ROOT / "data" / "ai.json").read_text(encoding="utf-8")).get("papers") or []
        (OUT / "papers.json").write_text(json.dumps(_p, ensure_ascii=False), encoding="utf-8")
    except Exception as e:  # noqa: BLE001
        print(f"papers.json : {e}")
    try:   # dashboard ; une erreur ici ne bloque jamais le site
        import dash_ai
        dash_ai.write(json.loads((ROOT / "data" / "ai.json").read_text(encoding="utf-8")), OUT, render_ai.themes)
    except Exception as e:  # noqa: BLE001
        print(f"dashboard : {e}")
    import brief_ai
    brief_ai.build(ROOT / "data" / "ai.json", OUT, CFG)
    try:
        import owasp_ai
        owasp_ai.build(ROOT / "data" / "ai.json", OUT)
    except Exception as e:  # noqa: BLE001
        print(f"page risques : {e}")
    try:
        import cloud_ai
        cloud_ai.build(ROOT / "data" / "ai.json", OUT)
    except Exception as e:  # noqa: BLE001
        print(f"page services IA : {e}")
    try:   # registre des attaques IA (jamais effacé)
        import register_ai
        register_ai.build(ROOT / "data" / "ai.json", OUT, ROOT)
    except Exception as e:  # noqa: BLE001
        print(f"registre IA : {e}")
    try:   # fiche ARTEX : derniers cas du registre
        import artex_page
        artex_page.build(ROOT, OUT)
    except Exception as e:  # noqa: BLE001
        print(f"fiche ARTEX : {e}")
    try:   # résumé léger pour la page d'entrée commune (thethreatwatch.com)
        import datetime as _dt
        ai = json.loads((ROOT / "data" / "ai.json").read_text(encoding="utf-8"))
        now = _dt.datetime.now(_dt.timezone.utc)
        d30 = (now - _dt.timedelta(days=29)).strftime("%Y-%m-%d")   # failles : dates sans heure, 30 dates avec aujourd'hui
        t30 = (_dt.datetime.fromisoformat(ai["generated"].replace("Z", "+00:00")) - _dt.timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")   # même fenêtre que le dashboard
        d7 = (_dt.datetime.fromisoformat(ai["generated"].replace("Z", "+00:00")) - _dt.timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")   # 7 × 24 h, comme le dashboard
        cves = ai.get("cves") or []
        st = sorted(ai.get("stories") or [], key=lambda x: x.get("date", ""), reverse=True)
        summary = {"site": "AI Threat Watch", "url": "https://aithreatwatch.net/", "generated": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                   "kpis": [{"label": "New flaws in AI tools · 30 d", "value": sum(1 for c in cves if c.get("published", "") >= d30)},
                            {"label": "AI flaws exploited in the wild", "value": sum(1 for c in cves if c.get("exploited"))},
                            {"label": "AI security stories · 7 d", "value": sum(1 for x in st if x.get("date", "") >= d7)},
                            {"label": "Documented AI attack cases", "value": len(ai.get("atlas") or []) or None}],
                   "stories": [{"title": x["title"], "link": x["link"], "date": x.get("date", "")[:10]} for x in st[:4]],
                   "brief": "https://aithreatwatch.net/brief.html"}
        EUR = set("AL AD AT BA BE BG BY CH CY CZ DE DK EE ES FI FR GB GR HR HU IE IS IT LI LT LU LV MC MD ME MK MT NL NO PL PT RO RS SE SI SK SM UA XK".split())
        d14 = (now - _dt.timedelta(days=14)).strftime("%Y-%m-%d")
        att = [x for x in st if x.get("topic") == "attack" and x.get("date", "") >= d14]
        it_ = lambda x: {"title": x["title"], "link": x["link"], "date": x.get("date", "")[:10], "cc": (x.get("cc") or [])[:3], "role": x.get("ai_role")}
        regs = {"na": {"US", "CA"}, "me": set("TR IL AE SA IR QA".split()), "oc": {"AU", "NZ"}, "as": set("CN JP KR IN SG TW HK ID TH VN MY PH PK BD LK NP KZ KH MM".split()), "af": set("ZA NG EG MA LY KE DZ TN GH CI SN CM ET TZ UG RW AO MU ZM ZW".split()),
                "la": set("MX BR AR CL CO PE VE EC UY PY BO GT CR PA DO CU".split())}
        summary["attacks"] = {"ch": [it_(x) for x in att if "CH" in (x.get("cc") or [])][:5],
                              "eu": [it_(x) for x in att if set(x.get("cc") or []) & EUR][:5],
                              "world": [it_(x) for x in att][:5],
                              **{k: [it_(x) for x in att if set(x.get("cc") or []) & v][:5] for k, v in regs.items()}}
        cv = lambda c: {"cve": c["cve"], "what": c.get("product", ""), "cvss": c.get("cvss"),
                        "epss": round(c["epss"] * 100, 1) if isinstance(c.get("epss"), (int, float)) else None,
                        "date": c.get("published", ""), "exploited": bool(c.get("exploited"))}
        from collections import Counter as _C
        summary["map"] = dict(_C(cc for x in st if x.get("date", "") >= t30 and x.get("topic") == "attack" for cc in set(x.get("cc") or [])))
        import dash_ai
        summary["dash"] = dash_ai.spark(ai)
        summary["cves"] = {"exploited": [cv(c) for c in sorted((c for c in cves if c.get("exploited")), key=lambda c: c.get("published", ""), reverse=True)[:5]],
                           "dangerous": [cv(c) for c in sorted(cves, key=lambda c: (c.get("epss") or 0, c.get("cvss") or 0), reverse=True)[:5]],
                           "new_critical": [cv(c) for c in sorted((c for c in cves if (c.get("cvss") or 0) >= 9), key=lambda c: c.get("published", ""), reverse=True)[:5]]}
        import alerts_ai   # alertes seules, reprises par The Threat Watch
        (OUT / "alerts.json").write_text(json.dumps({"generated": ai.get("generated"), "items": alerts_ai.build(ai, dt.datetime.fromisoformat(ai["generated"].replace("Z", "+00:00")))},
                                                    ensure_ascii=False), encoding="utf-8")
        (OUT / "summary.json").write_text(json.dumps(summary, ensure_ascii=False), encoding="utf-8")
        top_ai(cves, now)
        last = now.year - 1
        if not (ROOT / "site" / "top" / f"{last}.html").exists():   # année finie : liste figée une fois, puis gardée par le workflow
            top_ai(cves, now, last, ai.get("nvd_errors") == 0)
    except Exception as e:  # noqa: BLE001
        print(f"summary.json : {e}")
    (OUT / "notes").mkdir(exist_ok=True)
    for p in posts:
        art = f'<article class="post"><p class="d">{p["date"]} · {" ".join("#" + esc(t) for t in p["tags"])}</p><h1>{esc(p["title"])}</h1>{p["html"]}<p><a href="../index.html#notes">← All notes</a></p></article>'
        (OUT / "notes" / f"{p['slug']}.html").write_text(page(f"{p['title']} · {CFG['name']}", art, p["summary"], root="../"), encoding="utf-8")
    base = CFG["url"].rstrip("/")
    items = "".join(f"<item><title>{esc(p['title'])}</title><link>{base}/notes/{p['slug']}.html</link>"
                    f"<guid>{base}/notes/{p['slug']}.html</guid><pubDate>{format_datetime(dt.datetime.fromisoformat(p['date']).replace(tzinfo=dt.timezone.utc))}</pubDate>"
                    f"<description>{esc(p['summary'])}</description></item>" for p in posts)
    (OUT / "feed.xml").write_text(f"<?xml version='1.0' encoding='UTF-8'?><rss version='2.0'><channel><title>{esc(CFG['name'])}</title>"
                                  f"<link>{base}/</link><description>{esc(CFG['tagline'])}</description>{items}</channel></rss>", encoding="utf-8")
    urls = [base + "/", base + "/dashboard.html"] + [f"{base}/notes/{p['slug']}.html" for p in posts]
    (OUT / "sitemap.xml").write_text("<?xml version='1.0' encoding='UTF-8'?><urlset xmlns='http://www.sitemaps.org/schemas/sitemap/0.9'>"
                                     + "".join(f"<url><loc>{u}</loc></url>" for u in urls) + "</urlset>", encoding="utf-8")
    (OUT / "robots.txt").write_text(f"User-agent: *\nAllow: /\nSitemap: {base}/sitemap.xml\n", encoding="utf-8")
    print(f"{len(posts)} note(s) published -> {OUT}")


TOP_CSS = """body{background:#0a0d12;color:#e6edf3;font:15px/1.6 Inter,Segoe UI,Arial,sans-serif;max-width:1040px;margin:0 auto;padding:32px 20px 60px}
a{color:#a78bfa;text-decoration:none}a:hover{text-decoration:underline}header{border-bottom:2px solid #7c3aed;padding-bottom:14px;margin-bottom:18px}
header b{font:600 13px JetBrains Mono,Consolas,monospace;letter-spacing:.1em;color:#a78bfa}h1{font-size:34px;margin:6px 0 4px}h2{font-size:20px;margin:30px 0 10px;border-left:4px solid #7c3aed;padding-left:10px}
.mut{color:#8b949e}.nav{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 18px}.nav a{padding:8px 14px;border:1px solid #30363d;border-radius:10px;background:#161b22;color:#e6edf3;font-size:14px}
table{width:100%;border-collapse:collapse;font-size:14.5px}td,th{padding:9px 7px;border-bottom:1px solid #1f2630;text-align:left;vertical-align:top}
th{color:#8b949e;font:600 12px JetBrains Mono,Consolas,monospace;text-transform:uppercase}td.n{font:700 18px Inter,sans-serif;color:#a78bfa;width:34px}
.cve{font:600 14px JetBrains Mono,Consolas,monospace}.sev{font:600 12px JetBrains Mono,monospace;padding:1px 7px;border-radius:6px;border:1px solid}
.c{color:#ff7b72}.h{color:#f0883e}.m{color:#d29922}.l{color:#8b949e}.rw{font:11px JetBrains Mono,monospace;color:#ff7b72;border:1px solid #ff7b7266;border-radius:5px;padding:0 5px;margin-left:6px}
.img{display:block;max-width:420px;width:100%;border:1px solid #30363d;border-radius:12px;margin:10px 0}.box{background:#121821;border:1px solid #222c39;border-radius:12px;padding:14px 18px;margin:16px 0}
footer{margin-top:40px;color:#8b949e;font-size:13px}
@media(max-width:640px){table{display:block;overflow-x:auto}h1{font-size:26px}}"""



def zwmark(tag: str) -> str:
    """Marqueur invisible (caractères de largeur nulle) pour reconnaître nos textes copiés."""
    return "\u2060" + "".join("\u200b" if b == "0" else "\u200c" for ch in tag.encode() for b in format(ch, "08b")) + "\u2060"

def top_ai(cves, now, year=None, complete=True):
    """Top 15 des failles des outils d'IA de l'année : exploitées (CISA KEV) d'abord, puis EPSS et CVSS."""
    y = str(year or now.year)
    fresh = f"Updated daily · {now.strftime('%d %b %Y')}" if y == now.strftime("%Y") else f"Final list for {y}"
    pool = [c for c in cves if str(c.get("published", "")).startswith(y)]
    for c in pool:
        e = c.get("epss") if isinstance(c.get("epss"), (int, float)) else 0
        c["_s"] = (30 if c.get("exploited") else 0) + e * 50 + (c.get("cvss") or 0) * 2
    pool.sort(key=lambda c: c["_s"], reverse=True)
    allx = [{"rank": i + 1, "cve": c["cve"], "vendor": "", "product": c.get("product", ""), "name": (c.get("desc") or "")[:180],
             "published": c.get("published", ""), "cvss": c.get("cvss"),
             "epss": round(c["epss"] * 100, 1) if isinstance(c.get("epss"), (int, float)) else None, "exploited": bool(c.get("exploited"))}
            for i, c in enumerate(pool)]
    data = {"year": int(y), "site": "AI Threat Watch", "url": f"https://aithreatwatch.net/top/{y}.html", "updated": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "complete": complete, "pool": len(pool), "exploited": sum(1 for x in allx if x["exploited"]), "items": allx[:15], "all": allx}
    d = OUT / "top"
    d.mkdir(exist_ok=True)
    (d / f"{y}.json").write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")

    def sev(v):
        if v is None:
            return '<span class="mut">–</span>'
        k = "c" if v >= 9 else "h" if v >= 7 else "m" if v >= 4 else "l"
        return f'<span class="sev {k}">{v:.1f}</span>'

    def tr(x):
        return (f'<tr data-v="{esc((x["product"] + " " + x["cve"]).lower())}"><td class="n">{x["rank"]}</td><td><a class="cve" href="https://nvd.nist.gov/vuln/detail/{esc(x["cve"])}">{esc(x["cve"])}</a>'
                f'{"<span class=rw>exploited</span>" if x["exploited"] else ""}<br><b>{esc(x["product"])}</b><br><span class="mut">{esc(x["name"])}</span></td>'
                f'<td>{sev(x["cvss"])}</td><td class="mut">{x["epss"] if x["epss"] is not None else "–"}{" %" if x["epss"] is not None else ""}</td><td class="mut">{esc(x["published"])}</td></tr>')
    head = "<tr><th>#</th><th>Vulnerability</th><th>CVSS</th><th>EPSS</th><th>Published</th></tr>"
    top = "".join(tr(x) for x in allx[:15])
    rest = "".join(tr(x) for x in allx[15:])
    page = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Top 15 most dangerous flaws in AI tools · {y} · AI Threat Watch</title>
<meta name="description" content="The 15 most dangerous vulnerabilities found in AI tools in {y} (LangChain, Ollama, MCP servers, vLLM…), from NIST NVD, CISA KEV and FIRST EPSS. {'Updated daily' if fresh.startswith('Updated') else fresh}.">
<link rel="canonical" href="https://aithreatwatch.net/top/{y}.html"><meta property="og:title" content="Top 15 most dangerous flaws in AI tools · {y}">
<meta property="og:image" content="https://aithreatwatch.net/top/{y}.png"><meta name="twitter:card" content="summary_large_image"><style>{TOP_CSS}</style></head><body>
<div class="nav"><a href="../">← Dashboard</a><a href="../retro/">📅 Monthly retrospectives</a><a href="https://thethreatwatch.com/">The Threat Watch</a><a href="https://exploitwatch.net/top/{y}.html">All software · top {y}</a></div>
<header><b>AI THREAT WATCH</b><h1>Top 15 most dangerous flaws in AI tools · {y}</h1>
<p class="mut">Out of {data['pool']} vulnerabilities published in {y} in tracked AI tools, {data['exploited']} confirmed as exploited in the wild. {fresh}.</p></header>
<img class="img" src="{y}.png" alt="Top 15 AI tool vulnerabilities {y}"><p><a href="{y}.png" download>Download the image</a> · <a href="{y}.txt">Text version</a></p>
<table>{head}{top}</table>
<details class="box" id="all"><summary style="cursor:pointer;font-weight:600">Show all {data['pool']} AI-tool vulnerabilities of {y} · search by product (LangChain, Ollama…)</summary>
<p><input id="q" placeholder="Filter: product or CVE" style="width:100%;max-width:420px;padding:9px 12px;border-radius:10px;border:1px solid #30363d;background:#0d1117;color:#e6edf3;font:14px Inter,sans-serif"> <span id="qn" class="mut"></span></p>
<table id="allt">{head}{top}{rest}</table></details>
<script>const q=document.getElementById('q'),rows=[...document.querySelectorAll('#allt tr[data-v]')],n=document.getElementById('qn');
function f(){{const v=q.value.trim().toLowerCase();let k=0;rows.forEach(r=>{{const s=!v||r.dataset.v.includes(v);r.style.display=s?'':'none';k+=s}});n.textContent=v?k+' match'+(k==1?'':'es'):''}}
q.addEventListener('input',f);</script>
<div class="box"><h2 style="margin-top:4px">How this list is built</h2><p>All vulnerabilities published in {y} by <a href="https://nvd.nist.gov/">NIST NVD</a> and the <a href="https://github.com/advisories">GitHub Advisory Database</a> for the AI tools we track. Score: +30 when listed in the <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">CISA KEV</a> catalogue (exploited in the wild), + EPSS probability of exploitation (<a href="https://www.first.org/epss/">FIRST</a>) × 50, + CVSS severity × 2.</p>
<p class="mut">This product uses the NVD API but is not endorsed or certified by the NVD. EPSS data © FIRST.</p></div>
<footer><span style="display:none" data-ref="ttw-ai-top{y}">ttw-ai-top{y}</span>AI Threat Watch · <a href="https://aithreatwatch.net/">aithreatwatch.net</a> · <a href="https://thethreatwatch.com/">The Threat Watch</a> · <a href="../privacy.html">Privacy</a></footer></body></html>"""
    (d / f"{y}.html").write_text(page, encoding="utf-8")
    lines = [f"The 15 most dangerous flaws in AI tools · {y}" + zwmark(f"ttw-ai-top{y}"), "",
             f"{data['pool']} vulnerabilities were published {'this year' if fresh.startswith('Updated') else 'in ' + y} in AI tools (LangChain, Ollama, MCP servers, vLLM…). The 15 to patch first:", ""]
    for x in allx[:15]:
        lines.append(f"{x['rank']}. {x['cve']} · {x['product']}" + (f" · CVSS {x['cvss']:.1f}" if x["cvss"] else "") + (" · exploited" if x["exploited"] else ""))
    lines += ["", "From NIST NVD, CISA KEV and FIRST EPSS. Method and live list:", data["url"], "", "#AIsecurity #LLM #cybersecurity #CVE #promptinjection"]
    (d / f"{y}.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    build()

