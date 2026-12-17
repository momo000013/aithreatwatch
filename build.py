"""Construit le site statique AI Threat Watch : content/posts/*.md -> _site/."""
from __future__ import annotations

import datetime as dt
import html
import json
import re
import shutil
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
<footer>{esc(name)} · <a href="mailto:{esc(CFG['contact'])}">{esc(CFG['contact'])}</a> · <a href="{root}feed.xml">RSS</a></footer>
</body></html>"""


GUIDES = [
    ("OWASP Top 10 for LLM Applications", "https://genai.owasp.org/llm-top-10/", "The reference list of risks for LLM apps: prompt injection, data leakage, excessive agency…"),
    ("OWASP Top 10 for Agentic Applications", "https://genai.owasp.org/", "Risks specific to autonomous AI agents and tool use."),
    ("MITRE ATLAS", "https://atlas.mitre.org/", "ATT&CK-style matrix of real attack techniques against AI systems."),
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
        css = urllib.request.urlopen("https://exploitwatch.net/style.css", timeout=20).read()
        if len(css) > 5000:
            (OUT / "ew.css").write_bytes(css)
    except Exception:  # noqa: BLE001
        pass
    (OUT / "index.html").write_text(render_ai.render(ROOT / "data" / "ai.json", CFG), encoding="utf-8")
    import brief_ai
    brief_ai.build(ROOT / "data" / "ai.json", OUT, CFG)
    try:   # résumé léger pour la page d'entrée commune (thethreatwatch.com)
        import datetime as _dt
        ai = json.loads((ROOT / "data" / "ai.json").read_text(encoding="utf-8"))
        now = _dt.datetime.now(_dt.timezone.utc)
        d30 = (now - _dt.timedelta(days=30)).strftime("%Y-%m-%d")
        d7 = (now - _dt.timedelta(days=7)).strftime("%Y-%m-%d")
        cves = ai.get("cves") or []
        st = sorted(ai.get("stories") or [], key=lambda x: x.get("date", ""), reverse=True)
        summary = {"site": "AI Threat Watch", "url": "https://aithreatwatch.net/", "generated": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                   "kpis": [{"label": "New flaws in AI tools · 30 d", "value": sum(1 for c in cves if c.get("published", "") >= d30)},
                            {"label": "AI flaws exploited in the wild", "value": sum(1 for c in cves if c.get("exploited"))},
                            {"label": "AI security stories · 7 d", "value": sum(1 for x in st if x.get("date", "") >= d7)},
                            {"label": "Documented AI attack cases", "value": len(ai.get("atlas") or []) or None}],
                   "stories": [{"title": x["title"], "link": x["link"], "date": x.get("date", "")[:10]} for x in st[:4]],
                   "brief": "https://aithreatwatch.net/brief.html"}
        EUR = set("AL AD AT BA BE BG BY CY CZ DE DK EE ES FI FR GB GR HR HU IE IS IT LI LT LU LV MC MD ME MK MT NL NO PL PT RO RS SE SI SK SM UA XK".split())
        d14 = (now - _dt.timedelta(days=14)).strftime("%Y-%m-%d")
        att = [x for x in st if x.get("topic") == "attack" and x.get("date", "") >= d14]
        it_ = lambda x: {"title": x["title"], "link": x["link"], "date": x.get("date", "")[:10], "cc": (x.get("cc") or [])[:3]}
        summary["attacks"] = {"ch": [it_(x) for x in att if "CH" in (x.get("cc") or [])][:5],
                              "eu": [it_(x) for x in att if set(x.get("cc") or []) & EUR][:5],
                              "world": [it_(x) for x in att][:5]}
        cv = lambda c: {"cve": c["cve"], "what": c.get("product", ""), "cvss": c.get("cvss"),
                        "epss": round(c["epss"] * 100, 1) if isinstance(c.get("epss"), (int, float)) else None,
                        "date": c.get("published", ""), "exploited": bool(c.get("exploited"))}
        from collections import Counter as _C
        summary["map"] = dict(_C(cc for x in st if x.get("date", "") >= d30 and x.get("topic") == "attack" for cc in set(x.get("cc") or [])))
        summary["cves"] = {"exploited": [cv(c) for c in sorted((c for c in cves if c.get("exploited")), key=lambda c: c.get("published", ""), reverse=True)[:5]],
                           "dangerous": [cv(c) for c in sorted(cves, key=lambda c: (c.get("epss") or 0, c.get("cvss") or 0), reverse=True)[:5]],
                           "new_critical": [cv(c) for c in sorted((c for c in cves if (c.get("cvss") or 0) >= 9), key=lambda c: c.get("published", ""), reverse=True)[:5]]}
        (OUT / "summary.json").write_text(json.dumps(summary, ensure_ascii=False), encoding="utf-8")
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
    urls = [base + "/"] + [f"{base}/notes/{p['slug']}.html" for p in posts]
    (OUT / "sitemap.xml").write_text("<?xml version='1.0' encoding='UTF-8'?><urlset xmlns='http://www.sitemaps.org/schemas/sitemap/0.9'>"
                                     + "".join(f"<url><loc>{u}</loc></url>" for u in urls) + "</urlset>", encoding="utf-8")
    (OUT / "robots.txt").write_text(f"User-agent: *\nAllow: /\nSitemap: {base}/sitemap.xml\n", encoding="utf-8")
    print(f"{len(posts)} note(s) published -> {OUT}")


if __name__ == "__main__":
    build()
