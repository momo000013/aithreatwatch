"""Construit le site statique CyberLabX : content/posts/*.md -> _site/."""
from __future__ import annotations

import datetime as dt
import html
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
<nav>{f'<a href="{root}index.html#notes">Notes</a>' if notes_link else ''}<a href="{root}index.html#projects">Projects</a><a href="{root}index.html#contact">Contact</a></nav></header>
<main>{body}</main>
<footer>{esc(name)} · <a href="mailto:{esc(CFG['contact'])}">{esc(CFG['contact'])}</a> · <a href="{root}feed.xml">RSS</a></footer>
</body></html>"""


def build() -> None:
    if OUT.exists():
        shutil.rmtree(OUT)
    shutil.copytree(ROOT / "site", OUT)
    posts = load_posts()
    projects = "".join(f'<a class="card" href="{esc(p["url"])}"><h3>{esc(p["name"])} ↗</h3><p>{esc(p["desc"])}</p></a>'
                       for p in CFG.get("projects") or [])
    notes = "".join(f'<a class="note" href="notes/{p["slug"]}.html"><span class="d">{p["date"]}</span><h3>{esc(p["title"])}</h3>'
                    f'<p>{esc(p["summary"])}</p><span class="tags">{" ".join("#" + esc(t) for t in p["tags"])}</span></a>' for p in posts)
    launched = CFG.get("launched") and posts
    hero = f"""<section class="hero"><p class="eyebrow">Switzerland · security lab</p><h1>{esc(CFG['name'])}</h1>
<p class="lede">{esc(CFG['tagline'])}.</p>{'' if launched else '<p class="soon">New site in preparation.</p>'}</section>"""
    body = hero
    if launched:
        body += f'<section id="notes"><h2>Lab notes</h2><div class="notes">{notes}</div></section>'
    body += f'<section id="projects"><h2>Projects</h2><div class="cards">{projects}</div></section>'
    body += f'<section id="contact"><h2>Contact</h2><p><a href="mailto:{esc(CFG["contact"])}">{esc(CFG["contact"])}</a></p></section>'
    (OUT / "index.html").write_text(page(f"{CFG['name']} · {CFG['tagline']}", body, notes_link=bool(launched)), encoding="utf-8")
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
