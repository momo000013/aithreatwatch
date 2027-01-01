"""Registre AI Threat Watch : toutes les attaques menées avec l'IA relayées par la presse, depuis le début de la collecte,
jamais effacées (data/register_ai.json). Page : /register.html. Filtres : région, pays, mois, recherche."""
from __future__ import annotations

import datetime as dt
import hashlib
import html
import json
import re
from pathlib import Path

from countries_ew import COUNTRIES
import agents_ai
import fraud_ai
import stats_ai
import reviewed_cases

esc = lambda s: html.escape(str(s or ""), quote=True)  # noqa: E731
REGION = {"EU": "Europe", "AM": "Americas", "NA": "North America", "SA": "Latin America", "AS": "Asia", "AF": "Africa", "OC": "Oceania", "ME": "Middle East"}


def title_key(title: str) -> str:
    """Titre sans le nom de site ajouté par Google News (« … - www.journal.it »), sans espaces ni ponctuation."""
    t = re.sub(r"\s+[-–|]\s+(?:www\.)?[\w-]+(?:\.[\w-]+)+\s*$", "", title.lower())
    return re.sub(r"\W+", "", t) or title


def evidence(s: dict) -> str:
    """Même règle que l'accueil : confirmed, reported ou suspected."""
    import render_ai
    return render_ai.evidence(s).lower()


def days_apart(a: str, b: str) -> int:
    return abs((dt.date.fromisoformat(a[:10]) - dt.date.fromisoformat(b[:10])).days)


_LOW = re.compile(r"(?<![\w.])[a-zà-ÿ][\w&-]{3,}")
_NAME = re.compile(r"(?<![\w.])[A-ZÀ-Ý][\w&]{3,}(?:-[\w&]+)*")
_NUM = re.compile(r"(?<![\w.,-])(\d{1,3}(?:[ .,\u00a0\u202f']\d{3})+|\d+(?:[.,]\d+)?)\s?(mill\w*|mio|mrd|billion\w*|miliard\w*|crore|lakh)?", re.I)
_UNIT = {"mrd": 1e9, "bil": 1e9, "cro": 1e7, "lak": 1e5}   # le reste de la liste : million


def numbers(title: str) -> set:
    """Grands nombres d'un titre, écrits pareil dans toutes les langues (« 1,1 million », « 860 000 »). Sous 10 000, trop de hasards."""
    out = set()
    for n, unit in _NUM.findall(title):
        if unit:
            x = float(n.replace(",", ".")) if re.fullmatch(r"\d+[.,]\d+", n) else float(re.sub(r"\D", "", n))
            x *= 1e9 if unit.lower().startswith("miliar") else _UNIT.get(unit.lower()[:3], 1e6)
        else:
            x = float(re.sub(r"\D", "", n)) if not re.fullmatch(r"\d+[.,]\d{1,2}", n) else 0
        if x >= 10000:
            out.add(int(x))
    return out


def possible_doubles(reg: dict, today: dt.date, days: int = 30, gap: int = 7) -> list:
    """Deux lignes récentes, à sept jours d'écart au plus, avec le même nom propre rare ou le même grand nombre : peut-être la même
    affaire écrite dans deux langues (audit externe du 31.12.2026). Signale seulement, ne réunit rien."""
    import country_words
    skip = {w.lower() for k in [*country_words.COUNTRY_WORDS, *(v[0] for v in COUNTRIES.values())] for w in re.split(r"[\s-]", k)}
    skip |= {"artex", "openai", "anthropic", "claude", "google", "gemini", "microsoft", "chatgpt", "hugging", "face", "windows", "github", "united", "states",
             "codex", "cyberangriff", "betrüger", "warnung", "requests", "inside", "asia", "flaw", "stealer", "state", "china-linked"}   # mots généraux écrits avec une majuscule
    low = {w.lower() for v in reg.values() for w in _LOW.findall(v["title"])}   # vu en minuscule ailleurs : mot courant
    lim = (today - dt.timedelta(days=days)).isoformat()
    by: dict = {}
    for k, v in reg.items():
        if v["first"] >= lim:
            for w in {w.lower() for w in _NAME.findall(v["title"])} - low - skip:
                by.setdefault(w, []).append(k)
            for n in numbers(v["title"]):
                by.setdefault(f"{n:,}", []).append(k)
    pairs: dict = {}
    for w, ks in by.items():
        if len(ks) > 4:   # nom cité partout : un éditeur ou un outil, pas une victime
            continue
        for i, a in enumerate(ks):
            for b in ks[i + 1:]:
                if days_apart(reg[a]["first"], reg[b]["first"]) <= gap:
                    pairs.setdefault((a, b), []).append(w)
    return [{"why": "same " + ", ".join(sorted(w)), "rows": [{"id": k, "first": reg[k]["first"], "title": reg[k]["title"], "link": reg[k]["link"]} for k in p]} for p, w in pairs.items()]


def merged(reg: dict, root: Path) -> list:
    """Registre en cours + années d'avant (2018-2025, cas relus un par un), du plus récent au plus ancien."""
    try:
        arch = json.loads((root / "data" / "register_ai_archive.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        arch = {}
    links = {v["link"] for v in reg.values()}
    return sorted([*reg.values(), *(v for k, v in arch.items() if k not in reg and v["link"] not in links)], key=lambda v: v["first"], reverse=True)


def build(data_path: Path, out: Path, root: Path) -> None:
    f = root / "data" / "register_ai.json"
    try:
        reg = json.loads(f.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        reg = {}
    d = json.loads(data_path.read_text(encoding="utf-8"))
    # Retirer les anciens bilans reclassés même lorsque leur article n'est plus dans le flux.
    # Remplacer les anciennes reprises Transa seulement lorsque le cas canonique est présent.
    canonical_present = any(s.get("link") == reviewed_cases.TRANSA["link"] and s.get("topic") == "attack"
                            for s in d.get("stories", []))
    for k, v in list(reg.items()):
        if k in reviewed_cases.NOT_ATTACK or reviewed_cases.is_aggregate(v) or (canonical_present and reviewed_cases.is_transa(v)):
            del reg[k]
    now_ids = set()
    aliases = {}
    for s in d.get("stories", []):
        k = hashlib.sha1(s["link"].encode()).hexdigest()[:12]
        if s.get("topic") != "attack":
            reg.pop(k, None)   # reclassé : n'est plus une attaque
            continue
        now_ids.add(k)
        previous = reg.get(k, {})
        aliases[k] = list(previous.get("aliases", [])) + [
            hashlib.sha1(url.encode()).hexdigest()[:12] for url in s.get("_aliases", [])]
        reg[k] = {"first": min(previous.get("first") or s["date"][:10], s["date"][:10]), "title": s["title"], "link": s["link"],
                  "cc": [x for x in (s.get("cc") or []) if x in COUNTRIES], "sources": list(s.get("sources") or [])[:2], "ev": evidence(s)}
    reviewed_cases.reconcile(reg, now_ids, aliases)
    # même titre, même date, deux liens Google : une seule ligne, celle de la collecte actuelle (audit externe 26.12.2026)
    # et même titre à trois jours près, au nom du site ou aux espaces près (« cyber attack » / « cyberattack », audit 30.12.2026)
    seen = {}
    for k in sorted(reg, key=lambda k: (k not in now_ids, reg[k]["first"], k)):
        near = next((o for o in seen.get(title_key(reg[k]["title"]), []) if days_apart(reg[o]["first"], reg[k]["first"]) <= 3), None)
        if near is None:
            seen.setdefault(title_key(reg[k]["title"]), []).append(k)
            continue
        reg[near]["first"] = min(reg[near]["first"], reg[k]["first"])
        reg[near]["aliases"] = sorted((set(reg[near].get("aliases", [])) | set(reg[k].get("aliases", [])) | {k}) - {near})
        del reg[k]
    f.write_text(json.dumps(reg, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    doubles = possible_doubles(reg, dt.datetime.now(dt.timezone.utc).date())   # file de relecture, comme review.json d'ExploitWatch
    (out / "review.json").write_text(json.dumps({"about": "Rows waiting for a human check. Nothing here is corrected automatically.", "possible_doubles": doubles}, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(f"registre IA : {len(doubles)} doublons possibles à relire")
    # années avant la collecte (2018-2025) : cas relus un par un, fichier à part que le passage automatique ne modifie jamais
    rows = merged(reg, root)
    ccs = sorted({x for v in rows for x in v["cc"]}, key=lambda x: COUNTRIES[x][0])
    regs = sorted({COUNTRIES[x][1] for x in ccs if x != "RU"})
    months = sorted({v["first"][:7] for v in rows if v["first"]}, reverse=True)
    mname = lambda m: dt.date.fromisoformat(m + "-01").strftime("%B %Y")  # noqa: E731
    ev = lambda v: v.get("ev") or evidence({"title": v["title"]})  # noqa: E731   lignes d'avant ce champ : lu dans le titre
    trs, cur = [], None
    for v in rows:
        m = v["first"][:7]
        if m != cur:
            cur = m
            trs.append(f'<tr class="mh" data-mh="{m}"><td colspan="4"><b>{esc(mname(m))}</b></td></tr>')
        names = ", ".join(COUNTRIES[x][0] for x in v["cc"]) or "–"
        rg = " ".join(sorted({COUNTRIES[x][1] for x in v["cc"] if x != "RU"}))
        if v["cc"] and not rg.strip("-"):
            rg = "world-only"  # RU remains selectable by country, never an unknown country.
        trs.append(f'<tr data-c=" {" ".join(v["cc"])} " data-r=" {rg} " data-m="{m}" data-e="{ev(v)}" data-f=" {" ".join(fraud_ai.techniques(v["title"]) + (["loss"] if fraud_ai.loss(v["title"]) else []))} "><td>{dt.date.fromisoformat(v["first"]).strftime("%d.%m.%Y")}</td>'
                   f'<td><a href="{esc(v["link"])}" target="_blank" rel="noopener">{esc(v["title"])}</a><br><span class="m">{ev(v).capitalize()}</span></td><td>{esc(names)}</td>'
                   f'<td class="m">{esc(", ".join(v["sources"]))}</td></tr>')
    opt_r = "".join(f'<option value="{k}">{esc(REGION.get(k, k))}</option>' for k in regs)
    opt_c = "".join(f'<option value="{k}">{esc(COUNTRIES[k][0])}</option>' for k in ccs)
    opt_m = "".join(f'<option value="{m}">{esc(mname(m))}</option>' for m in months)
    opt_f = "".join(f'<option value="{k}">{esc(n)}</option>' for k, n in fraud_ai.NAMES.items()) + '<option value="loss">With a reported loss</option>'
    now = dt.datetime.now(dt.timezone.utc)
    page = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Register of AI-driven attacks · AI Threat Watch</title><meta name="description" content="AI-driven cyberattacks reported by the press since 2018, worldwide, searchable by region, country and month, kept for good.">
<link rel="canonical" href="https://aithreatwatch.net/register.html"><link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%230d1117'/%3E%3Crect x='9' y='9' width='14' height='14' rx='3' fill='none' stroke='%23a78bfa' stroke-width='2'/%3E%3Ccircle cx='19' cy='19' r='2' fill='%23f85149'/%3E%3C/svg%3E"><meta name="theme-color" content="#0a0d12"><style>
body{{background:#0a0d12;color:#e6edf3;font:16px/1.6 Inter,Segoe UI,Arial,sans-serif;max-width:980px;margin:40px auto;padding:0 20px}}a{{color:#a78bfa}}
h1{{font-size:30px;margin:6px 0;line-height:1.2}}.sub,.m{{color:#8d99a8}}.m{{font-size:13px}}.kick{{font:600 12px ui-monospace,monospace;letter-spacing:.12em;color:#a78bfa;margin:0}}
.nav{{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 22px}}.b{{padding:8px 14px;border:1px solid #2a3340;border-radius:10px;background:#121821;color:#e6edf3;font-size:14px;text-decoration:none}}.b:hover{{border-color:#a78bfa;color:#a78bfa}}
table{{width:100%;border-collapse:collapse;font-size:14px}}th{{text-align:left;font:600 12px ui-monospace,monospace;color:#8d99a8;text-transform:uppercase;padding:8px 6px;border-bottom:1px solid #222c39}}
td{{padding:9px 6px;border-bottom:1px solid #18202b;vertical-align:top}}td:first-child{{white-space:nowrap}}tr.mh td{{background:#0f1620;color:#a78bfa;padding-top:14px}}
.flt{{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:0 0 14px}}.flt input,.flt select{{background:#111823;color:#e6edf3;border:1px solid #263040;border-radius:8px;padding:7px 10px;font:inherit}}.flt input{{width:min(300px,100%)}}
.foot{{color:#8d99a8;font-size:13px;margin-top:30px;border-top:1px solid #222c39;padding-top:14px}}
@media(max-width:640px){{#reg,#reg tbody,#reg tr,#reg td{{display:block}}#reg th{{display:none}}#reg td{{border:0;padding:1px 0;overflow-wrap:anywhere}}#reg tr{{padding:8px 0;border-bottom:1px solid #18202b}}#reg tr.mh td{{padding:8px 6px}}}}</style></head><body>
<p class="nav"><a class="b" href="brief/">🗂 Past briefs</a><a class="b" href="artex.html">ARTEX explained</a></p>
<p class="kick">AI THREAT WATCH</p><h1>Register of AI-driven attacks</h1>
<p class="sub">Cyberattacks and scams carried out with AI and reported by the press since 2018, in every country, kept for good: {len(rows)} attacks · updated {now.strftime('%d %b %Y %H:%M')} UTC. Each line links to the source article. Reported cases may include suspected AI assistance, identified in the headline where available.</p>
<p class="flt"><input id="q" type="search" placeholder="Search: deepfake, agent, phishing…" aria-label="Search"><select title="As on the dashboard, Russia is included in World only" id="fr" aria-label="Region"><option value="">World</option>{opt_r}</select><select id="fc" aria-label="Country"><option value="">All countries</option>{opt_c}</select><select id="fm" aria-label="Month"><option value="">All months</option>{opt_m}</select><select id="fd" aria-label="Fraud technique" title="Read from the words of the headline: a line without a known word is not in any of these groups"><option value="">Any fraud technique</option>{opt_f}</select><select id="fe" aria-label="Level of evidence" title="Confirmed: an authority or the victim confirms it. Reported: the press reports it. Suspected: stated as a possibility"><option value="">Any level of evidence</option><option value="confirmed">Confirmed</option><option value="reported">Reported</option><option value="suspected">Suspected</option></select><span id="cnt" class="m"></span></p>
<table id="reg"><tr><th>Date</th><th>Attack</th><th>Country</th><th>Sources</th></tr>{''.join(trs)}</table>
<p class="foot">AI Threat Watch · part of <a href="https://thethreatwatch.com/">The Threat Watch</a> · headlines © their publishers · contact@aithreatwatch.net</p>
<script src="register.js" defer></script></body></html>"""
    # cas documentés (Frank Ully, CC BY 4.0) : mêmes colonnes, autre source, compteur à part
    try:
        import cases_ai
        doc = cases_ai.build(root, out, re.search(r'<link rel="icon" href="[^"]+">', page).group(0))
    except Exception as e:  # noqa: BLE001
        doc = {}
        print(f"cas documentés : {e}")
    if doc:
        page = page.replace('<p class="flt">', f"""<p class="nav" role="group" aria-label="Which list"><button class="b" id="s-press" type="button" aria-pressed="true">Reported by the press · {len(rows)}</button><button class="b" id="s-doc" type="button" aria-pressed="false">Documented cases · {doc['n']}</button></p>
<p class="sub" id="docnote" hidden>Cases reviewed one by one by <a href="{esc(doc['url'])}" target="_blank" rel="noopener">Frank Ully, AI hacking incidents</a> (<a href="{esc(doc['license'])}" target="_blank" rel="noopener license">CC BY 4.0</a>), as of {doc['as_of']}, each with its own page. This is a second list, kept apart: the same attack can be in both, so the two numbers must not be added.</p>
<div id="docstat" hidden>{doc['stat']}</div><p class="flt">""", 1)
        page = page.replace('<select id="fm" aria-label="Month">', '<select id="fo" aria-label="Role of AI" hidden></select><select id="fk" aria-label="Type of attack" hidden></select><select id="fm" aria-label="Month">', 1)
        page = page.replace("</style>", ".nav button.b{cursor:pointer;font:inherit;font-size:14px}.nav button[aria-pressed=true]{border-color:#a78bfa;color:#a78bfa}[hidden]{display:none!important}" + stats_ai.CSS + "</style>", 1)
        page = page.replace('<script src="register.js" defer></script>', '<script src="register.js" defer></script><script src="cases.js" defer></script>', 1)
        try:   # accidents d'agents IA et de MCP : troisième liste, troisième compteur
            inc = agents_ai.load(root)
            page = page.replace(f"Documented cases · {doc['n']}</button>", f"Documented cases · {doc['n']}</button><button class=\"b\" id=\"s-acc\" type=\"button\" aria-pressed=\"false\">AI agent accidents · {len(inc)}</button>", 1)
            page = page.replace('<p class="foot">', agents_ai.section(inc) + '<p class="foot">', 1).replace("</style>", agents_ai.CSS + "</style>", 1)
        except Exception as e:  # noqa: BLE001
            print(f"accidents d'agents : {e}")
        (out / "cases.js").write_text((Path(__file__).resolve().parent / "cases_page.js").read_text(encoding="utf-8"), encoding="utf-8")
    (out / "register.html").write_text(page, encoding="utf-8")
    (out / "register.js").write_text("""(function(){var q=document.getElementById('q'),fr=document.getElementById('fr'),fc=document.getElementById('fc'),fm=document.getElementById('fm'),fd=document.getElementById('fd'),fe=document.getElementById('fe'),cnt=document.getElementById('cnt'),rows=[].slice.call(document.querySelectorAll('#reg tr[data-m]')),hs=[].slice.call(document.querySelectorAll('#reg tr.mh'));
var N=function(s){return s.toLowerCase().normalize('NFD').replace(/[\\u0300-\\u036f]/g,'');};
function f(){var t=N(q.value),r=fr.value,c=fc.value,m=fm.value,d=fd.value,e=fe.value,n=0,seen={};rows.forEach(function(x){var ok=(!r||x.dataset.r.indexOf(' '+r+' ')>=0)&&(!c||x.dataset.c.indexOf(' '+c+' ')>=0)&&(!m||x.dataset.m===m)&&(!d||x.dataset.f.indexOf(' '+d+' ')>=0)&&(!e||x.dataset.e===e)&&(!t||N(x.textContent).indexOf(t)>=0);x.style.display=ok?'':'none';if(ok){n++;seen[x.dataset.m]=1;}});
hs.forEach(function(h){h.style.display=seen[h.dataset.mh]?'':'none';});cnt.textContent=n+' attack'+(n===1?'':'s');}
var pm=(location.search.match(/[?&]m=(\\d{4}-\\d{2})/)||[])[1];if(pm)fm.value=pm;if(fm.selectedIndex<0)fm.value='';
q.oninput=fr.onchange=fc.onchange=fm.onchange=fd.onchange=fe.onchange=f;f();})();""", encoding="utf-8")
    print(f"registre IA : {len(rows)} attaques")
