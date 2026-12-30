"""Cas documentés : la chronologie de Frank Ully (ully.com, licence CC BY 4.0), gardée à part du registre de presse.
Deux sources, deux compteurs : « documented cases » (relus un par un par l'auteur) et « reported by the press » (notre collecte). Jamais additionnés,
car une même attaque peut figurer dans les deux. Les textes restent ceux de l'auteur, cités et liés ; seuls le type et les pays en anglais sont ajoutés ici."""
from __future__ import annotations

import datetime as dt
import html
import json
import re
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

from countries_ew import COUNTRIES
import fraud_ai
import stats_ai

URL = "https://www.ully.com/en/ai-hacking-incidents/index.json"
SITE = "https://aithreatwatch.net/"
esc = lambda s: html.escape(str(s or ""), quote=True)  # noqa: E731
ID = re.compile(r"[a-z0-9][a-z0-9-]{5,120}")
KEEP = ("id", "date", "attack_date", "added", "title", "summary", "caveat", "role", "role_to", "key_case", "supply_chain", "victim_countries", "victim_scope", "victims_more",
        "attacker_countries", "attacker_suspected", "sources", "link")
MORE = {"MG": ("Madagascar", "AF"), "PR": ("Puerto Rico", "AM"), "AM": ("Armenia", "AS"), "MN": ("Mongolia", "AS"), "VI": ("US Virgin Islands", "AM"), "IQ": ("Iraq", "ME"), "JM": ("Jamaica", "AM"),
        "ML": ("Mali", "AF"), "TJ": ("Tajikistan", "AS"), "JO": ("Jordan", "ME"), "SV": ("El Salvador", "AM"), "KW": ("Kuwait", "ME"), "AZ": ("Azerbaijan", "AS"), "UZ": ("Uzbekistan", "AS"),
        "BJ": ("Benin", "AF"), "AF": ("Afghanistan", "AS"), "SD": ("Sudan", "AF"), "BW": ("Botswana", "AF"), "KP": ("North Korea", "AS"), "MV": ("Maldives", "AS"), "KG": ("Kyrgyzstan", "AS"),
        "HN": ("Honduras", "AM"), "SY": ("Syria", "ME"), "LR": ("Liberia", "AF"), "BZ": ("Belize", "AM")}
ROLE = {"augmented": ("Human with AI help", "A person leads the attack and uses AI for some of the work."),
        "directed-autonomous": ("AI agent, directed by a human", "A person sets the goal; an AI agent carries out most steps."),
        "fully-autonomous": ("Fully autonomous AI", "The AI chose and carried out the steps without a person directing them.")}
# type d'attaque : premiers mots reconnus dans le titre, puis le résumé ; sinon « not classified », jamais deviné
KIND = (("ransomware", "Ransomware and extortion", r"ransom|extort"),
        ("supply", "Supply chain", r"supply[- ]chain|\bnpm\b|pypi|malicious (package|extension|skill)|poisoned (package|repo)"),
        ("fraud", "Fraud, deepfake and impersonation", r"deepfake|voice[- ]clon|cloned voice|impersonat|\bscam|\bfraud|fake (job|interview|it worker|investment)"),
        ("phishing", "Phishing", r"phish|smish|lure e-?mail"),
        ("inject", "Attack on an AI system", r"prompt injection|jailbreak|hijack\w* .{0,30}(agent|assistant|chatbot|copilot)|llmjack|poison\w* .{0,20}(model|memory|data)"),
        ("ddos", "DDoS and defacement", r"\bddos|denial[- ]of[- ]service|defac"),
        ("malware", "Malware", r"malware|malicious (app|download|code)|\bstealer|\btrojan|\bbackdoor|\bworm\b|\bbotnet|\bwiper|\brat\b|spyware"),
        ("theft", "Data or money theft", r"\bsteal|\bstole|\bloses? .{0,40}(data|customers)|\btheft|exfiltrat|\bdrain|data (leak|breach)|leaked"),
        ("intrusion", "Intrusion", r"intru|breach|compromis|break[- ]?in|broke into|exploit|vulnerabilit|\bhack"))
KRX = [(k, re.compile(rx, re.I)) for k, _, rx in KIND]
KNAME = {k: n for k, n, _ in KIND} | {"other": "Not classified"}


def country(cc: str) -> tuple:
    c = COUNTRIES.get(cc)
    return (c[0], c[1]) if c else MORE.get(cc, (cc, ""))


def kind(x: dict) -> str:
    for text in (x["title"], x.get("summary") or ""):
        for k, rx in KRX:
            if rx.search(text):
                return k
    return "other"


def tech(x: dict) -> list:
    """Technique de fraude : dans le titre ; dans le résumé seulement si le cas est classé fraude."""
    return fraud_ai.techniques(x["title"] + (" " + (x.get("summary") or "") if kind(x) == "fraud" else ""))


def valid(d: dict, old: int = 0) -> list:
    """Contrôle avant de remplacer le fichier gardé : licence, champs, identifiants uniques, pas de chute du nombre de cas."""
    if "CC BY 4.0" not in str(d.get("license")):
        raise ValueError("licence changed, import stopped")
    out, seen = [], set()
    for x in d.get("incidents") or []:
        src = [s for s in x.get("sources") or [] if re.match(r"https?://", str(s.get("url"))) and s.get("name")]
        if not ID.fullmatch(str(x.get("id"))) or x["id"] in seen or not re.fullmatch(r"\d{4}-\d\d-\d\d", str(x.get("date"))) or not x.get("title") or not src or x.get("role") not in ROLE:
            continue
        seen.add(x["id"])
        out.append({**{k: x.get(k) for k in KEEP}, "sources": src})
    if not out or len(out) < 0.95 * max(old, len(d.get("incidents") or [])):
        raise ValueError(f"{len(out)} usable cases, {old} before: file kept as it was")
    return sorted(out, key=lambda x: (x["date"], x["id"]), reverse=True)


def refresh(root: Path, get=None, force: bool = False) -> dict:
    """Relit la source deux fois par jour ; à la moindre anomalie, la dernière copie valable reste en place."""
    f = root / "data" / "cases_ully.json"
    try:
        cur = json.loads(f.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        cur = {}
    if not cur and not force:   # premier import : fait à la main et relu, jamais en silence
        return {}
    if not force and dt.datetime.now(dt.timezone.utc).hour not in (5, 17):
        return cur
    try:
        if get is None:
            import requests

            def get(u):
                r = requests.get(u, timeout=60, headers={"User-Agent": "AIThreatWatch/1.0 (+https://aithreatwatch.net/)"})
                r.raise_for_status()
                return r.json()
        d = get(URL)
        rows = valid(d, len(cur.get("cases") or []))
        cur = {"as_of": d["as_of"], "citation": d["suggested_citation"], "url": d["url"], "license_url": d["license_url"], "cases": rows}
        f.write_text(json.dumps({k: v for k, v in cur.items() if k != "cases"}, ensure_ascii=False)[:-1] + ',"cases":[\n'
                     + ",\n".join(json.dumps(x, ensure_ascii=False, separators=(",", ":")) for x in rows) + "\n]}\n", encoding="utf-8")
    except Exception as e:  # noqa: BLE001
        print(f"cas documentés : {e}")
    return cur


def names(L) -> str:
    return ", ".join(country(c)[0] for c in L or [])


def where(x: dict) -> str:
    n = names(x["victim_countries"])
    if n:
        return n + (" and others" if x.get("victims_more") else "")
    return {"worldwide": "Several countries", "none": "No victim"}.get(x.get("victim_scope"), "Not known")


def outlets(x: dict) -> int:
    return len({urlsplit(s["url"]).netloc.removeprefix("www.") for s in x["sources"]})


def protect(k: str) -> str:
    g = {"ransomware": ("learn/backup-321.html", "Backups that survive an attack (3-2-1)"), "phishing": ("harden/phishing-analysis.html", "Analyse a phishing message"),
         "intrusion": ("harden/cve-to-verified-fix.html", "From a flaw to a verified fix"), "theft": ("harden/cloud-iam-audit.html", "Check cloud accounts and rights")}.get(k)
    return f'<h2>Protect yourself</h2><ul><li><a href="https://cyberlabx.ch/{g[0]}">{g[1]}</a> · CyberLabX</li></ul>' if g else ""


CSS = """body{background:#0a0d12;color:#e6edf3;font:16px/1.65 Inter,Segoe UI,Arial,sans-serif;max-width:820px;margin:40px auto;padding:0 20px;overflow-wrap:anywhere}a{color:#a78bfa}h1{font-size:28px;margin:6px 0 14px;line-height:1.25}h2{font-size:19px;margin:28px 0 8px;border-left:3px solid #a78bfa;padding-left:10px}
.kick{font:600 12px ui-monospace,monospace;letter-spacing:.12em;color:#a78bfa;margin:0}.nav{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 22px}.b{padding:8px 14px;border:1px solid #2a3340;border-radius:10px;background:#121821;color:#e6edf3;font-size:14px;text-decoration:none}.b:hover{border-color:#a78bfa;color:#a78bfa}
dl{display:grid;grid-template-columns:minmax(120px,190px) 1fr;gap:7px 14px;margin:0;font-size:15px}dt{color:#8d99a8}dd{margin:0}.m,.foot{color:#8d99a8;font-size:14px}.foot{margin-top:32px;border-top:1px solid #222c39;padding-top:14px}.warn{border-left:3px solid #d29922;padding:2px 0 2px 14px}@media(max-width:480px){dl{grid-template-columns:1fr;gap:0}dd{margin:0 0 9px}}"""


def case_page(x: dict, d: dict, near: list, icon: str, lost: str = "") -> str:
    k, role = kind(x), ROLE[x["role"]]
    url = f'{SITE}case/{x["id"]}.html'
    n = outlets(x)
    act = names(x["attacker_countries"])
    ld = json.dumps({"@context": "https://schema.org", "@type": "Article", "headline": x["title"][:110], "datePublished": x["date"], "url": url, "author": {"@type": "Person", "name": "Frank Ully", "url": d["url"]},
                     "license": d["license_url"], "isBasedOn": x["link"], "publisher": {"@type": "Organization", "name": "AI Threat Watch"}}, ensure_ascii=False).replace("<", "\\u003c")
    rows = [("First reported", x["date"]), ("Date of the attack", x.get("attack_date") or "not known"), ("Type", KNAME[k] + (" · supply chain" if x.get("supply_chain") and k != "supply" else "")), ("Role of AI", f"{role[0]}. {role[1]}"),
            ("Victims in", where(x)), ("Attacker linked to", (act + (" (suspected)" if x.get("attacker_suspected") else "")) if act else "not known"),
            *([("Fraud technique", ", ".join(fraud_ai.NAMES[t] for t in tech(x)))] if tech(x) else []), *([("Loss reported", lost)] if lost else []),
            ("Sources", f'{len(x["sources"])} from {n} publisher{"s" if n > 1 else ""}' + ("" if n > 1 else ": not confirmed by a second one here"))]
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(x['title'])} · AI Threat Watch</title><meta name="description" content="{esc(x['summary'][:155].rsplit(' ', 1)[0])}…"><link rel="canonical" href="{url}">{icon}<meta name="theme-color" content="#0a0d12"><style>{CSS}</style>
<script type="application/ld+json">{ld}</script></head><body>
<p class="nav"><a class="b" href="../register.html#cases">← Documented cases</a><a class="b" href="../register.html">Register</a></p>
<p class="kick">AI THREAT WATCH · DOCUMENTED CASE{' · KEY CASE' if x.get('key_case') else ''}</p><h1>{esc(x['title'])}</h1><p>{esc(x['summary'])}</p>
{f'<h2>What is uncertain</h2><p class="warn">{esc(x["caveat"])}</p>' if x.get('caveat') else ''}<h2>Key facts</h2><dl>{''.join(f'<dt>{a}</dt><dd>{esc(b)}</dd>' for a, b in rows)}</dl>
<h2>Sources</h2><ul>{''.join(f'<li><a href="{esc(s["url"])}" target="_blank" rel="noopener">{esc(s["name"])}</a>{" · " + esc(s["date"]) if s.get("date") else ""}</li>' for s in x['sources'])}</ul>
{protect(k)}{('<h2>Similar cases</h2><ul>' + ''.join(f'<li><a href="{y["id"]}.html">{esc(y["title"])}</a> <span class="m">· {y["date"]}</span></li>' for y in near) + '</ul>') if near else ''}
<p class="foot">Title, summary and caveat: <a href="{esc(x['link'])}" target="_blank" rel="noopener">Frank Ully, AI hacking incidents</a>, <a href="{esc(d['license_url'])}" target="_blank" rel="noopener license">CC BY 4.0</a>, unchanged. Type, fraud technique and publisher count are added by AI Threat Watch. <a href="mailto:contact@aithreatwatch.net?subject=Correction%20{esc(x['id'])}">Report an error</a></p>
</body></html>"""


def build(root: Path, out: Path, icon: str = "", get=None) -> dict:
    """Écrit cases.json (liste filtrable du registre) et une page permanente par cas."""
    d = refresh(root, get)
    L = d.get("cases") or []
    if not L:
        return {}
    (out / "case").mkdir(exist_ok=True)
    ks = {x["id"]: kind(x) for x in L}
    try:   # pertes relues à la main ; un montant qui n'est plus dans le texte de l'auteur n'est pas affiché
        lost = json.loads((root / "data" / "case_losses.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        lost = {}
    lost = {x["id"]: lost[x["id"]] for x in L if x["id"] in lost and lost[x["id"]] in f'{x["title"]} {x["summary"]}'}
    by = {}
    for x in L:
        by.setdefault((ks[x["id"]], x["role"]), []).append(x)
    for x in L:
        same = by[(ks[x["id"]], x["role"])] if ks[x["id"]] != "other" else []
        vc = set(x["victim_countries"])
        t = dt.date.fromisoformat(x["date"])
        near = sorted((y for y in same if y is not x and vc & set(y["victim_countries"])), key=lambda y: abs((dt.date.fromisoformat(y["date"]) - t).days))[:4]
        (out / "case" / f'{x["id"]}.html').write_text(case_page(x, d, near, icon, lost.get(x["id"], "")), encoding="utf-8")
    cc = sorted({c for x in L for c in x["victim_countries"]}, key=lambda c: country(c)[0])
    rows = [[x["date"], x["id"], x["title"], x["victim_countries"], where(x), x["role"], ks[x["id"]], int(bool(x["key_case"])), x["sources"][0]["name"], len(x["sources"]), tech(x), lost.get(x["id"], ""), stats_ai.tags(x)] for x in L]
    (out / "cases.json").write_text(json.dumps({"as_of": d["as_of"], "roles": {k: v[0] for k, v in ROLE.items()}, "kinds": KNAME, "tech": fraud_ai.NAMES, "tags": stats_ai.labels(L, lambda c: country(c)[0]), "countries": {c: list(country(c)) for c in cc}, "rows": rows},
                                               ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(f"cas documentés : {len(L)} fiches, au {d['as_of']}")
    return {"stat": stats_ai.section(L, lambda c: country(c)[0]), "n": len(L), "as_of": d["as_of"], "url": d["url"], "license": d["license_url"], "roles": Counter(x["role"] for x in L)}
