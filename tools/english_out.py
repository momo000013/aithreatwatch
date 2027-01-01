"""Titres en anglais sur les pages publiées (ExploitWatch et AI Threat Watch). Dernière étape avant la publication.
Usage : python tools/english_out.py DOSSIER TITRES.json   (TITRES : {titre d'origine: titre anglais})
- JSON : « title » devient le titre anglais et « orig » garde celui de l'article ; swiss.json garde les titres d'origine et reçoit « en » ;
- HTML, flux et données dans les pages : même remplacement, titre entier seulement.
La liste des articles d'une affaire garde les titres d'origine (c'est la source), comme les pages suisses (ch/), lues en quatre langues.
Un titre sans traduction sûre reste tel quel ; ceux de la dernière période sont listés dans titles_todo.json (lu par tools/register_tr.py).
Fichier identique dans exploitwatch et aithreatwatch."""
import html
import json
import re
import sys
from pathlib import Path

PRE = re.compile(r"^(?:\[(?:CH|VS|WORLD)\] )?")
TAG = re.compile(r">(\s*)([^<>]{12,600}?)(\s*)<")
HEAD = re.compile(r'(<a class="title"[^>]*>)([^<>]{12,600})(</a>(?:(?!<a class="title"|<div class="sub">).){0,1200}?)(?=<div class="sub">)', re.S)   # titre d'un sujet : l'original dessous
INLINE = re.compile(r'("(?:title|t)":\s*)("(?:[^"\\]|\\.){12,600}")')
ORIGINAL = {"swiss.json", "dash_list_ch.json", "titles_en.json", "titles_todo.json"}
KEEP = {"a", "articles", "orig"}   # articles datés : titre de la source
WORDS = {"fr": "le la les des une et est dans pour sur par avec après du aux d'une d'un l' d' cyberattaque cyberattaques piratage données fuite pirates victime ia", "de": "der die das und von bei mit nach auf für ist ein eine im zum wird des was wie dem den gegen durch nicht cyberangriff hackerangriff datenleck daten ki angriff",
         "es": "el los las del una por para con tras sus se que ciberataque hackeo datos ataque y", "it": "il di della del gli alla nel dopo con che sono dei un attacco hacker dati e", "pt": "os das dos uma após com não em ao pela ataque dados e de", "nl": "het een van voor bij met na op zijn door niet datalek gegevens cyberaanval"}
ENGLISH = set("the of to and in for on after with is are by at from as new says how its over".split())


def language(t: str) -> str:
    """Langue probable d'un titre, « en » dans le doute."""
    w = re.findall(r"[a-zà-ÿœß]+'?", t.replace("’", "'").lower())
    n = {k: sum(x in set(v.split()) for x in w) for k, v in WORDS.items()}
    k = max(n, key=n.get)
    return k if n[k] > sum(x in ENGLISH for x in w) else "en"


def plain(t: str) -> str:
    return re.sub(r"\W+", "", t).lower()


class English:
    def __init__(self, titles: dict):
        self.en = {}
        for k, v in titles.items():
            if k and v and plain(k) != plain(v):   # même titre à un guillemet près : rien à traduire
                self.en[k] = v
                self.en.setdefault(k[:220], v[:220])

    def get(self, t):
        if not isinstance(t, str) or len(t) < 12:
            return None
        p = PRE.match(t)[0]
        v = self.en.get(t[len(p):])
        return p + v if v else None

    def walk(self, x, add=False):
        if isinstance(x, dict):
            for k, v in list(x.items()):
                if k in KEEP:
                    continue
                if k in ("title", "t") and isinstance(v, str):
                    en = self.get(v)
                    if en and add:
                        x["en"] = en
                    elif en:
                        x[k], x["orig"] = en, v[len(PRE.match(v)[0]):]
                else:
                    self.walk(v, add)
        elif isinstance(x, list):
            for i, v in enumerate(x):
                if isinstance(v, str):
                    en = None if add else self.get(v)
                    if en:
                        x[i] = en
                else:
                    self.walk(v, add)
        return x

    def page(self, s: str) -> str:
        def tag(m):
            en = self.get(html.unescape(m[2]))
            return f">{m[1]}{html.escape(en)}{m[3]}<" if en else m[0]

        def head(m):
            src = html.unescape(m[2])
            en = self.get(src)
            return f'{m[1]}{html.escape(en)}{m[3]}<div class="sub">Original title: {html.escape(src)}</div>' if en else m[0]

        def inline(m):
            try:
                en = self.get(json.loads(m[2]))
            except ValueError:
                return m[0]
            return m[1] + json.dumps(en, ensure_ascii=False).replace("</", "<\\/") if en else m[0]
        return INLINE.sub(inline, TAG.sub(tag, HEAD.sub(head, s)))


def run(root: Path, titles: dict) -> tuple[int, int]:
    e, files = English(titles), 0
    for f in sorted(root.rglob("*")):
        rel = f.relative_to(root)
        if not f.is_file() or rel.parts[0] == "ch" or f.suffix not in (".json", ".html", ".xml") or f.name.startswith("changelog"):
            continue
        if f.name in ORIGINAL and f.name != "swiss.json":
            continue
        old = f.read_text(encoding="utf-8")
        if f.suffix == ".json":
            try:
                d = json.loads(old)
            except ValueError:
                continue
            before = json.dumps(d, ensure_ascii=False)
            new = json.dumps(e.walk(d, f.name == "swiss.json"), ensure_ascii=False, separators=(",", ":"))
            if before == json.dumps(d, ensure_ascii=False):
                continue
        else:
            new = e.page(old)
            if new == old:
                continue
        f.write_text(new, encoding="utf-8", newline="")
        files += 1
    return files, len(e.en)


def todo(rows: list, titles: dict) -> dict:
    """{titre: langue} des titres récents encore dans une autre langue."""
    return {t: k for t in rows if t not in titles and (k := language(t)) != "en"}


if __name__ == "__main__":
    root, src = Path(sys.argv[1]), sys.argv[2]
    if src.startswith("https://"):   # AI Threat Watch : liste d'ExploitWatch ; sans réponse, les titres d'origine restent
        import urllib.request
        titles = json.loads(urllib.request.urlopen(urllib.request.Request(src, headers={"User-Agent": "AI Threat Watch"}), timeout=40).read())
        rows = [s["title"] for s in json.loads((Path(__file__).resolve().parents[1] / "data" / "ai.json").read_text(encoding="utf-8")).get("stories") or []]
        (root / "titles_todo.json").write_text(json.dumps(todo(rows, titles), ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    else:
        titles = json.loads(Path(src).read_text(encoding="utf-8"))
    print("titres en anglais : %d fichiers, %d titres connus" % run(root, {k: v for k, v in titles.items() if v}))
