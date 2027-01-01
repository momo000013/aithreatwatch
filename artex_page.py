"""Fiche ARTEX (site/artex.html) : derniers cas du registre et nombre de cas documentés, ajoutés à chaque construction.
Le texte de la fiche est fixe et relu à la main ; sans données, la fiche garde un simple lien vers le registre."""
import html
import json
import re
from pathlib import Path

NAME = re.compile(r"\bartex\b", re.I)
SLOT = re.compile(r"<!--artex-live-->.*?<!--/artex-live-->", re.S)
esc = html.escape


def _read(p: Path) -> dict:
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def live(root: Path, limit: int = 12) -> str:
    """Attaques dont le titre nomme ARTEX (registre de presse), puis lien vers les cas documentés. '' si rien."""
    rows = sorted((r for r in _read(root / "data" / "register_ai.json").values()
                   if NAME.search(r.get("title") or "") and re.match(r"https?://", r.get("link") or "")),
                  key=lambda r: r.get("first") or "", reverse=True)
    docs = sum(bool(NAME.search(c.get("title") or "")) for c in _read(root / "data" / "cases_ully.json").get("cases") or [])
    out = ""
    if rows:
        out += (f"<p>{len(rows)} attack{"s" if len(rows) > 1 else ""} in our press register name{"" if len(rows) > 1 else "s"} ARTEX in the headline. Being named is not proof that the tool was used: read the source.</p><ul>"
                + "".join(f'<li>{esc(r.get("first") or "")} · <a href="{esc(r["link"])}" target="_blank" rel="noopener">{esc(r["title"])}</a></li>' for r in rows[:limit]) + "</ul>")
    if docs:
        out += (f'<p><a href="register.html#cases?q=artex">{docs} documented cases name ARTEX in their title</a> '
                '(reviewed one by one by Frank Ully, CC BY 4.0). It is a separate list: do not add the two numbers.</p>')
    return out


def build(root: Path, out: Path) -> None:
    f = out / "artex.html"
    body = live(root)
    if body:
        page = f.read_text(encoding="utf-8")
        f.write_text(SLOT.sub(lambda _: f"<!--artex-live-->{body}<!--/artex-live-->", page, count=1), encoding="utf-8", newline="\n")
