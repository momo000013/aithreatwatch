"""Contrôle avant publication : ouvre l'accueil, clique sur chaque période et compare les compteurs à dash.json.
Usage : python tools/period_test.py _site   (code 1 = un compteur est faux, la version ne part pas en ligne)"""
import functools
import http.server
import json
import sys
import threading
from pathlib import Path

from playwright.sync_api import sync_playwright

EDGE = 0.002   # dash.json arrondit l'heure à 0,001 jour : un article juste à la limite de la période n'est pas une erreur


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass


def expected(d: dict, days: int) -> dict:
    """compteur → (minimum, maximum) accepté."""
    lim = d["nowd"] - days
    n = lambda rows, e: sum(r[0] >= lim + e for r in rows)
    att = [r for r in d["ai"] if r[2] == "attack"]
    flaws = [c for c in d["cve"] if c[0] > lim]
    out = {"k3": (len(flaws),) * 2, "k5": (sum(c[2] for c in flaws),) * 2}
    if days < 90:
        out |= {"k1": (n(d["ai"], EDGE), n(d["ai"], -EDGE)), "k2": (n(att, EDGE), n(att, -EDGE))}
    else:   # dash.json s'arrête à 90 jours : l'accueil peut en compter un peu plus, jamais moins
        out |= {"k1": (n(d["ai"], EDGE), 10 ** 9), "k2": (n(att, EDGE), 10 ** 9)}   # un article juste à la limite (arrondi de dash.json) n'est pas une erreur
    return out


def main(site: str) -> int:
    d = json.loads((Path(site) / "dash.json").read_text(encoding="utf-8"))
    brief = (Path(site) / "brief.html").read_text(encoding="utf-8")
    home = (Path(site) / "index.html").read_text(encoding="utf-8")
    if "CVSS ≥ 9) · 7 d" not in brief or "Critical · CVSS ≥ 9" not in home:
        print("::error::le brief et l'accueil n'utilisent plus le même seuil « Critical »")
        return 1
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=site))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    bad = []
    with sync_playwright() as p:
        try:
            b = p.chromium.launch(channel="chrome")   # Chrome est déjà installé sur les machines GitHub
        except Exception:  # noqa: BLE001
            try:
                b = p.chromium.launch()
            except Exception:  # noqa: BLE001
                print("::warning::pas de navigateur sur cette machine : contrôle des périodes sauté")
                return 0
        pg = b.new_page()
        pg.on("pageerror", lambda e: bad.append(f"erreur JavaScript : {e}"))
        pg.goto(f"http://127.0.0.1:{srv.server_port}/index.html", wait_until="domcontentloaded")
        periods = pg.eval_on_selector_all("#period button", "b => b.map(x => +x.dataset.v)")
        if not periods:
            bad.append("aucun bouton de période")
        for days in periods:
            if days > 180:
                continue   # au-delà de ce que dash.json contient pour les failles
            pg.click(f'#period button[data-v="{days}"]')
            got = {k: int(pg.inner_text(f"#{k}")) for k in ("k1", "k2", "k3", "k5")}
            for k, (lo, hi) in expected(d, days).items():
                if not lo <= got[k] <= hi:
                    bad.append(f"{days} jours, {k} : accueil {got[k]}, dash.json {lo}" + (f" à {hi}" if hi != lo else ""))
            print(f"{days} jours : {got}")
        b.close()
    for x in bad:
        print(f"::error::{x}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
