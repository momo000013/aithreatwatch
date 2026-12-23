"""Add the four social links at the bottom of every HTML page that does not have them yet. Usage: python tools/social.py <dir>"""
import pathlib
import sys

LINKS = (("X", "https://x.com/TheThreatWatch"), ("LinkedIn", "https://www.linkedin.com/company/thethreatwatch/"),
         ("Mastodon", "https://mastodon.social/@thethreatwatch"), ("Bluesky", "https://bsky.app/profile/thethreatwatch.bsky.social"))
A = 'style="color:inherit;text-decoration:underline;white-space:nowrap" target="_blank" rel="noopener me"'
LINE = ('<div data-social="ttw" style="text-align:center;padding:22px 16px 26px;font-size:14px;line-height:1.9;opacity:.85">The Threat Watch: '
        + " · ".join(f'<a href="{u}" {A}>{n}</a>' for n, u in LINKS) + "</div>")


def add(page: str) -> str:
    if "</body>" not in page or all(u in page for _, u in LINKS):
        return page
    i = page.rindex("</body>")
    return page[:i] + LINE + "\n" + page[i:]


if __name__ == "__main__":
    n = 0
    for f in pathlib.Path(sys.argv[1]).rglob("*.html"):
        if f.name.startswith(("newsletter", "x-connect")) or ".git" in f.parts:
            continue
        old = f.read_text(encoding="utf-8")
        new = add(old)
        if new != old:
            f.write_text(new, encoding="utf-8")
            n += 1
    print(f"social links: {n} pages")
