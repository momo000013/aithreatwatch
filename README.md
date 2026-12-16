# CyberLabX

📰 **Weekly briefs archive:** [data/briefs](data/briefs/) · one readable page per week, kept forever.

Static site for **cyberlabx.ch**: **AI Threat Watch**, live AI security threat intelligence (AI-driven attacks, prompt injection, vulnerable AI tools, deepfakes), rebuilt every hour by `collect_ai.py`. Companion of [ExploitWatch](https://exploitwatch.net/). Optional secret: `NVD_API_KEY` (faster CVE lookups).

Built by GitHub Actions on every push and published with GitHub Pages. No server, no database.

## Write a note

1. Add a file in `content/posts/`, named `YYYY-MM-DD-short-title.md`:
   ```markdown
   ---
   title: My lab note
   date: 2026-12-20
   tags: [purple-team, sophos]
   summary: One sentence shown on the home page.
   draft: false
   ---
   Text in Markdown (code blocks, tables and images are supported).
   ```
2. Commit. The site rebuilds in about a minute.

Notes with `draft: true` are never published.

## Settings (`config.yaml`)

- `launched: false` shows a short "in preparation" home page (projects + contact). Set `true` to show the notes.
- `projects`: cards on the home page.
- `contact`: e-mail in the footer.

## First-time setup

1. **Settings → Pages → Source: GitHub Actions.**
2. Custom domain (once DNS is ready): **Settings → Pages → Custom domain: `cyberlabx.ch`**, then add a file `site/CNAME` containing `cyberlabx.ch`.
3. DNS at Infomaniak for `cyberlabx.ch`: four `A` records to `185.199.108.153`, `185.199.109.153`, `185.199.110.153`, `185.199.111.153`, and `CNAME www → momo000013.github.io`. Then tick **Enforce HTTPS**.

Note: the e-mail service already set up on `cyberlabx.ch` (MX records) is not affected by these records.

## Build locally

Commands to run from the repository root:
```bash
pip install -r requirements.txt
python build.py
python -m http.server 8000 -d _site
```
