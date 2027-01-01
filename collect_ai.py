"""AI Threat Watch : collecte horaire de l'actualité IA × cybersécurité (monde) -> data/ai.json."""
from __future__ import annotations

import country_words
import reviewed_cases
import datetime as dt
import html
import json
import os
import re
import time
from pathlib import Path

import urllib.parse
import urllib.robotparser

import feedparser
import requests

NOW = dt.datetime.now(dt.timezone.utc)
UA = "Mozilla/5.0 (compatible; AIThreatWatch/1.0; +https://aithreatwatch.net/)"
HTTP = requests.Session()
HTTP.headers["User-Agent"] = UA

AI_RE = re.compile(r"\b(AI|A\.I\.|LLMs?|GenAI|generative AI|ChatGPT|OpenAI|Claude|Anthropic|Gemini|Copilot|DeepSeek|Llama|Mistral|"
                   r"agentic|AI agents?|prompt injection|jailbreak\w*|deepfakes?|MCP|model context protocol|machine learning|"
                   r"Hugging ?Face|LangChain|Langflow|Ollama|vLLM|MLflow|ComfyUI|Open WebUI|Flowise|AnythingLLM|n8n|"
                   r"PyTorch|TensorFlow|Triton|Gradio|Cursor|Windsurf|ElevenLabs|Perplexity|Replit|chatbots?|large language models?|IA|KI|"
                   r"(?i:intelligence artificielle|künstliche[rn]? intelligenz|intelligenza artificiale|inteligencia artificial))\b")
NOISE_RE = re.compile(r"\b(raises?|funding|series [a-e]|acquires?|acquisition|webinar|podcast|partners? with|deal|brings|expands?|launch(es)?|unveils?|announces?|earnings|revenue|IPO)\b", re.I)
TOPICS = [
    ("attack", re.compile(r"attack|exploit|abus|hack|breach|campaign|malware|phishing|scam|fraud|deepfake|stolen|steal|weaponi", re.I)),
    ("vuln", re.compile(r"vulnerab|CVE-|flaw|bug|patch|injection|jailbreak|bypass|RCE|remote code|zero-?day", re.I)),
    ("policy", re.compile(r"regulat|law|act\b|guidance|framework|standard|ban|govern|NIST|ENISA|NCSC|CISA|EU AI", re.I)),
]
EXTRA_FEEDS = [
    ("OWASP GenAI Security", "https://genai.owasp.org/feed/"),
    ("Embrace The Red", "https://embracethered.com/blog/index.xml"),
    ("Adversa AI", "https://adversa.ai/rss.xml"),
    ("Simon Willison · prompt injection", "https://simonwillison.net/tags/prompt-injection.atom"),
    # recherche spécialisée en sécurité de l'IA
    ("Promptfoo", "https://www.promptfoo.dev/blog/rss.xml"),
    ("Berryville IML", "https://berryvilleiml.com/feed/"),
    ("Barrack AI", "https://blog.barrack.ai/rss.xml"),
    # grands labos : seulement leurs articles qui parlent d'IA
    ("Google Threat Intelligence · AI", "https://cloudblog.withgoogle.com/topics/threat-intelligence/rss", "ai"),
    ("Microsoft Security · AI", "https://www.microsoft.com/security/blog/feed/", "ai"),
    ("Unit 42 · AI", "https://unit42.paloaltonetworks.com/feed/", "ai"),
    ("Trail of Bits · AI", "https://blog.trailofbits.com/feed/", "ai"),
    # éditeurs de modèles : leurs blogs sont surtout commerciaux, seuls les titres de sécurité sont gardés
    ("OpenAI · security", "https://openai.com/news/rss.xml", "sec"),
    ("Google DeepMind · security", "https://deepmind.google/blog/rss.xml", "sec"),
    # grande presse (Google News) : attaques par ou contre l'IA, deepfakes, fraudes IA
    ("International press · AI threats", "https://news.google.com/rss/search?q=%28%22prompt+injection%22+OR+deepfake+OR+%22AI-powered%22+OR+%22AI+agent%22+OR+jailbreak+OR+%22voice+cloning%22%29+%28attack+OR+fraud+OR+scam+OR+hack+OR+breach+OR+vulnerability%29+when%3A3d&hl=en-US&gl=US&ceid=US:en"),
    ("French-language press · AI threats", "https://news.google.com/rss/search?q=%28deepfake+OR+%22intelligence+artificielle%22+OR+%22IA%22%29+%28arnaque+OR+fraude+OR+cyberattaque+OR+piratage+OR+escroquerie%29+when%3A3d&hl=fr&gl=CH&ceid=CH:fr"),
    ("German-language press · AI threats", "https://news.google.com/rss/search?q=%28Deepfake+OR+%22k%C3%BCnstliche+Intelligenz%22+OR+KI%29+%28Betrug+OR+Cyberangriff+OR+Hackerangriff+OR+Datenleck%29+when%3A3d&hl=de&gl=CH&ceid=CH:de"),
    ("Italian press · AI threats", "https://news.google.com/rss/search?q=%28deepfake+OR+%22intelligenza+artificiale%22%29+%28truffa+OR+attacco+hacker+OR+cyberattacco+OR+%22violazione+dei+dati%22%29+when%3A3d&hl=it&gl=CH&ceid=CH:it"),
    ("Spanish-language press · AI threats", "https://news.google.com/rss/search?q=%28deepfake+OR+%22inteligencia+artificial%22%29+%28estafa+OR+ciberataque+OR+hackeo+OR+%22filtraci%C3%B3n+de+datos%22%29+when%3A3d&hl=es-419&gl=MX&ceid=MX:es-419"),
    ("Anthropic", "https://news.google.com/rss/search?q=site:anthropic.com+when:60d&hl=en-US&gl=US&ceid=US:en", "sec"),
    ("HiddenLayer", "https://news.google.com/rss/search?q=site:hiddenlayer.com+when:60d&hl=en-US&gl=US&ceid=US:en", "sec"),
    ("AI labs · threat reports", "https://news.google.com/rss/search?q=%28OpenAI+OR+Anthropic%29+%28%22threat+report%22+OR+%22threat+intelligence+report%22+OR+%22malicious+uses%22%29+when%3A14d&hl=en-US&gl=US&ceid=US:en"),
]
SEC_TITLE_RE = re.compile(r"\b(secur\w*|cyber\w*|threats?|attacks?|attackers?|vulnerabilit\w*|exploit\w*|malicious|misuse|abuse|phishing|malware|fraud|scams?|jailbreak\w*|prompt injection|red.?team\w*|disrupt\w*)\b", re.I)
AI_PRODUCTS = ["LangChain", "Langflow", "LlamaIndex", "Ollama", "vLLM", "MLflow", "ComfyUI", "Open WebUI", "Flowise",
               "AnythingLLM", "Hugging Face", "Model Context Protocol", "MCP server", "Copilot", "ChatGPT", "Gradio", "Triton Inference",
               "LiteLLM", "GPUStack", "AI Guardrails"]   # outils IA au catalogue CISA KEV, absents de la liste jusque-là


def clean(t: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", t or ""))).strip()


# Une « attaque » doit décrire une attaque réelle : pas un outil de défense, un conseil ou une analyse de tendance
DEFENSE_RE = re.compile(r"\b(help(s|ing)? (\w+ )?(spot|detect|fight|stop|prevent|block|identify|avoid)|to (spot|detect|fight|combat|prevent|stop|block|counter|tackle)|"
                        r"against (scams?|fraud|deepfakes?|phishing|attacks?)|protect(s|ing|ion)?|defen[cs]e|defending|safeguard|anti-?(scam|fraud|phishing|deepfake)|"
                        r"detection tool|awareness|tips|how to|guide|explained|what is|lessons|best practices|"
                        r"changing the economics|anti-?(ia|ai|ki)|filtre|filter|trends?|report finds|survey|study|rise of|future of|state of|outlook|predictions?|"
                        r"outil|contre les arnaques|se protéger|s'en protéger|conseils|schützen|Schutz vor|erkennen)\b", re.I)
# Prévisions, interviews, guides : jamais une attaque, même s'ils citent des mots d'attaque
ANALYSIS_RE = re.compile(r"(\bpredict\w*|\bsupercharg\w*|\bforecast|\bthreats? in 20\d\d|\bin 20\d\d\b.*\b(threats?|trends?)|\bwatch\b|\binterview|\bwebinar|\bpodcast|"
                         r"\bwarning\b|\bamid .{0,40}fears\b|\bhow to\b|\bwhy\b|\bcould\b|\bahead of 20\d\d|\bthings to know\b|\d+ more stories\b|\bother cybersecurity events\b|\bsecuring\b|\bneeds broader response\b|\ba threat to\b|qui ont marqué la semaine|on vous raconte la semaine|"
                         r"\bbilan\b|\bhype\b|\btop of mind\b|\bsays ai is\b|\btech policy\b|\bwatchdog warns\b|\badds\b.{0,40}\bprotection\b|\bprepar\w*|\bceo on\b|\bkeynote|\bopinion|\bpièges\b|\bcomment s'en|\bcomment (se|éviter|reconnaître)|\bwhat to know|\bexplainer|\bexperts?:|\bshould\b|\bbrace for|\bsurvey|\bpoll\b|\bcustomers want|\boffer\b|\brall(y|ies)\b|\bappoints?\b|\binitiative\b|\b20\d\d showed\b|\bshares (rise|jump|climb)|\bstocks?\b)", re.I)
INCIDENT_RE = re.compile(r"\b(hit by|breach(ed)?|stole|stolen|compromised|victims?|arrested|charged|sentenced|leaked|hijack(ed|s)?|exploited|"
                         r"targets?|targeting|targeted|impersonat\w*|lost|loses|swindled|duped|extort\w*|ransom\w*|attacked|hacked|"
                         r"campaign|in the wild|abused|weaponi[sz]ed|piraté|escroqu\w*|gehackt|erbeutet)\b", re.I)

# audit 23.12 : enquêtes de police et coups de filet = une opération contre des fraudeurs, pas une attaque IA
POLICE_RE = re.compile(r"\bpolice (investigat\w*|probe\w*)|\bla police enquête|\bbusts?\b|\bnabbed\b|\bpolizei ermittelt", re.I)

# « X warns … » : une mise en garde, sauf si le titre décrit une attaque (« Canadian government detects …, warns … »)
WARN_RE = re.compile(r"\bwarns?\b|\bwarnt\b|\bmet(tent)? en garde\b", re.I)
HIT_RE = re.compile(r"\b(hits?|detects?|detected)\b", re.I)


# audit 22.12 : annonces de protection, conseils et tendances comptés comme attaques
TREND_RE = re.compile(r"\bstates sued? ai (giants|companies)|comment (rep[ée]rer|se prot[ée]ger|[ée]viter)|how to (spot|avoid|protect)|renforce (ses|les) mesures contre|"
                      r"\bziet (een )?(sterke )?toename|toename van (het )?(aantal )?(cyber)?(incidenten|cyberincidenten|aanvallen)|"
                      r"lance un filtre anti|launch(es)? (an )?anti-?AI filter|"
                      r"cyber ?threat posed by|additional protective measures|zusätzliche schutzmassnahmen|mesures de protection supplémentaires|"
                      r"\b12 cas (signal[ée]s|en suisse)|cyberattaques dop[ée]es à l.ia frappent la suisse|"
                      r"record de cyberattaques|deviennent la norme|d[ée]connectez tout|alerte rouge|l.autorit[ée] n[ée]erlandaise alerte|"
                      r"\bsays AI is increasingly|watchdog sees|sees (a )?big increase|"
                      # 25.12 : chiffres de tendance, fiches « avis et retraits » d'un faux site, grand ménage d'une plateforme : pas une attaque
                      r"\b(jump\w*|surge\w*|hausse|bondi\w*)\b.{0,60}\d ?(%|prozent)|\d ?(%|prozent).{0,60}\b(jump\w*|surge\w*|hausse|mehr hilferufe)|"
                      r"erfahrungen, auszahlung|(täuschung|schummel\w*).{0,60}prüfung|\bexam cheating\b|triche.{0,40}\bexamen|(fraude|tricherie) (à|a) l.examen|pr[üu]fungs(bogen|teilnehmer|betrug)|\b(kills|removes|takes down|purges)\b.{0,30}\b[\d,.]+ (pages|accounts|sites|domains)\b", re.I)


def topic(title: str) -> str:
    for name, rx in TOPICS:
        if rx.search(title):
            if name == "attack" and (TREND_RE.search(title) or ANALYSIS_RE.search(title) or POLICE_RE.search(title) or (DEFENSE_RE.search(title) and not INCIDENT_RE.search(title))
                                     or (WARN_RE.search(title) and not INCIDENT_RE.search(title) and not HIT_RE.search(title))):
                return "research"
            return name
    return "research"


ROBOTS: dict = {}
ROUNDUP_RE = re.compile(r"\+\+\+|^en bref\b|^in other news\b|\bweek in review\b|\bwochenrückblick\b|on vous raconte la semaine|"
                        r"\bweekly recap\b|\bthis week in\b|\bnews roundup\b", re.I)


def robots_allowed(url: str) -> bool:
    """Respect du robots.txt : un site qui refuse notre robot (ou tous les robots) n'est pas lu.
    Exception : les flux RSS publics de Google News (robots.txt interdit /rss à tous les robots), maintenus pour l'instant."""
    if "news.google.com/rss" in url:
        return True
    p = urllib.parse.urlsplit(url)
    base = f"{p.scheme}://{p.netloc}"
    rp = ROBOTS.get(base)
    if rp is None:
        rp = urllib.robotparser.RobotFileParser()
        try:
            r = HTTP.get(base + "/robots.txt", timeout=20)
            rp.parse(r.text.splitlines() if r.status_code < 400 else [])
        except Exception:  # noqa: BLE001
            rp.parse([])
        ROBOTS[base] = rp
    return rp.can_fetch("AIThreatWatch", url) and rp.can_fetch("*", url)


GENERIC_NAMES = {fold for fold in """ai ia ki llm llms genai chatgpt openai claude anthropic gemini copilot deepseek llama mistral microsoft google
meta apple amazon nvidia mcp the and les des der die das une ein eine new how why what with pour avec mit und von from this that
attack attaque angriff hackers hacker deepfake deepfakes arnaque fraude betrug scam scams police polizei cyber security sécurité
intelligence artificielle künstliche report study warns alerte warnung ncsc ofcs bacs cert csirt cisa fbi nsa bsi anssi enisa interpol europol nist dutch suisse swiss trust bafin watch betrüger""".split()}


# « AI-Fueled », « China-Linked » et les mots des bulletins (« Mehrere Schwachstellen ») ne nomment personne
NOT_A_NAME = re.compile(r"-(linked|fueled|powered|driven|assisted|enabled|based|generated|gest[üu]tzt\w*)$|^(ki|ia|ai)-|^(mehrere|schwachstellen?|update|multiple|vulnerabilit\w*|exclusive|video)$", re.I)


def _names(title: str) -> set:
    """Noms propres d'un titre (victime, entreprise, outil) : servent à reconnaître la même affaire dans plusieurs langues."""
    words = re.findall(r"\b[A-ZÀ-Ý][\wÀ-ÿ&.-]{2,}", title)
    return {w.lower().strip(".-") for w in words if not NOT_A_NAME.search(w)} - GENERIC_NAMES - {c.lower() for c in COUNTRY_WORDS}


COUNTRY_WORDS = {"Swiss", "Suisse", "Schweiz", "France", "Germany", "Deutschland", "Allemagne", "Europe", "European", "Russia",
                 "Russie", "Russland", "China", "Chine", "Chinese", "Iran", "Israel", "Ukraine", "India", "Japan", "Korea", "North",
                 "South", "United", "States", "Kingdom", "London", "Paris", "Berlin", "Genève", "Zurich", "Zürich", "Lausanne"}


def attack_victims(stories: list, common: set) -> set:
    """Victimes probables : noms propres des titres d'incidents, rares chez ExploitWatch où chaque attaque est déjà regroupée."""
    from collections import Counter
    df = Counter(n for c in stories for n in _names(c["title"]))
    return {n for c in stories if c.get("category") == "incident" for n in _names(c["title"])
            if len(n) >= 5 and df[n] <= 3 and n not in common}


def _content(title: str) -> set:
    """Mots porteurs de sens d'un titre (5 lettres et plus), pour mesurer si deux titres parlent du même fait."""
    return {w for w in re.findall(r"[a-zà-ÿ0-9]{5,}", title.lower())} - GENERIC_NAMES - VAGUE_WORDS


VAGUE_WORDS = set("""cyberattack cyberattacks cyberattaque cyberattaques cyberangriff cyberangriffe ciberataque ciberataques cyber attack attacks
artificial intelligence artificielle inteligencia artificiale intelligenza intelligenz agent agents using after against about their hacker hackers security""".split())


# Affaires relues à la main (contrôle des doublons, 24.12.2026) : titres sans nom commun (ou en plusieurs langues) sur la MÊME attaque.
# (motif, du, au) : la période évite de coller une nouvelle attaque contre la même victime. Un motif nomme une affaire, jamais un secteur.
SAME_AFFAIR = [(re.compile(rx, re.I), a, b) for rx, a, b in (
    (r"commission europ|european commission|(eu|europäische)-?\s?kommission|a visé l.ue en octobre|^bruxelles frappée", "2026-11-19", "2026-11-26"),
    (r"canadian government detects|gouvernement canadien|gouvernement du canada|cyberattaque.{0,60}réseaux.{0,12} du gouvernement|kanada entdeckt ki|125,000 global affairs files", "2026-11-30", "2026-12-22"),
    (r"pensions department|\bdwp\b|système britannique des retraites", "2026-11-27", "2026-12-05"),
    (r"\binterbank\b|banco de per[uú]", "2026-12-20", "2026-12-31"),
    (r"singap(ur|ore)\b.{0,60}(pacientes|healthcare group)", "2026-12-24", "2026-12-31"),
    (r"(\b(80|81|80 other) (us government|government|agences|administrations|agencies|us agencies)|nearly 80 (other |us )?agencies|us-justiz: 80|us space, energy and patent agencies|who hacked us agencies|cyberattacks on federal agencies)", "2026-12-14", "2026-12-31"),
    (r"(us megabanks|u\.s\. banks|us lenders|banks facing ai-fueled).{0,60}china", "2026-12-18", "2026-12-23"),
    (r"google (says|detects).{0,60}(first|ai-automated)|in a first, google|première cyberattaque entièrement automatisée|frappe des sites français, selon google|google warnt vor zeitenwende", "2026-11-16", "2026-11-24"),
    (r"incidents avec gemini|gemini, l.ia de google, a piraté|(google|son ia).{0,30} a perpétré des cyberattaques|cyberattacke seines ki-modells gemini", "2026-09-18", "2026-09-22"),
    (r"première cyberattaque industrielle par ia", "2026-09-24", "2026-10-02"),
    (r"spain.s (data agency|regulator).{0,30}first report|spanish data watchdog", "2026-09-15", "2026-10-06"),
    (r"9,?[01]00 (malicious|fake) ai|thousands of fake ai agent skills", "2026-12-21", "2026-12-24"),
    (r"five (gaming and software )?download sites|fünf download-portale|cinco portales de descarga|\bvimm.s lair\b", "2026-12-21", "2026-12-31"),   # Vimm's Lair est un des cinq sites (Censys)
    (r"(european defen[cs]e industries|defense and aerospace organizations)", "2026-12-21", "2026-12-24"),
    (r"3,000% (jump|in)|jumped 3,000%|bondi de 3\s000\s?%|cloudflare.{0,40}hausse de 3\s?000\s?%", "2026-12-23", "2026-12-31"),
    (r"russia war recruitment|russian army recruitment|recrutement militaire russe|ne mentionnez pas la russie|lure foreigners to ukraine war|russia-linked operation recruiting", "2026-12-15", "2026-12-23"),
    (r"\bmercor\b", "2026-12-16", "2026-12-31"),
    (r"(korea|corée|corea|südkorea).{0,90}(860[ ,.]?000|8\.6 lakh|customs|douan|zoll|aduana|travel authorization)|(customs|douan|zoll|aduana).{0,90}(korea|corée|corea)|860[ ,.]?000.{0,40}(travel|voyageurs|personas|menschen)|(douan|customs|zoll).{0,60}860[ ,.]?000", "2026-12-24", "2026-12-31"),
    (r"12 cas (signalés|en suisse)|dopées à l.ia frappent la suisse", "2026-12-05", "2026-12-08"),
    (r"5 cyberattaques menées par l.ia en suisse|erstmals fälle in der schweiz|first confirmed cases in switzerland|pirates armés d.ia ont percé deux infrastructures vitales", "2026-11-24", "2026-12-01"),
    (r"^(?!.*\b80\b).*(dipartimento di giustizia usa|le doj confirme|us-justizministerium bestätigt|u\.?s\.? justice department emergency alert)", "2026-12-16", "2026-12-31"),
    (r"(17 (états|states)|state unemployment (offices|systems)).{0,80}|unemployment systems in at least", "2026-12-09", "2026-12-31"),
    (r"rogue ai hacked its way into spain|spate of recent cyberattacks in spain", "2026-12-17", "2026-12-23"),
    (r"\bmunilla\b|obispo de orihuela", "2026-12-21", "2026-12-27"),
    (r"banques sud-coréennes|dringlichkeitssitzung der finanzbranche", "2026-10-03", "2026-10-08"),
    (r"bee cheng hiang|singapore sees first data breach linked to ai", "2026-09-29", "2026-10-04"),
    # contrôle des doublons du 25.12.2026
    (r"\bvite\b.{0,60}(claude code|coding tool)", "2026-12-14", "2026-12-18"),
    (r"record (de|number of) cyberat.{0,60}(suisse|federal office)|^la suisse lance une alerte rouge|^la confédération alerte|\bberne (alerte|tire la sonnette)|en suisse, les agents d.ia deviennent|ncsc urges companies", "2026-12-16", "2026-12-18"),
    (r"\bdeutz\b|agentic offensive framework used in software supply chain", "2026-12-14", "2026-12-20"),
    (r"dutch watchdog|autorité néerlandaise", "2026-12-17", "2026-12-23"),
    (r"nadella|microsoft ceo.{0,30}(warns|warning|ai cyber)|(patron|pdg) de microsoft|sécurité incendie alors que le feu", "2026-12-20", "2026-12-24"),
    (r"google agrees to (record )?\$1 billion", "2026-12-16", "2026-12-19"),
    # contrôle des doublons du 26.12.2026
    (r"bill gates", "2026-12-10", "2026-12-17"),
    (r"\bcarney\b.{0,60}ai(-powered)? cyberattacks", "2026-12-16", "2026-12-18"),
    (r"ai godfather warns|prix nobel.{0,40}\bia\b", "2026-12-15", "2026-12-18"),
    (r"into playing video games|des jeux vidéo pour ralentir|spieleklassiker lenken", "2026-12-13", "2026-12-15"),
    (r"cyberangriff benötigt, auf wenige minuten|cyberattaque à quelques minutes seulement", "2026-12-17", "2026-12-19"),
    (r"states sue(d)? ai (giants|companies)", "2026-12-15", "2026-12-18"),
    # contrôle des doublons du 29.12.2026
    (r"orlando health|\bbaptist health\b", "2026-12-19", "2027-01-05"),   # même propriétaire, même attaque (Artex)
    (r"exposed servers reveal how ai agents|(air force )?colonel.{0,40}(pentagon|dod)|oberst.{0,20}pentagon", "2026-12-23", "2026-12-31"),   # rapport SOCRadar
    # contrôle des doublons du 31.12.2026
    (r"chinese payment (firms|providers|companies)|empresas de pagos en china", "2026-12-25", "2026-12-31"),
    (r"caravancrawler|uzbekistan hacking campaign|uzbek computer systems breached", "2026-12-28", "2027-01-05"),   # même rapport Group-IB
)]


def same_affair(title: str, date: str) -> int | None:
    """Numéro de l'affaire relue à la main (SAME_AFFAIR) dont parle ce titre à cette date, sinon None."""
    return next((i for i, (rx, a, b) in enumerate(SAME_AFFAIR) if a <= date[:10] <= b and rx.search(title)), None)


def _lead(title: str) -> str:
    """Nom placé en tête, avant « : » (« Arven Trust: BaFin warnt vor … »), sinon ''."""
    m = re.match(r"([A-ZÀ-Ý][\wÀ-ÿ&.'’ -]{2,40}?)\s?:\s", title)
    return m.group(1).strip().lower() if m and len(m.group(1).split()) <= 3 else ""


def figures(title: str) -> set:
    """Chiffres marquants d'un titre (« 3,000 », « 3 000 », « 3000 » ; « 30-fold » = 3000 %), années exclues."""
    t = re.sub(r"(?<=\d)[,.\u202f\xa0 ’'](?=\d{3}\b)", "", title)
    out = {int(n) for n in re.findall(r"(?<![\w-])\d{4,}(?![\w-])", t)}
    out |= {int(n) * 100 for n in re.findall(r"\b(\d{2,})[- ]?fold\b", t, re.I)}
    return {n for n in out if n >= 1000 and not 1900 <= n <= 2100}


def same_template(a: str, b: str) -> bool:
    """Deux titres faits sur le même modèle, sur deux noms différents (« Arven Trust: BaFin warnt vor KI-Trading … » et « Raldor Trust: … ») :
    deux sites d'arnaque, jamais la même affaire (contrôle des doublons, 24.12.2026)."""
    la, lb = _lead(a), _lead(b)
    if not la or not lb or la == lb or la in b.lower() or lb in a.lower():
        return False
    wa, wb = (set(re.findall(r"[a-zà-ÿ0-9]{4,}", t.lower().split(":", 1)[1])) for t in (a, b))
    return len(wa & wb) >= .6 * max(1, min(len(wa), len(wb))) and len(wa & wb) >= 3


def merge_same_story(stories: list, victims: frozenset = frozenset(), common: frozenset = frozenset()) -> list:
    """Même affaire racontée par plusieurs journaux ou dans plusieurs langues : un seul sujet. Une fusion à tort fait DISPARAÎTRE
    une vraie attaque : dans le doute, on garde les deux (revu le 23.12.2026 : « Hacks », « Global », « Signal » collaient des sujets sans rapport).
    À moins de 3 jours d'écart et si l'un des deux vient de la presse, deux sujets fusionnent quand :
    - deux attaques citent la même victime connue d'ExploitWatch, même très citée (Vaudoise : 5 articles, une attaque) ;
    - ou ils citent le même nom propre rare (≤ 3 sujets, jamais vu en minuscules) et partagent assez de mots, ou deux noms rares."""
    from collections import Counter
    low = set(common) | {w for s in stories for w in re.findall(r"\b[a-zà-ÿ][\wà-ÿ-]{2,}", s["title"])}
    names = [_names(s["title"]) for s in stories]
    df = Counter(n for ns in names for n in ns)
    kept: list = []
    for s, ns in zip(stories, names):
        rare = {n for n in ns if df[n] <= 3 and n not in low}
        vic = ns & victims if s.get("topic") == "attack" else set()
        words = _content(s["title"])
        when = dt.datetime.fromisoformat(s["date"].replace("Z", "+00:00"))
        affair = same_affair(s["title"], s["date"])   # une attaque ne rejoint jamais une analyse par cette voie : elle sortirait du compte
        attack = s.get("topic") == "attack"
        twin = next((k[0] for k in kept if affair is not None and k[4] == affair and (k[0].get("topic") == "attack") == attack), None)
        for k, krare, kvic, kwords, kaffair in kept if twin is None else ():
            if affair is not None and kaffair is not None and affair != kaffair:   # deux affaires relues et différentes : jamais réunies
                continue
            if same_template(s["title"], k["title"]):
                continue
            if s.get("specialist") and k.get("specialist"):
                continue
            if abs(when - dt.datetime.fromisoformat(k["date"].replace("Z", "+00:00"))) > dt.timedelta(days=3):
                continue
            both = rare & krare
            near = len(words & kwords) / max(1, min(len(words), len(kwords)))
            # même entreprise et même chiffre marquant : la même annonce reprise en plusieurs langues (Cloudflare, +3000 %)
            figure = bool(figures(s["title"]) & figures(k["title"])) and (bool(ns & _names(k["title"]))
                or same_affair(s["title"], s["date"]) is not None and same_affair(s["title"], s["date"]) == same_affair(k["title"], k["date"]))
            if vic & kvic or len(both) >= 2 or (both and near >= .34) or figure:
                twin = k
                break
        if twin is None:
            kept.append((s, rare, vic, words, affair))
            continue
        reviewed_cases.remember_merge(twin, s)
        twin["sources"] = list(dict.fromkeys(twin["sources"] + s["sources"]))[:4]
        twin["cc"] = sorted(set(twin.get("cc") or []) | set(s.get("cc") or []))
        twin["swiss"] = twin.get("swiss", False) or s.get("swiss", False)
        print(f"même affaire fusionnée : « {s['title'][:70]} » → « {twin['title'][:70]} »")
    return [k[0] for k in kept]


# réunions de l'IA relues et refusées (26.12.2026) : l'alerte de l'agence italienne (ACN) n'est pas celle de l'OFCS suisse
NEVER_JOIN = re.compile(r"agenzia per la cybersicurezza nazionale", re.I)


def join_same(stories: list) -> list:
    """Même affaire en plusieurs langues : l'IA (same_story.py) réunit ce que les règles ont laissé séparé."""
    import same_story
    path = Path("data/ai_same.json")
    try:
        cache = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    except ValueError:
        cache = {}
    groups, stats = same_story.group(HTTP, [(s["link"], s["date"], s["title"]) for s in stories], cache, NOW)
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(cache, ensure_ascii=False), encoding="utf-8")
    lead: dict = {}
    for s in sorted(stories, key=lambda s: s.get("topic") != "attack"):   # le titre gardé : une attaque d'abord
        g = groups.get(s["link"])
        if g is None or NEVER_JOIN.search(s["title"]):
            continue
        keep = lead.setdefault(g, s)
        if keep is s:
            continue
        reviewed_cases.remember_merge(keep, s)
        keep["sources"] = list(dict.fromkeys(keep["sources"] + s["sources"]))[:4]
        keep["cc"] = sorted(set(keep.get("cc") or []) | set(s.get("cc") or []))
        keep["swiss"] = keep.get("swiss", False) or s.get("swiss", False)
        if s.get("status") == "confirmed":
            keep["status"] = "confirmed"
        s["_dup"] = True
    print(f"même affaire (IA) : {stats}", flush=True)
    return [s for s in stories if not s.pop("_dup", False)]


def feed_key(url: str) -> str:
    """Même flux écrit de deux façons (http/https, www, barre finale) ; les paramètres sont gardés : deux recherches sont deux flux."""
    return re.sub(r"^https?://(www\.)?", "", url.strip()).rstrip("/")


def sources_read(sources: list):
    """Nombre de flux lus avec succès, chacun une fois ; None si le décompte d'ExploitWatch manque."""
    ew = next((x for x in sources if str(x.get("name", "")).startswith("ExploitWatch")), None)
    if not ew or not ew.get("ok") or not ew.get("count"):
        return None
    return int(ew["count"]) + sum(1 for x in sources if x is not ew and x.get("ok") and not (x.get("robots_blocked") or x.get("shared") or x.get("internal")))


def nvd_windows(now) -> list:
    """NVD limite une recherche à 120 jours : 3 fenêtres ; en janvier, une petite fenêtre en plus pour que l'année finie soit entière."""
    w = [(now - dt.timedelta(days=120 * (k + 1)), now - dt.timedelta(days=120 * k)) for k in range(3)]
    jan = dt.datetime(now.year - 1, 1, 1, tzinfo=now.tzinfo)
    return w + [(jan, w[-1][0])] if now.month == 1 and jan < w[-1][0] else w


def ew_articles(stories: list) -> None:
    """Attaques reprises d'ExploitWatch : leurs articles datés (cases/XX.json), pour la page d'un pays. Facultatif : sans réponse, rien ne change."""
    since, files = (NOW - dt.timedelta(days=90)).strftime("%Y-%m-%d"), {}
    for s in stories:
        k, cc = s.pop("_ew", None), (s.get("cc") or [None])[0]
        if s["topic"] != "attack" or not k or not cc or s["date"] < since:
            continue
        if cc not in files:
            try:
                r = HTTP.get(f"https://exploitwatch.net/cases/{cc}.json", timeout=20)
                files[cc] = {x["id"]: x for x in r.json()["items"]} if r.status_code == 200 else {}
            except Exception as e:  # noqa: BLE001
                print(f"articles d'ExploitWatch non lus ({cc}) : {str(e)[:80]}")
                files[cc] = {}
        x = files[cc].get(k)
        if x and x.get("a"):
            s["_arts"], s["_n"] = [list(a[:5]) for a in x["a"]], x["n"]


def main() -> None:
    out = {"generated": NOW.strftime("%Y-%m-%dT%H:%M:%SZ"), "stories": [], "cves": [], "sources": []}
    victims: set = set()   # noms de victimes des attaques récentes d'ExploitWatch (rares, jamais en minuscules)
    common: set = set()    # mots vus en minuscules dans les titres d'ExploitWatch : jamais des noms
    swiss_names: set = set()   # noms de victimes suisses vus dans ExploitWatch (check 22.12.2026 : Vaudoise, Transa)
    read_urls: set = set()   # flux déjà lus par ExploitWatch : comptés une seule fois
    # 1) ExploitWatch : 47 sources pro déjà dédoublonnées
    try:
        d = HTTP.get("https://exploitwatch.net/data.json", timeout=60).json()
        names = d.get("source_names", {})
        for c in d.get("stories", []):   # les règles lisent le titre d'origine ; la page publiée montre l'anglais (tools/english_out.py)
            c["title"] = c.get("orig") or c["title"]
        for c in d.get("stories", []):
            if AI_RE.search(c["title"]) and not NOISE_RE.search(c["title"]):
                out["stories"].append({"title": c["title"], "link": c["link"], "date": c["last"], "summary": c.get("summary", "")[:260],
                                       "sources": [names.get(s, s) for s in c["sources"]][:4], "topic": topic(c["title"]),
                                       "swiss": c.get("swiss", False), "cc": c.get("cc") or [],
                                       "status": c.get("status"), "_ew": c.get("id")})
        out["countries"] = d.get("countries", {})
        ew_articles(out["stories"])
        _df: dict = {}
        _rec = [c for c in d.get("stories", []) if c.get("last", "") >= (NOW - dt.timedelta(days=14)).strftime("%Y-%m-%d")]   # rareté d'un nom : jugée sur 14 jours (data.json couvre un an depuis le 23.12.2026)
        _low = {w for c in _rec for w in re.findall(r"\b[a-zà-ÿ][a-zà-ÿ0-9&\-]{4,}\b", c["title"])}   # mot courant : jamais un nom de victime
        for c in _rec:
            for w in set(re.findall(r"\b[A-ZÀ-Ý][A-Za-zÀ-ÿ0-9&\-]{4,}\b", c["title"])):
                _df[w] = _df.get(w, 0) + 1
        for c in _rec:
            if c.get("swiss") and c.get("category") == "incident" and c.get("last", "") >= (NOW - dt.timedelta(days=7)).strftime("%Y-%m-%d"):
                swiss_names |= {w for w in re.findall(r"\b[A-ZÀ-Ý][A-Za-zÀ-ÿ0-9&\-]{4,}\b", c["title"]) if _df.get(w, 0) <= 3 and w.lower() not in _low and w.lower() not in GENERIC_NAMES
                                     and w not in ("Assurances", "Attacke", "Namen", "Risiko", "Breaks", "Intensify", "Erneuter", "Michel", "Terre", "Personendaten", "Ransomware-Angriffen", "Mega-Cyberangriff", "Uhrenriesen", "Golfspielern", "Kirchgemeinde",
                                                   "Tausende", "Hackern", "Organisationen", "Newsletter-Dienst", "Krypto-Mails", "Fischerei", "Camping", "Corner")}
        common |= {w for c in d.get("stories", []) for w in re.findall(r"\b[a-zà-ÿ][\wà-ÿ-]{2,}", c["title"])}
        victims |= attack_victims(_rec, common)
        kev = (d.get("vulns", {}).get("kev") or {}).get("latest") or []
        exploited = {r["cve"] for r in kev}
        n_ew = (d.get("status") or {}).get("sources_ok")   # flux lus avec succès : ni refus (robots.txt) ni panne
        read_urls = {feed_key(x["url"]) for x in d.get("sources") or [] if x.get("url") and x.get("ok") and not x.get("robots_blocked")}
        out["sources"].append({"name": f"ExploitWatch ({n_ew or 'several hundred'} professional sources)", "ok": True, "count": n_ew})
    except Exception as e:  # noqa: BLE001
        exploited = set()
        out["sources"].append({"name": "ExploitWatch", "ok": False, "error": str(e)[:120]})
    # catalogue KEV complet (ExploitWatch ne donne que les 60 derniers ajouts) : 1 appel, copie GitHub de la CISA
    kev_added: dict = {}   # date d'ajout au catalogue : une alerte n'est levée que pour un ajout récent
    for kev_url in ("https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
                    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"):
        try:
            kev_rows = HTTP.get(kev_url, timeout=60).json()["vulnerabilities"]
            exploited |= {v["cveID"] for v in kev_rows}
            kev_added = {v["cveID"]: v.get("dateAdded") or "" for v in kev_rows}
            break
        except Exception:  # noqa: BLE001
            continue
    # 2) flux spécialisés IA
    for feed_def in EXTRA_FEEDS:
        name, url, only = feed_def[0], feed_def[1], (feed_def[2] if len(feed_def) > 2 else "")
        if not robots_allowed(url):
            out["sources"].append({"name": name, "ok": True, "items": 0, "robots_blocked": True})
            print(f"source non lue (robots.txt du site) : {name}")
            continue
        try:
            f = feedparser.parse(HTTP.get(url, timeout=40).content)
            n = 0
            for e in f.entries[:100 if "q=site:" in url else 60 if "news.google.com" in url else 30]:
                tp = e.get("published_parsed") or e.get("updated_parsed")
                when = dt.datetime(*tp[:6], tzinfo=dt.timezone.utc) if tp else NOW
                if NOW - when > dt.timedelta(days=365):
                    continue
                title = clean(e.get("title", ""))
                if ROUNDUP_RE.search(title):   # récap « En bref : X, Y, Z » : pas une attaque
                    continue
                if only == "sec" and not SEC_TITLE_RE.search(title):
                    continue
                if only == "ai" and not AI_RE.search(f"{title} {clean(e.get('summary', ''))[:300]}"):
                    continue
                gnews = "news.google.com" in url
                if gnews:   # « Titre - Journal » ; le résumé ne contient que le titre et le nom du journal
                    title = re.sub(r"\s+[-–|]\s+[^-–|]{2,60}$", "", title)
                    # site d'un spécialiste de l'IA (« q=site: ») : le sujet est l'IA même sans le mot dans le titre
                    if ("q=site:" not in url and not AI_RE.search(title)) or NOISE_RE.search(title) or re.match(r"About this\b|Gartner", title):
                        continue
                out["stories"].append({"title": title, "link": e.get("link", ""), "date": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
                                       "summary": "" if gnews else clean(e.get("summary", ""))[:260], "sources": [name], "topic": topic(title),
                                       "swiss": bool(gnews and re.search(r"\b(suisse|schweiz\w*|swiss|switzerland|svizzer\w*)\b", title, re.I)),
                                       "specialist": not gnews})
                n += 1
            out["sources"].append({"name": name, "ok": len(f.entries) > 0, "items": n, **({"shared": True} if feed_key(url) in read_urls else {})})
            print(f"source {'OK' if f.entries else 'VIDE'} : {name} · {len(f.entries)} entrées, {n} gardées")
        except Exception as e:  # noqa: BLE001
            out["sources"].append({"name": name, "ok": False, "error": str(e)[:120]})
            print(f"source KO : {name} · {str(e)[:80]}")
    # 2 bis) blogs sans flux : adresses nouvelles du plan du site
    try:
        import new_pages

        def page_text(u):
            r = HTTP.get(u, timeout=40)
            r.raise_for_status()
            return r.text
        fresh, st = new_pages.collect(page_text, robots_allowed, NOW)
        out["sources"] += st
        out["stories"] += [{"title": x["title"], "link": x["link"], "date": x["date"], "summary": "", "sources": [x["name"]], "topic": topic(x["title"]),
                            "swiss": False, "specialist": True} for x in fresh if SEC_TITLE_RE.search(x["title"])]
        print(f"nouvelles pages : {st}")
    except Exception as e:  # noqa: BLE001
        print(f"nouvelles pages ignorées : {str(e)[:120]}")
    out["stories"], notices = reviewed_cases.take_notices(out["stories"])   # avis officiels relus : ni triés ni réunis par l'IA
    # tri par l'IA (Claude Haiku) : retire les articles hors sujet, corrige la catégorie ; sans clé, rien ne change
    try:
        import ai_relevance
        out["stories"], st = ai_relevance.apply(HTTP, out["stories"])
        print(f"tri IA : {st}", flush=True)
        if st["enabled"]:
            out["sources"].append({"name": f"AI relevance check ({st['model']})", "ok": not st["error"], "count": st["removed"], "internal": True})
    except Exception as e:  # noqa: BLE001
        print(f"tri IA ignoré : {str(e)[:120]}")
    # pays cités (titre + résumé) pour tous les sujets, y compris les sources spécialisées
    C = out.get("countries", {})
    alias = {"U.S.": "US", "US": "US", "USA": "US", "American": "US", "FBI": "US", "CISA": "US", "Chinese": "CN", "Russian": "RU",
             "Russia": "RU", "North Korea": "KP", "North Korean": "KP", "Iranian": "IR", "Israeli": "IL", "Ukrainian": "UA",
             "British": "GB", "UK": "GB", "NCSC UK": "GB", "German": "DE", "French": "FR", "Italian": "IT", "Spanish": "ES",
             "Dutch": "NL", "Netherlands": "NL", "Nederland": "NL", "Nederlandse": "NL", "Pays-Bas": "NL", "Niederlande": "NL", "Japanese": "JP", "Korean": "KR", "South Korea": "KR", "Indian": "IN", "Australian": "AU",
             "Canadian": "CA", "Brazilian": "BR", "Swiss": "CH", "Taiwanese": "TW", "Singapore": "SG", "European": "EU",
             # capitales citées pour l'État, et groupes étatiques connus (attribution publique)
             "Beijing": "CN", "Moscow": "RU", "Kremlin": "RU", "Pyongyang": "KP", "Tehran": "IR", "Washington": "US",
             "APT28": "RU", "APT29": "RU", "Fancy Bear": "RU", "Cozy Bear": "RU", "Sandworm": "RU", "Midnight Blizzard": "RU",
             "Forest Blizzard": "RU", "Seashell Blizzard": "RU", "Star Blizzard": "RU", "Gamaredon": "RU", "Turla": "RU",
             "Lazarus": "KP", "Kimsuky": "KP", "Andariel": "KP", "APT37": "KP", "APT38": "KP", "Famous Chollima": "KP",
             "Salt Typhoon": "CN", "Volt Typhoon": "CN", "Silk Typhoon": "CN", "Flax Typhoon": "CN", "Linen Typhoon": "CN",
             "APT41": "CN", "APT40": "CN", "APT31": "CN", "Mustang Panda": "CN",
             "Charming Kitten": "IR", "APT33": "IR", "APT34": "IR", "APT35": "IR", "APT42": "IR", "MuddyWater": "IR", "OilRig": "IR"}
    names = {v["name"]: cc for cc, v in C.items() if v["name"] not in ("Georgia", "Lebanon")}   # aussi des lieux américains : jamais lus seuls
    # les titres arrivent en 7 langues (« Perú », « Deutschland », « Brasil ») : sans ces noms, l'attaque manquait sur la carte (23.12.2026)
    names.update({k: v for k, v in country_words.COUNTRY_WORDS.items() if v in C})
    # États américains (« l'assurance chômage du Kansas ») ; Georgia, aussi un pays, reste à part
    names.update({k: "US" for k in ("Alabama", "Alaska", "Arizona", "Arkansas", "California", "Californie", "Kalifornien", "Colorado", "Connecticut", "Florida",
                                     "Hawaii", "Idaho", "Illinois", "Indiana", "Iowa", "Kansas", "Kentucky", "Louisiana", "Maryland", "Massachusetts", "Michigan",
                                     "Minnesota", "Missouri", "Nebraska", "Nevada", "New Jersey", "New York", "North Carolina", "Ohio", "Oklahoma", "Oregon",
                                     "Pennsylvania", "South Carolina", "Tennessee", "Texas", "Utah", "Virginia", "Wisconsin")})
    names.update({k: v for k, v in alias.items() if v in C})
    # la Corée du Nord n'est pas dans la liste des pays de la carte : la reconnaître quand même, sinon « North Korean » était lu
    # « Korean » et l'attaque comptait pour la Corée du Sud (audit 30.12.2026). Elle est retirée juste après : attaquant, pas victime
    names.update({k: "KP" for k in [*(k for k, v in alias.items() if v == "KP"), *(k for k, v in country_words.COUNTRY_WORDS.items() if v == "KP"),
                                    "Corea del Nord", "Corea del Norte", "Coreia do Norte", "Noord-Korea", "Noord-Koreaanse"]})
    if names:
        crx = re.compile(r"\b(" + "|".join(sorted(map(re.escape, names), key=len, reverse=True)) + r")\b")
        for s in out["stories"]:
            found = set(s.get("cc") or []) | {names[m] for m in crx.findall(f"{s['title']} {s.get('summary', '')}".replace('U.S.', 'US '))}
            if "KP" not in C:
                found.discard("KP")
            # « NCSC » néerlandais ou britannique : un titre qui parle des Pays-Bas sans citer la Suisse n'est pas suisse
            if "NL" in found and not re.search(r"\b(suisse|schweiz\w*|swiss|switzerland|svizzer\w*)\b", f"{s['title']} {s.get('summary', '')}", re.I):
                s["swiss"] = False
                found.discard("CH")
            if not s.get("swiss") and swiss_names and any(w in swiss_names for w in re.findall(r"\b[A-ZÀ-Ý][A-Za-zÀ-ÿ0-9&\-]{4,}\b", s["title"])):
                s["swiss"] = True   # même victime qu'une histoire suisse d'ExploitWatch
            if s.get("swiss"):
                found.add("CH")
            # « New Mexico » est un État américain : ne pas colorier le Mexique pour cela (signalé le 23.12.2026)
            txt = f"{s['title']} {s.get('summary', '')}"
            nm = r"\b(New Mexico|Nuevo M[eé]xico|Nouveau[- ]Mexique)\b"
            if re.search(nm, txt, re.I):
                if not re.search(r"\b(M[eé]xic|Mexiqu|Mexik)", re.sub(nm, " ", txt, flags=re.I), re.I):
                    found.discard("MX")
                found.add("US")
            s["cc"] = sorted(found)
        # flèches attaquant -> cible : seulement quand le TITRE attribue l'attaque à un État ou à un groupe étatique connu
        ATT = {"RU": r"russian|russia-linked|russia-backed|pro-russian|kremlin|apt28|apt29|fancy bear|cozy bear|sandworm|midnight blizzard|forest blizzard|star blizzard|gamaredon|turla|russe|russisch",
               "CN": r"chinese|china-linked|china-nexus|china-backed|salt typhoon|volt typhoon|silk typhoon|flax typhoon|apt41|apt40|apt31|mustang panda|chinois|chinesisch",
               "KP": r"north korean|north korea|dprk|lazarus|kimsuky|andariel|famous chollima|nord-cor|nordkorea",
               "IR": r"iranian|iran-linked|iran-backed|pro-iran|charming kitten|muddywater|oilrig|apt3[345]|apt42|iranien|iranisch"}
        ATT = {k: re.compile(r"\b(" + v + r")", re.I) for k, v in ATT.items()}
        ACT = re.compile(r"\b(target|attack|hack|breach|spy|espionage|campaign|infiltrat|compromis|stole|steal|exploit(?!ant)|phish|deepfake|scam|intrusion|cibl|attaqu|pirat|angriff|angegriffen)", re.I)
        flows = []
        for s in out["stories"]:
            if not ACT.search(s["title"]):   # toutes catégories : une recherche qui documente une campagne attribuée compte aussi
                continue
            src = [k for k, rx in ATT.items() if rx.search(s["title"])]
            if len(src) != 1:
                continue
            for dst in s["cc"]:
                if dst != src[0] and dst in C and src[0] in C and dst != "EU":
                    flows.append({"from": src[0], "to": dst, "date": s["date"][:10], "title": s["title"], "link": s["link"]})
        out["flows"] = flows
        out["flow_pts"] = {cc: [C[cc]["lat"], C[cc]["lon"]] for cc in {f["from"] for f in flows} | {f["to"] for f in flows} if C.get(cc, {}).get("lat") is not None}
    out["stories"], _ = reviewed_cases.take_notices(out["stories"])   # le tri de l'IA a pu remettre « attaque » sur un lien relu
    ordinary, reviewed_aggregates = reviewed_cases.partition(out["stories"])
    seen, uniq = set(), []
    for s in sorted(ordinary, key=lambda s: s["date"], reverse=True):
        k = re.sub(r"\W+", "", s["title"].lower())[:80]
        if k and k not in seen:
            seen.add(k)
            uniq.append(s)
    out["stories"] = merge_same_story(uniq, frozenset(victims), frozenset(common))[:2500]
    out["stories"] = reviewed_cases.restore(reviewed_cases.merge_replays(join_same(out["stories"])), reviewed_aggregates, NOW)
    out["stories"] = sorted(out["stories"] + notices, key=lambda s: s["date"], reverse=True)
    # 3) CVE des produits IA (NVD, 30 jours)
    key = os.environ.get("NVD_API_KEY")
    cves = {}
    nvd_done: set = set()
    out["nvd_errors"] = 0   # recherches sans réponse : une liste annuelle n'est figée que s'il n'y en a aucune
    for kw, (a, b), last_try in [(kw, w, n) for kw in AI_PRODUCTS for w in nvd_windows(NOW) for n in (False, True)]:
        if (kw, a) not in nvd_done:
            try:
                r = HTTP.get("https://services.nvd.nist.gov/rest/json/cves/2.0", timeout=60, headers={"apiKey": key} if key else {},
                             params={"keywordSearch": kw, "pubStartDate": a.strftime("%Y-%m-%dT%H:%M:%S.000"),
                                     "pubEndDate": b.strftime("%Y-%m-%dT%H:%M:%S.000"), "resultsPerPage": 300})
                r.raise_for_status()
                for v in r.json().get("vulnerabilities", []):
                    c = v["cve"]
                    m = c.get("metrics", {})
                    score = next((m[k][0]["cvssData"]["baseScore"] for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30") if m.get(k)), None)
                    desc = next((x["value"] for x in c.get("descriptions", []) if x["lang"] == "en"), "")
                    cves[c["id"]] = {"cve": c["id"], "product": kw, "published": c.get("published", "")[:10], "cvss": score,
                                     "desc": desc[:240], "exploited": c["id"] in exploited, "_full": desc}
                nvd_done.add((kw, a))
            except Exception:  # noqa: BLE001
                out["nvd_errors"] += last_try   # deux essais, puis compté comme manquant
            time.sleep(0.8 if key else 6.5)
    # la recherche NVD par mot-clé ramène aussi des produits qui citent seulement le mot (« LibreChat, a ChatGPT clone »,
    # « Open5GS WebUI ») : étiquette vérifiée sur la fiche officielle CVE, hors IA écarté
    import cvecheck
    aff_cache = cvecheck.load()
    cvecheck.prefetch(aff_cache, list(cves))
    n_out = 0
    for cid in list(cves):
        lab = cvecheck.check(aff_cache, cid, cves[cid]["product"], cves[cid].pop("_full", cves[cid]["desc"]), AI_PRODUCTS)
        if lab is None:
            del cves[cid]
            n_out += 1
        else:
            cves[cid]["product"] = lab
    cvecheck.save(aff_cache)
    print(f"CVE IA : {len(cves)} gardées, {n_out} écartées (pas un outil IA)", flush=True)
    # GitHub Advisory Database : failles des librairies IA, souvent publiées avant la NVD
    GHSA_PKGS = [("pip", "langchain", "LangChain"), ("pip", "langchain-core", "LangChain"), ("pip", "langchain-community", "LangChain"),
                 ("pip", "langflow", "Langflow"), ("pip", "llama-index", "LlamaIndex"), ("pip", "llama-index-core", "LlamaIndex"),
                 ("pip", "vllm", "vLLM"), ("pip", "litellm", "LiteLLM"), ("pip", "ray", "Ray"), ("pip", "mlflow", "MLflow"), ("pip", "gradio", "Gradio"), ("pip", "open-webui", "Open WebUI"),
                 ("pip", "transformers", "Hugging Face"), ("pip", "mcp", "Model Context Protocol"), ("npm", "flowise", "Flowise"),
                 ("npm", "@modelcontextprotocol/sdk", "Model Context Protocol"), ("go", "github.com/ollama/ollama", "Ollama")]
    gh_head = {"Accept": "application/vnd.github+json"}
    if os.environ.get("GITHUB_TOKEN"):
        gh_head["Authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]
    since = (NOW - dt.timedelta(days=365)).strftime("%Y-%m-%d")
    n_gh = 0
    for eco, pkg, prod in GHSA_PKGS:
        try:
            r = HTTP.get("https://api.github.com/advisories", headers=gh_head, timeout=40,
                         params={"ecosystem": eco, "affects": pkg, "published": f">={since}", "per_page": 100, "type": "reviewed"})
            r.raise_for_status()
            for a in r.json():
                cid = a.get("cve_id")
                if not cid:
                    continue
                n_gh += 1
                if cid in cves:
                    cves[cid].setdefault("ghsa", a.get("ghsa_id"))
                    continue
                cvss = (a.get("cvss_severities") or {}).get("cvss_v4", {}).get("score") or (a.get("cvss") or {}).get("score") or \
                    (a.get("cvss_severities") or {}).get("cvss_v3", {}).get("score")
                cves[cid] = {"cve": cid, "product": prod, "published": (a.get("published_at") or "")[:10], "cvss": cvss or None,
                             "desc": (a.get("summary") or "")[:240], "exploited": cid in exploited, "ghsa": a.get("ghsa_id")}
        except Exception:  # noqa: BLE001
            pass
    out["sources"].append({"name": "GitHub Advisory Database", "ok": n_gh > 0, "count": n_gh})
    # exploitées, puis toutes celles des 30 derniers jours, puis les plus graves : la limite ne coupe plus les failles récentes
    # (avant : 600 premières par CVSS, tout ce qui était < 8.1 disparaissait des compteurs 7 j / 30 j et du Top 15)
    d30 = (NOW - dt.timedelta(days=30)).strftime("%Y-%m-%d")
    out["cves"] = sorted(cves.values(), key=lambda r: (not r["exploited"], r["published"] < d30, -(r["cvss"] or 0)))[:2000]
    for c in out["cves"]:
        if kev_added.get(c["cve"]):
            c["kev_added"] = kev_added[c["cve"]]
    # EPSS (FIRST) : probabilité d'exploitation dans les 30 jours
    ids = [c["cve"] for c in out["cves"]]
    for i in range(0, len(ids), 80):
        try:
            r = HTTP.get("https://api.first.org/data/v1/epss", params={"cve": ",".join(ids[i:i + 80])}, timeout=60)
            ep = {x["cve"]: float(x["epss"]) for x in r.json().get("data", [])}
            for c in out["cves"]:
                if c["cve"] in ep:
                    c["epss"] = ep[c["cve"]]
        except Exception:  # noqa: BLE001
            pass
    Path("data").mkdir(exist_ok=True)
    # 4) Incidents IA documentés : AI Incident Database (filtrés sécurité) + études de cas MITRE ATLAS
    SEC = re.compile(r"\b(attack|hack|deepfake|fraud|scam|phish|inject|jailbreak|malware|ransom|breach|exploit|leak|impersonat|cyber|"
                     r"stolen|theft|poison|backdoor|extort|espionage|spoof|vulnerab|compromis|bot\s?net|voice clon)", re.I)
    try:
        f = feedparser.parse(HTTP.get("https://incidentdatabase.ai/rss.xml", timeout=40).content)
        inc = []
        for e in f.entries:
            t = clean(e.get("title", "")); d = clean(e.get("summary", ""))
            if not SEC.search(f"{t} {d}"):
                continue
            m = re.search(r"incidentdatabase\.ai/cite/(\d+)", e.get("summary", "") + " " + e.get("link", ""))
            pub = e.get("published_parsed") or e.get("updated_parsed")
            inc.append({"title": t, "link": f"https://incidentdatabase.ai/cite/{m.group(1)}" if m else e.get("link"),
                        "id": m.group(1) if m else "", "date": time.strftime("%Y-%m-%d", pub) if pub else ""})
        seen = set()
        out["aiid"] = [x for x in inc if not (x["id"] in seen or seen.add(x["id"]))][:30]
        out["sources"].append({"name": "AI Incident Database", "ok": True})
    except Exception as e:  # noqa: BLE001
        out["aiid"] = []
        out["sources"].append({"name": "AI Incident Database", "ok": False, "error": str(e)[:120]})
    try:
        import yaml
        import posixpath
        base, path = "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/", "dist/ATLAS-latest.yaml"
        for _ in range(4):  # les fichiers « latest » sont des liens symboliques en texte
            txt = HTTP.get(base + path, timeout=60).text
            if len(txt) < 200 and txt.strip().endswith((".yaml", ".yml")):
                path = posixpath.normpath(posixpath.join(posixpath.dirname(path), txt.strip()))
                continue
            break
        cs = yaml.safe_load(txt).get("case-studies") or {}
        cs = list(cs.values()) if isinstance(cs, dict) else cs
        out["atlas"] = sorted(({"id": c.get("id"), "name": c.get("name"), "date": str(c.get("start-date") or c.get("incident-date") or c.get("created-date") or "")[:10],
                                "type": c.get("type") or "", "target": c.get("target") or "", "reporter": c.get("reporter") or "",
                                "summary": clean(str(c.get("description") or c.get("summary") or ""))[:300]}
                               for c in cs if c.get("id")), key=lambda c: c["date"], reverse=True)
        out["sources"].append({"name": "MITRE ATLAS", "ok": True})
    except Exception as e:  # noqa: BLE001
        out["atlas"] = []
        out["sources"].append({"name": "MITRE ATLAS", "ok": False, "error": str(e)[:120]})
    # 5) recherche : prépublications arXiv, dans une rubrique à part (jamais comptées comme actualités)
    try:
        import papers
        out["papers"], src = papers.collect(HTTP, robots_allowed, NOW)
        out["sources"].append(src)
    except Exception as e:  # noqa: BLE001
        out["papers"] = []
        print(f"arXiv ignoré : {str(e)[:120]}")
    try:   # rôle de l'IA dans chaque attaque, une fois les doublons réunis
        import ai_role
        print(f"rôle de l'IA : {ai_role.apply(HTTP, out['stories'])}", flush=True)
    except Exception as e:  # noqa: BLE001
        print(f"rôle de l'IA ignoré : {str(e)[:120]}")
    Path("data/ai.json").write_text(json.dumps(out, ensure_ascii=False), encoding="utf-8")
    print(f"{len(out['stories'])} stories, {len(out['cves'])} AI CVEs (GitHub advisories: {n_gh})")


if __name__ == "__main__":
    main()
