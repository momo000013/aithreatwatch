"""Fraudes et deepfakes : techniques et pertes, lues dans le titre ou le résumé. Rien n'est déduit : sans mot reconnu, la case reste vide."""
from __future__ import annotations

import re

KINDS = (("voice", "Voice cloning", r"voice[- ]?(clon\w*|imperson\w*|deepfake|scam|spoof\w*)|clon\w+ .{0,25}voices?|mimic .{0,20}voice|deepfake (voice|audio|robo-?calls?|phone)|audio deepfake|\bAI (voice|phone) scam|AI-generated voice|"
          r"used his voice|using .{0,15}AI voice|cloned (audio|call)|voix clon\w+|clonage .{0,8}(voix|vocal)|geklonte\w* stimme|stimm\w* .{0,12}geklon|voz clonad|clon\w+ de voz|voce clonata|clonazione .{0,8}voc\w+"),
         ("video", "Deepfake video or image", r"deep-?fake\w*.{0,25}(video|vidéo|livestream|clip|ads?\b|advert|news report|photo|image)|(video|vidéo|livestream|clip|photo|image)\w*.{0,25}deep-?fake|AI[- ]generated (video|image|photo)|face[- ]swap|fake video"),
         ("exec", "Fake executive or colleague", r"\b(CEO|CFO|COO)\b.{0,30}(voice|deepfake|scam|fraud|call|imperson)|(voice|deepfake|clone|imperson\w*|posing as).{0,40}(\bCEO|\bCFO|executive|chief financial|director)|fake (boss|executive|president)|fraude au président|CEO[- ]fraud|falscher chef|finance (worker|director)"),
         ("meeting", "Fake video meeting", r"(fake|deepfake|bogus) .{0,20}(zoom|teams|video) (call|meeting|conference)|(video|zoom|teams) (call|meeting|conference)\w*.{0,30}deepfake|fake video calls?"),
         ("interview", "Fake job candidate or recruiter", r"(fake|deepfake|bogus|sham) .{0,20}(job|interview|recruit\w*|candidate|applicant|IT worker)|(job|interview|candidate|applicant)\w*.{0,30}deepfake|IT workers?\b.{0,40}(north korea|fake)|north korea\w*.{0,40}IT workers?"),
         ("kyc", "Identity check (KYC) bypass", r"(bypass|fool|trick|beat|defeat|deepfake).{0,60}(\bKYC\b|liveness|(identity|biometric|face|facial) (verification|check|recognition|authentication|scan))|(\bKYC\b|liveness|(identity|biometric|face|facial) (verification|check|recognition|authentication|scan)).{0,60}(bypass|deepfake|fooled)|opening .{0,15}(bank )?accounts?.{0,25}deepfake|deepfake.{0,40}(bank )?accounts? open"),
         ("invest", "Fake investment", r"invest(ment|ing|or|issement|imento)?s?\b.{0,40}(scam|fraud|deepfake|arnaque|swindl)|(scam|fraud|deepfake|arnaque|swindl)\w*.{0,60}(invest|crypto\b|trading|betting)|crypto (deepfake|scam)"),
         ("romance", "Romance scam", r"romance|pig[- ]butcher|dating (app|scam)|love scam|arnaque sentimentale|sentimental"),
         ("family", "Fake relative or friend", r"(imperson\w*|faking|fake|posing as|clon\w+|voice).{0,40}(daughter|\bson\b|grandson|grandchild|relative|family member|\bfriend)|(daughter|\bson\b|grandparent|\bfriend)\w*.{0,30}(voice|deepfake)|family emergency|grandparent"))
RX = [(k, re.compile(rx, re.I)) for k, _, rx in KINDS]
NAMES = {k: n for k, n, _ in KINDS}
# un montant n'est une perte que s'il suit ou précède un verbe de perte ; jamais une rançon demandée, un prix ou une estimation générale
MONEY = r"(?:(?:US|HK|NT|S|A|C)?[$€£₹]\s?\d[\d,.]*\s?(?:million|billion|crore|lakh|[mk]\b|bn\b)?|(?:RM|Rs\.?|CHF|EUR|USD|AED|₱|P)\s?\d[\d,.]*\s?(?:million|billion|crore|lakh|[mk]\b)?|\d[\d,. ]*\s?(?:million|billion|crore|lakh)?\s?(?:euros?|dollars|pounds|francs|yuan))"
LOSS = re.compile(rf"\b(?:los(?:es?|t|ing)|cost(?:s|ing)?|steals?|stole|stolen|pa(?:ys|id) out|transfers?(?:red)?|swindle\w*|duped|defraud\w*|scammed|conned|drain\w*|cheated|heist|perd\w*|vol(?:e|é|ent))\b(?:(?!demand|ransom|worth of|up to|could|would).){{0,45}}?({MONEY})|"
                  rf"({MONEY})\s(?:\w+\s){{0,3}}(?:lost|stolen|heist|losses?)\b", re.I)


def techniques(text: str) -> list:
    return [k for k, rx in RX if rx.search(text)]


def loss(title: str) -> str:
    """Montant perdu écrit dans le titre, recopié tel quel ; vide sinon."""
    m = LOSS.search(title)
    return re.sub(r"\s+", " ", next(g for g in m.groups() if g)).strip(" .,") if m else ""
