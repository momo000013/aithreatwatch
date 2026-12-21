"""Vérifie le produit d'une CVE trouvée par recherche NVD par mot-clé.

La recherche NVD (keywordSearch) trouve le mot n'importe où dans la description : « LibreChat, a ChatGPT clone »
sort sous ChatGPT, « Open5GS WebUI » sous Open WebUI. On lit le champ officiel affected (vendor + product) de la fiche
CVE (CVE.org, sinon la copie GitHub du CVE Project), on garde l'étiquette si elle correspond, on prend le vrai nom du
produit si c'est un autre outil IA, et on écarte la CVE si ni la fiche ni la description ne parlent d'IA.
Cache : data/cve_affected.json (gardé entre deux exécutions par le workflow).
"""
from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import requests

CACHE = Path(__file__).resolve().parent / "data" / "cve_affected.json"
S = requests.Session()
S.headers["User-Agent"] = "AI Threat Watch (+https://aithreatwatch.net)"

# autres noms sous lesquels un produit suivi apparaît dans les fiches officielles
ALIAS = {
    "Hugging Face": ["huggingface", "hugging face", "transformers", "text-generation-inference", "smolagents", "diffusers",
                     "huggingface_hub", "accelerate", "peft", "safetensors", "tokenizers"],
    "Model Context Protocol": ["model context protocol", "modelcontextprotocol", "mcp"],
    "MCP server": ["mcp"],
    "ChatGPT": ["chatgpt"],   # pas « openai » : Codex CLI (OpenAI) n'est pas ChatGPT
    "Copilot": ["copilot"],
    "Triton Inference": ["triton"],
    "Open WebUI": ["open-webui", "open webui", "open_webui"],
    "vLLM": ["vllm"],
    "LlamaIndex": ["llama_index", "llama-index", "llamaindex"],
    "AnythingLLM": ["anything-llm", "anythingllm", "anything llm"],
    "LangChain": ["langchain"],
    "ComfyUI": ["comfyui", "comfy"],
}
AI_HINT = re.compile(r"(?<![A-Za-z])(AI|A\.I\.|LLMs?|GPT\w*|GenAI|generative|agents?|agentic|MCP|model context protocol|"
                     r"inference|machine learning|ML|deep learning|neural|diffusion|chatbot|chat ?bot|RAG|embeddings?|"
                     r"prompts?|language models?|transformers?|chatgpt|speech|text-to-speech|TTS|NLP|natural language|ollama|langchain|langflow|llama\w*|openai|anthropic|claude|"
                     r"gemini|copilot|mistral|qwen|deepseek|hugging ?face|model serving|model registry)(?![A-Za-z])", re.I)


# éditeurs dont le produit porte un nom suivi sans être un outil IA (SOCFortress CoPilot = plateforme SOC, pas Copilot)
NOT_AI_VENDORS = {"socfortress", "linux"}   # noyau Linux : « fix written by Copilot » dans la description n'en fait pas un outil IA
# vrai nom quand la fiche est vide (n/a) ou que le mot suivi n'est qu'une partie du nom
RENAME = [(re.compile(r"langchain[-_ ]chatchat", re.I), "Langchain-Chatchat"),
          (re.compile(r"gpt[-_ ]researcher", re.I), "GPT Researcher"),
          # extensions WordPress dont le nom cite ChatGPT : ce n'est pas ChatGPT
          (re.compile(r"MCP Server for Claude, ChatGPT|AI Engine . MCP Server", re.I), "WordPress MCP plugin")]


def _w(k: str, txt: str) -> bool:
    return bool(re.search(r"(?<![A-Za-z0-9])" + re.escape(k) + r"(?![A-Za-z0-9])", txt, re.I))


def load() -> dict:
    try:
        return json.loads(CACHE.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return {}


def save(cache: dict) -> None:
    CACHE.parent.mkdir(exist_ok=True)
    if len(cache) > 20000:
        cache = dict(list(cache.items())[-20000:])
    CACHE.write_text(json.dumps(cache, separators=(",", ":")), encoding="utf-8")


def _fetch(cve_id: str):
    y, n = cve_id.split("-")[1], cve_id.split("-")[2]
    for url in (f"https://cveawg.mitre.org/api/cve/{cve_id}",
                f"https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{y}/{n[:-3]}xxx/{cve_id}.json"):
        try:
            r = S.get(url, timeout=15)
            if r.status_code != 200:
                continue
            cna = (r.json().get("containers") or {}).get("cna") or {}
            return [[a.get("vendor") or "", a.get("product") or ""] for a in cna.get("affected") or []][:12]
        except Exception:  # noqa: BLE001
            continue
    return None


def prefetch(cache: dict, ids) -> None:
    todo = [c for c in dict.fromkeys(ids) if c not in cache]
    with ThreadPoolExecutor(12) as ex:
        for c, aff in zip(todo, ex.map(_fetch, todo)):
            if aff is not None:
                cache[c] = aff


def check(cache: dict, cve_id: str, label: str, desc: str, products: list[str]):
    """Renvoie l'étiquette produit à afficher, ou None si la CVE n'est pas un outil IA."""
    aff = [(a, b) for a, b in cache.get(cve_id) or [] if (a or b) and (a or "").lower() != "n/a"]
    if any((a or "").strip().lower() in NOT_AI_VENDORS for a, _ in aff):
        return None
    hay0 = " ".join(f"{a} {b}" for a, b in aff) + " " + (desc or "")
    for rx, name in RENAME:
        if rx.search(hay0):
            return name
    if not aff:
        return label   # fiche introuvable ou vide : on ne peut pas juger
    hay = " ".join(f"{a} {b}" for a, b in aff)
    if any(_w(k, hay) for k in [label] + ALIAS.get(label, [])):
        return label
    for p in products:   # un autre produit suivi (vLLM classé sous Hugging Face, Langflow sous MCP server)
        if p not in ("MCP server", "Model Context Protocol") and any(_w(k, hay) for k in [p] + ALIAS.get(p, [])):
            return p
    if AI_HINT.search(hay) or AI_HINT.search(desc or ""):
        prod = re.sub(r"\s+(version|v)\s*\d.*$", "", aff[0][1] or aff[0][0], flags=re.I).strip()
        return prod[:40]
    return None
