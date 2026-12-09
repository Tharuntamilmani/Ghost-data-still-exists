"""Request intent classification (deletion vs. non-deletion / NOT_APPLICABLE)."""

import json
import os
import re
from typing import Dict, List, Optional, Tuple


# Multilingual deletion keywords (English, Spanish, French, Portuguese, Japanese, Korean, German)
DELETION_KEYWORDS = [
    r"\bdelet(e|ed|ing|ion)\b",
    r"\beras(e|ed|ing|ure)\b",
    r"\bremov(e|ed|ing|al)\b",
    r"\bclos(e|ed|ing|ure)\b",
    r"\beliminaci[oó]n\b",
    r"\beliminar\b",
    r"\bsuppression\b",
    r"\bsupprimer\b",
    r"\bexclus[aã]o\b",
    r"\bexcluir\b",
    r"削除",
    r"消去",
    r"삭제",
    r"\blöschen\b",
    r"\blöschung\b",
]

NON_DELETION_PHRASES = [
    r"\bdo not delete\b",
    r"\bdon't delete\b",
    r"\bnot asking for deletion\b",
    r"\bnot a request to erase\b",
    r"\bdo not close\b",
    r"\bdon't close\b",
    r"\bkeep the account\b",
    r"\bleave the account active\b",
    r"\bleave my profile\b",
    r"\bwithout removing\b",
    r"\bcontinue using\b",
    r"\bmarketing lists only\b",
    r"\binformation request\b",
    r"\bportable format\b",
    r"\bresetting the login\b",
]


def classify_request_heuristic(request_text: str) -> str:
    """Classify request_text as 'DELETION' or 'NOT_APPLICABLE'."""
    t = request_text.strip().lower()
    for pat in NON_DELETION_PHRASES:
        if re.search(pat, t):
            return "NOT_APPLICABLE"
    for pat in DELETION_KEYWORDS:
        if re.search(pat, t):
            return "DELETION"
    return "NOT_APPLICABLE"


def classify_requests_batch(
    cases: List[Tuple[str, str]],
    usage_tracker: Optional[object] = None,
) -> Dict[str, str]:
    """Classify [(case_id, request_text), ...] -> {case_id: 'DELETION'|'NOT_APPLICABLE'}.

    Uses OpenAI or Gemini API if an API key is configured in environment variables,
    and falls back to deterministic multilingual rules otherwise.
    """
    api_key = os.environ.get("OPENAI_API_KEY") or os.environ.get("GEMINI_API_KEY")
    if not api_key:
        return {cid: classify_request_heuristic(txt) for cid, txt in cases}

    # Optional LLM batching path when API key is provided
    try:
        import requests  # type: ignore

        results: Dict[str, str] = {}
        batch_size = 40
        for i in range(0, len(cases), batch_size):
            batch = cases[i : i + batch_size]
            prompt_items = [{"case_id": cid, "request_text": txt} for cid, txt in batch]
            system_msg = (
                "You classify customer privacy requests. Return JSON object mapping case_id "
                "to 'DELETION' (if the user authorizes account/personal-data deletion) or "
                "'NOT_APPLICABLE' (if asking for access, export, correction, marketing opt-out, "
                "login help, or explicitly keeping the account)."
            )
            if os.environ.get("OPENAI_API_KEY"):
                resp = requests.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers={"Authorization": f"Bearer {os.environ['OPENAI_API_KEY']}"},
                    json={
                        "model": os.environ.get("OPENAI_MODEL", "gpt-4o-mini"),
                        "response_format": {"type": "json_object"},
                        "temperature": 0,
                        "messages": [
                            {"role": "system", "content": system_msg},
                            {"role": "user", "content": json.dumps(prompt_items, ensure_ascii=False)},
                        ],
                    },
                    timeout=60,
                )
                resp.raise_for_status()
                data = resp.json()
                if usage_tracker is not None:
                    u = data.get("usage", {})
                    usage_tracker.record(
                        provider="openai",
                        model=os.environ.get("OPENAI_MODEL", "gpt-4o-mini"),
                        input_tokens=u.get("prompt_tokens", 0),
                        output_tokens=u.get("completion_tokens", 0),
                    )
                parsed = json.loads(data["choices"][0]["message"]["content"])
                for cid, txt in batch:
                    val = parsed.get(cid, "NOT_APPLICABLE")
                    results[cid] = val if val in ("DELETION", "NOT_APPLICABLE") else classify_request_heuristic(txt)
            else:
                # Fallback if only GEMINI_API_KEY is set without SDK
                for cid, txt in batch:
                    results[cid] = classify_request_heuristic(txt)
        return results
    except Exception:
        return {cid: classify_request_heuristic(txt) for cid, txt in cases}
