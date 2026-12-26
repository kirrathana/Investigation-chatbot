"""Offline TN Police Tanglish & Tamil Forensic Glossary normalizer.
Converts Tanglish / Tamil / English investigative queries into structured intents and parameters.
Zero external calls. Zero LLM required.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# Tamil script & Tanglish → English forensic glossary
TANGLISH_GLOSSARY: list[tuple[str, str]] = [
    # Tamil script terms
    ("இரவு", "night"),
    ("காலை", "morning"),
    ("அழைப்புகள்", "calls"),
    ("அழைப்பு", "call"),
    ("வங்கி", "bank"),
    ("பணம்", "money"),
    ("பரிமாற்றம்", "transaction"),
    ("மற்றும்", "and"),
    ("ஒரே", "same"),
    ("கணக்கு", "account"),
    ("தொடர்பு", "link"),
    ("வேறு வழக்குகளில்", "cross case"),
    ("வேறு வழக்கு", "cross case"),
    ("மற்ற வழக்கு", "cross case"),
    ("உள்ளதா", "exists"),
    ("அடுத்த நடவடிக்கை", "next steps"),
    ("சட்டப் பிரிவு", "legal section"),
    ("சட்டம்", "legal section"),
    ("நோட்டீஸ்", "notice"),
    ("காட்டு", "show"),
    ("கொடு", "give"),
    ("யாருக்கு", "to whom"),
    ("எத்தனை", "how many"),
    ("விவரம்", "details"),
    # Tanglish terms
    ("iravu", "night"),
    ("raathiri", "night"),
    ("rathiri", "night"),
    ("nightu", "night"),
    ("callum", "call and"),
    ("bankum", "bank and"),
    ("kall", "call"),
    ("panam", "money"),
    ("kaasu", "money"),
    ("yaaruku", "to whom"),
    ("yaruku", "to whom"),
    ("yaaru", "who"),
    ("kodu", "show"),
    ("kodunga", "show"),
    ("kaatu", "show"),
    ("kaatunga", "show"),
    ("sollu", "tell"),
    ("sollunga", "tell"),
    ("veru case", "cross case"),
    ("vera case", "cross case"),
    ("matha case", "cross case"),
    ("matra case", "cross case"),
    ("thodarbu", "link"),
    ("sambandham", "link"),
    ("adutha", "next"),
    ("nadavadikkai", "steps"),
    ("sattam", "legal section"),
    ("pirivu", "section"),
    ("moolam", "via"),
    ("udane", "rapid"),
    ("kootu", "aggregate"),
    ("kanakku", "account"),
    ("illa", "absent"),
    ("irukka", "exists"),
    ("eduthu", "extract"),
    ("pothu", "during"),
    ("neram", "time"),
    ("mani", "hour"),
    ("varai", "to"),
    ("muthal", "from"),
    ("lendhu", "from"),
]


@dataclass
class NormalizedQuery:
    original: str
    normalized: str
    detected_language: str
    intent: str
    params: dict[str, object] = field(default_factory=dict)
    matched_glossary_terms: list[str] = field(default_factory=list)


def _has_tamil_script(text: str) -> bool:
    return any("\u0B80" <= ch <= "\u0BFF" for ch in text)


def normalize_query(raw_query: str, ui_language: str = "en") -> NormalizedQuery:
    """Normalize Tanglish/Tamil/English query into a deterministic structured intent."""
    text = raw_query.strip()
    low = text.lower()
    matched_terms: list[str] = []

    norm = low
    for src, dst in TANGLISH_GLOSSARY:
        if src in norm:
            matched_terms.append(f"{src}→{dst}")
            norm = norm.replace(src, f" {dst} ")
    norm = re.sub(r"\s+", " ", norm).strip()

    lang = "ta" if (_has_tamil_script(text) or ui_language == "ta") else "en"

    # Extract phone number (10 digits)
    phone_match = re.search(r"(?<!\d)(?:\+?91[-\s]?)?([6-9]\d{9})(?!\d)", text)
    any_long_num = re.search(r"(?<!\d)(\d{11,18})(?!\d)", text)
    phone = phone_match.group(1) if phone_match else None

    # Extract hour range like "2 to 4", "1am to 5am", "2pm to 4pm", "2-4", "1 to 5"
    start_hour, end_hour = 2, 4
    has_explicit_hour_range = False
    hr_match = re.search(
        r"\b(\d{1,2})\s*(am|pm|hr|hrs|hour)?\s*(?:to|-|varai|–)\s*(\d{1,2})\s*(am|pm|hr|hrs|hour)?\b",
        norm,
    )
    if hr_match:
        sh, s_mer = int(hr_match.group(1)), (hr_match.group(2) or "").lower()
        eh, e_mer = int(hr_match.group(3)), (hr_match.group(4) or "").lower()
        if s_mer == "pm" and sh < 12:
            sh += 12
        elif s_mer == "am" and sh == 12:
            sh = 0
        if e_mer == "pm" and eh < 12:
            eh += 12
        elif e_mer == "am" and eh == 12:
            eh = 0
        if 0 <= sh <= 23 and 0 <= eh <= 23:
            start_hour, end_hour = sh, eh
            has_explicit_hour_range = True

    # Extract time window in minutes (e.g. "within 30 min", "15 minutes")
    win_match = re.search(r"\b(\d{1,3})\s*(?:min|mins|minute|minutes|nimidam)\b", norm)
    window_minutes = int(win_match.group(1)) if win_match else None

    # Extract IP address
    ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)
    ip_addr = ip_match.group(0) if ip_match else None

    params: dict[str, object] = {}
    if phone:
        params["phone"] = phone
    if ip_addr:
        params["ip"] = ip_addr
    if any_long_num:
        params["account_or_imei"] = any_long_num.group(1)
    params["start_hour"] = start_hour
    params["end_hour"] = end_hour
    if window_minutes:
        params["window_minutes"] = window_minutes

    # Deterministic intent classification (strict precedence: specific intents BEFORE generic "link")
    intent = "unknown"

    has_call_term = any(k in norm for k in ("call", "calls", "cdr", "phone", "ipdr"))
    has_bank_term = any(k in norm for k in ("bank", "txn", "transaction", "debit", "credit", "transfer", "money", "payment"))

    # 1. Explicit legal advisory (ON-DEMAND ONLY)
    if any(k in norm for k in ("legal", "section", "bns", "bnss", "bsa", "ipc", "it act", "66d", "66c", "94 bnss", "318", "63 bsa", "statute", "law ", "advisory")):
        if "notice" in norm and "draft" in norm:
            intent = "suggest_next_steps"
        else:
            intent = "legal_advisory"

    # 2. Call-to-bank temporal correlation (evaluated BEFORE generic "link" / "தொடர்பு")
    elif (has_call_term and has_bank_term) or "correlate" in norm:
        intent = "correlate_call_to_bank"

    # 3. Specific cross-case linkage phrases (evaluated BEFORE generic bank/mule & generic "link")
    elif any(k in norm for k in ("cross case", "cross-case", "other case", "another case", "linked case", "same imei", "shared imei", "shared account", "shared ip", "shared phone", "both cases", "case a", "case b")):
        intent = "cross_case_links"

    # 4. Mule cascades / bank-money flow analysis
    elif any(k in norm for k in ("mule", "cascade", "layer", "layering", "split", "rapid", "credit", "debit", "smurf", "routing", "money flow", "flow")) or (
        "bank" in norm and any(k in norm for k in ("money", "account", "txn", "transaction", "transfer"))
    ):
        intent = "mule_cascades"

    # 5. Night / explicit time-window calls
    elif (
        any(k in norm for k in ("night", "midnight", "late", "2 to 4", "02:00", "2-4", "odd hour", "early morning"))
        or (has_explicit_hour_range and (has_call_term or "between" in norm or "am" in norm or "pm" in norm or "hour" in norm))
        or (has_call_term and ("to whom" in norm or "who" in norm or phone is not None))
    ):
        intent = "night_calls"

    # 6. Next investigative steps
    elif any(k in norm for k in ("next step", "next", "what should", "checklist", "action", "suggest", "recommend", "notice", "plan", "proceed")):
        intent = "suggest_next_steps"

    # 7. Generic "link" fallback (ONLY after specific call-bank, bank-money, and time-window intents)
    elif "link" in norm:
        intent = "cross_case_links"

    # 8. Specific entity lookup (for anti-fabrication check when absent!)
    elif phone or ip_addr or any_long_num or any(k in norm for k in ("find", "search", "check", "exists", "lookup", "details", "show")):
        intent = "entity_lookup"

    return NormalizedQuery(
        original=raw_query,
        normalized=norm,
        detected_language=lang,
        intent=intent,
        params=params,
        matched_glossary_terms=matched_terms,
    )
