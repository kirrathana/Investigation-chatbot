"""Offline local intent router.
Uses deterministic normalizer + read-only Forensic Sandbox tools (Zero-LLM-Math).
Supports optional local Ollama (strictly 127.0.0.1, opted in via USE_LOCAL_OLLAMA=1)
ONLY for phrasing natural-language summary prose over already-computed JSON results.
"""

from __future__ import annotations

import json
import os
from typing import Any

import httpx
from sqlalchemy.orm import Session

from .normalizer import NormalizedQuery, normalize_query
from .tools import (
    correlate_call_to_bank,
    find_cross_case_links,
    find_mule_cascades,
    get_legal_advisory,
    get_night_calls,
    lookup_entity_exact,
    refuse_if_absent,
    suggest_next_steps,
)


def _try_local_ollama_summary(prompt: str) -> str | None:
    """Optional strictly-localhost Ollama polish (disabled unless USE_LOCAL_OLLAMA=1)."""
    if os.getenv("USE_LOCAL_OLLAMA", "0") != "1":
        return None
    base_url = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
    # Enforce air-gap: reject any non-localhost URL
    if not (base_url.startswith("http://127.0.0.1") or base_url.startswith("http://localhost")):
        return None
    model = os.getenv("OLLAMA_MODEL", "llama3.2:3b")
    try:
        with httpx.Client(timeout=8.0) as client:
            resp = client.post(
                f"{base_url}/api/generate",
                json={"model": model, "prompt": prompt, "stream": False},
            )
            if resp.status_code == 200:
                return resp.json().get("response", "").strip() or None
    except Exception:
        return None
    return None


def _format_response_text(result: dict[str, Any], lang: str) -> str:
    tool = result.get("tool", "")

    if result.get("refused"):
        if lang == "ta":
            return (
                f"⚠️ **உறுதிப்படுத்தப்பட்ட பதிவு இல்லை ({result['missing_subject']})**\n\n"
                f"இந்த வழக்கில் அங்கீகரிக்கப்பட்டு பாகுபடுத்தப்பட்ட தரவுத்தளப் பதிவுகளில் `{result['missing_subject']}` கிடைக்கவில்லை. "
                f"AayvuDesk AI எந்தவொரு ஆதாரத்தையும் கற்பனையாக உருவாக்காது. முதலில் தொடர்புடைய மூலக் கோப்பை ஸ்கேன் செய்து அங்கீகரிக்கவும்."
            )
        return (
            f"⚠️ **Anti-Fabrication Refusal — Record Absent**\n\n"
            f"{result['reason']}"
        )

    if tool == "get_night_calls":
        p = result["parameters"]
        top = ", ".join(f"{x['number']} ({x['count']}×)" for x in result["top_counterparties"][:3]) or "None"
        if lang == "ta":
            return (
                f"**சரிபார்க்கக்கூடிய குறியீடுகள் (Verifiable Indicators):** "
                f"{p['start_hour']:02d}:00–{p['end_hour']:02d}:00 மணிக்குள் **{result['match_count']}** இரவு அழைப்புகள் கண்டறியப்பட்டன "
                f"(மொத்த நேரம்: **{result['total_duration_sec']} வினாடிகள்**, ஸ்கேன் செய்யப்பட்ட CDR: {result['total_case_cdr_scanned']}).\n"
                f"முக்கிய எதிர் எண்கள்: {top}.\n\n"
                f"_கீழே உள்ள நீல மேற்கோள் (Citation) பட்டன்களைக் கிளிக் செய்து மூல வரி மற்றும் SHA-256 ஹேஷை வலது பலகையில் சரிபார்க்கவும்._"
            )
        return (
            f"**Verifiable Indicators (Night-Window CDR {p['start_hour']:02d}:00–{p['end_hour']:02d}:00):** "
            f"Found **{result['match_count']}** call record(s) across {result['total_case_cdr_scanned']} scanned CDR rows "
            f"(total duration: **{result['total_duration_sec']} sec**).\n"
            f"Top counterparties: {top}.\n\n"
            f"_Click any blue citation pill below to inspect the exact raw CSV row and SHA-256 hash. Indicators only — not a conclusion of guilt._"
        )

    if tool == "find_mule_cascades":
        if result["cascade_count"] == 0:
            return (
                "No rapid credit → debit cascade indicators detected within the selected time window."
                if lang != "ta"
                else "தேர்ந்தெடுக்கப்பட்ட நேர வரம்பிற்குள் விரைவான வரவு → பற்று (Mule Cascade) குறியீடுகள் எதுவும் கண்டறியப்படவில்லை."
            )
        if lang == "ta":
            return (
                f"**சரிபார்க்கக்கூடிய குறியீடுகள் (Mule Cascade Indicators):** "
                f"{result['parameters']['window_minutes']} நிமிடங்களுக்குள் **{result['cascade_count']}** விரைவான பணப் பரிமாற்றச் சங்கிலிகள் கண்டறியப்பட்டன. "
                f"மொத்த வரவு: **₹{result['total_flagged_inflow']:,.2f}** → உடனடி வெளியேற்றம்: **₹{result['total_flagged_outflow']:,.2f}**.\n\n"
                f"_இது சரிபார்க்கக்கூடிய குறியீடு மட்டுமே; குற்றத் தீர்மானம் அல்ல. KYC மற்றும் பிரிவு 94 BNSS மூலம் சரிபார்க்கவும்._"
            )
        return (
            f"**Verifiable Indicators (Rapid Credit → Debit Cascades within {result['parameters']['window_minutes']} min):** "
            f"Flagged **{result['cascade_count']}** rapid pass-through cluster(s) across {result['total_bank_rows_scanned']} bank rows. "
            f"Total inflow: **₹{result['total_flagged_inflow']:,.2f}** → rapid outflow: **₹{result['total_flagged_outflow']:,.2f}**.\n\n"
            f"_Framed strictly as verifiable indicators — accounts may involve unwitting intermediaries. Click citations to inspect exact rows._"
        )

    if tool == "correlate_call_to_bank":
        if lang == "ta":
            return (
                f"**சரிபார்க்கக்கூடிய குறியீடுகள் (அழைப்பு ↔ வங்கி தொடர்பு ±{result['parameters']['window_minutes']} நிமி):** "
                f"{result['cdr_rows_scanned']} CDR மற்றும் {result['bank_rows_scanned']} வங்கிப் பதிவுகளில் **{result['correlation_count']}** நேரத் தொடர்புகள் கண்டறியப்பட்டன.\n\n"
                f"_நேர அருகாமை மட்டும் காரணகாரியத்தை நிரூபிக்காது; மூலப் பதிவுகளைக் கிளிக் செய்து சரிபார்க்கவும்._"
            )
        return (
            f"**Verifiable Indicators (Call ↔ Bank Temporal Correlation ±{result['parameters']['window_minutes']} min):** "
            f"Identified **{result['correlation_count']}** proximity pair(s) across {result['cdr_rows_scanned']} CDR and {result['bank_rows_scanned']} bank rows.\n\n"
            f"_Temporal proximity is an investigative lead only, not proof of causation. Inspect cited rows in the Evidence Inspector._"
        )

    if tool == "find_cross_case_links":
        if result["link_count"] == 0:
            return (
                "No shared IMEI, phone number, bank account, or public IP links found against other cases in the local database."
                if lang != "ta"
                else "உள்ளூர் தரவுத்தளத்தில் உள்ள மற்ற வழக்குகளுடன் பகிரப்பட்ட IMEI, தொலைபேசி, வங்கி கணக்கு அல்லது IP இணைப்புகள் எதுவும் இல்லை."
            )
        if lang == "ta":
            return (
                f"**குறுக்கு-வழக்கு இணைப்புகள் (Cross-Case Entity Overlaps):** "
                f"மற்ற வழக்குகளுடன் **{result['link_count']}** பகிரப்பட்ட அடையாளங்கள் கண்டறியப்பட்டன (IMEI / எண் / வங்கி கணக்கு / Public IP). "
                f"அரட்டை வரலாறு (Chat Memory) வழக்கு வாரியாகத் தனிமைப்படுத்தப்பட்டுள்ளது; கீழே உள்ள மேற்கோள்கள் மூலம் இரு வழக்குப் பதிவுகளையும் சரிபார்க்கவும்."
            )
        return (
            f"**Verifiable Indicators (Cross-Case Links):** "
            f"Detected **{result['link_count']}** shared identifier(s) (IMEI, Phone, Bank Account, or Public IP) across cases. "
            f"_Chat histories remain strictly isolated per case; only deterministic SQL entity overlaps are surfaced._"
        )

    if tool == "suggest_next_steps":
        if lang == "ta":
            return (
                f"**வழக்கு {result['case_number']} — அடுத்த புலனாய்வு நடவடிக்கைகள் ({result['step_count']} பரிந்துரைகள்):** "
                f"தற்போதைய ஆதார நிலை: CDR={result['evidence_snapshot']['cdr_rows']}, "
                f"IPDR={result['evidence_snapshot']['ipdr_rows']}, "
                f"CAF={result['evidence_snapshot']['caf_rows']}, "
                f"வங்கி={result['evidence_snapshot']['bank_rows']}."
            )
        return (
            f"**Deterministic Next-Step Checklist for {result['case_number']} ({result['step_count']} items):** "
            f"Current DB state — CDR: {result['evidence_snapshot']['cdr_rows']}, IPDR: {result['evidence_snapshot']['ipdr_rows']}, "
            f"CAF: {result['evidence_snapshot']['caf_rows']}, Bank: {result['evidence_snapshot']['bank_rows']}."
        )

    if tool == "get_legal_advisory":
        if lang == "ta":
            return (
                f"**சட்ட ஆலோசனை மட்டுமே — சட்டப் பிரிவுடன் (Legal Cell) சரிபார்க்கவும்:**\n"
                f"உங்கள் கேள்விக்குத் தொடர்புடைய **{result['provision_count']}** BNS / BNSS / BSA / IT Act பிரிவுகள் கீழே பட்டியலிடப்பட்டுள்ளன."
            )
        return (
            f"**Advisory only — verify with Legal Cell.**\n"
            f"Surfaced **{result['provision_count']}** potentially relevant statutory provision(s) strictly in response to your explicit query."
        )

    if tool == "lookup_entity_exact":
        return (
            f"**Verifiable Indicators (Exact Lookup: `{result['queried_entity']}`):** "
            f"Found **{result['match_count']}** matching record(s) inside this case."
        )

    return "Query processed deterministically."


def route_and_execute(
    db: Session,
    case_id: int,
    raw_query: str,
    ui_language: str = "en",
) -> dict[str, Any]:
    """Normalize query, select deterministic tool, execute SQL/Python, and return structured answer."""
    nq: NormalizedQuery = normalize_query(raw_query, ui_language=ui_language)
    intent = nq.intent
    params = nq.params

    if intent == "night_calls":
        result = get_night_calls(
            db,
            case_id=case_id,
            phone=params.get("phone"),  # type: ignore[arg-type]
            start_hour=int(params.get("start_hour", 2)),
            end_hour=int(params.get("end_hour", 4)),
        )
    elif intent == "mule_cascades":
        result = find_mule_cascades(
            db,
            case_id=case_id,
            window_minutes=int(params.get("window_minutes", 30)),
        )
    elif intent == "correlate_call_to_bank":
        result = correlate_call_to_bank(
            db,
            case_id=case_id,
            window_minutes=int(params.get("window_minutes", 15)),
        )
    elif intent == "cross_case_links":
        result = find_cross_case_links(db, current_case_id=case_id)
    elif intent == "suggest_next_steps":
        result = suggest_next_steps(db, case_id=case_id)
    elif intent == "legal_advisory":
        result = get_legal_advisory(raw_query)
    elif intent == "entity_lookup":
        result = lookup_entity_exact(
            db,
            case_id=case_id,
            phone=params.get("phone"),  # type: ignore[arg-type]
            ip=params.get("ip"),  # type: ignore[arg-type]
            other=params.get("account_or_imei"),  # type: ignore[arg-type]
        )
    else:
        result = refuse_if_absent(db, case_id, f"query intent matching '{raw_query[:60]}'")

    text = _format_response_text(result, ui_language if ui_language in {"en", "ta"} else nq.detected_language)

    # Optional strictly-local Ollama prose refinement (never computes math or adds citations!)
    ollama_note = None
    if os.getenv("USE_LOCAL_OLLAMA", "0") == "1" and not result.get("refused"):
        ollama_note = _try_local_ollama_summary(
            f"Summarize in 2 concise neutral sentences (never conclude guilt, never alter numbers) for Tamil Nadu Police Cyber Crime Wing:\n{json.dumps(result, default=str)[:3000]}"
        )
        if ollama_note:
            text = text + "\n\n" + ollama_note

    return {
        "intent": intent,
        "tool_used": result.get("tool", "refuse_if_absent"),
        "normalized_query": nq.normalized,
        "matched_glossary_terms": nq.matched_glossary_terms,
        "language": ui_language if ui_language in {"en", "ta"} else nq.detected_language,
        "is_advisory": bool(result.get("is_advisory", False)),
        "response_text": text,
        "citations": result.get("citations", []),
        "findings": result,
        "engine": "ollama-local+deterministic-sql" if ollama_note else "deterministic-offline-router",
    }
