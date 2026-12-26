"""Deterministic, read-only Forensic Sandbox tools (Zero-LLM-Math).
Every count, correlation, and finding is computed directly in SQL/Python and cites
exact source_file + row_number + sha256. Framed strictly as "verifiable indicators".
"""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from typing import Any

from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from ..models import (
    BankTransaction,
    CAFRecord,
    CDRRecord,
    Case,
    EvidenceFile,
    IPDRRecord,
)


def _cite_cdr(r: CDRRecord, label: str = "") -> dict[str, Any]:
    return {
        "table": "cdr_records",
        "record_id": r.id,
        "case_id": r.case_id,
        "source_file": r.source_file,
        "row_number": r.row_number,
        "sha256": r.sha256,
        "label": label or f"{r.source_file} • Row {r.row_number}",
        "summary": f"{r.calling_number} → {r.called_number} ({r.duration_sec}s @ {r.call_datetime.strftime('%Y-%m-%d %H:%M:%S')})",
    }


def _cite_bank(r: BankTransaction, label: str = "") -> dict[str, Any]:
    return {
        "table": "bank_transactions",
        "record_id": r.id,
        "case_id": r.case_id,
        "source_file": r.source_file,
        "row_number": r.row_number,
        "sha256": r.sha256,
        "label": label or f"{r.source_file} • Row {r.row_number}",
        "summary": f"{r.txn_type} ₹{r.amount:,.2f} A/C {r.account_number} @ {r.txn_datetime.strftime('%Y-%m-%d %H:%M:%S')}",
    }


def _cite_ipdr(r: IPDRRecord, label: str = "") -> dict[str, Any]:
    return {
        "table": "ipdr_records",
        "record_id": r.id,
        "case_id": r.case_id,
        "source_file": r.source_file,
        "row_number": r.row_number,
        "sha256": r.sha256,
        "label": label or f"{r.source_file} • Row {r.row_number}",
        "summary": f"{r.subscriber_number} IP {r.public_ip}:{r.port} → {r.dest_ip} @ {r.start_time.strftime('%Y-%m-%d %H:%M:%S')}",
    }


def _cite_caf(r: CAFRecord, label: str = "") -> dict[str, Any]:
    return {
        "table": "caf_records",
        "record_id": r.id,
        "case_id": r.case_id,
        "source_file": r.source_file,
        "row_number": r.row_number,
        "sha256": r.sha256,
        "label": label or f"{r.source_file} • Page/Row {r.row_number}",
        "summary": f"CAF {r.phone_number} ({r.subscriber_name or 'Name blank'}, conf={r.confidence:.0%})",
    }


def _paginate_list(items: list[dict[str, Any]], limit: int = 50, offset: int = 0) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Slice a result/citation list with explicit non-silent pagination metadata."""
    safe_limit = max(1, min(int(limit), 500))
    safe_offset = max(0, int(offset))
    total = len(items)
    page = items[safe_offset : safe_offset + safe_limit]
    return page, {
        "total_citations": total,
        "returned_citations": len(page),
        "offset": safe_offset,
        "limit": safe_limit,
        "has_more": (safe_offset + len(page)) < total,
    }


def get_night_calls(
    db: Session,
    case_id: int,
    phone: str | None = None,
    start_hour: int = 2,
    end_hour: int = 4,
    citations_limit: int = 50,
    citations_offset: int = 0,
) -> dict[str, Any]:
    """Tool 1: Deterministic night-window CDR analysis."""
    query = db.query(CDRRecord).filter(CDRRecord.case_id == case_id)
    if phone:
        query = query.filter(or_(CDRRecord.calling_number == phone, CDRRecord.called_number == phone))

    all_rows = query.order_by(CDRRecord.call_datetime.asc()).all()
    if not all_rows:
        return refuse_if_absent(
            db,
            case_id,
            f"phone number {phone}" if phone else "CDR call records",
        )

    matched: list[CDRRecord] = []
    for r in all_rows:
        h = r.call_datetime.hour
        if start_hour <= end_hour:
            in_win = start_hour <= h < end_hour
        else:
            in_win = h >= start_hour or h < end_hour
        if in_win:
            matched.append(r)

    total_duration = sum(r.duration_sec for r in matched)
    counterparty_counts: dict[str, int] = defaultdict(int)
    tower_counts: dict[str, int] = defaultdict(int)
    citations: list[dict[str, Any]] = []
    items: list[dict[str, Any]] = []

    for r in matched:
        if phone:
            if r.calling_number == phone and r.called_number != phone:
                peer = r.called_number
            elif r.called_number == phone and r.calling_number != phone:
                peer = r.calling_number
            else:
                peer = None
        else:
            peer = r.called_number
        if peer:
            counterparty_counts[peer] += 1
        if r.tower_location:
            tower_counts[r.tower_location] += 1
        cite = _cite_cdr(r)
        citations.append(cite)
        items.append(
            {
                "calling_number": r.calling_number,
                "called_number": r.called_number,
                "call_type": r.call_type,
                "timestamp": r.call_datetime.strftime("%Y-%m-%d %H:%M:%S"),
                "duration_sec": r.duration_sec,
                "imei": r.imei,
                "tower_location": r.tower_location,
                "citation": cite,
            }
        )

    top_peers = sorted(counterparty_counts.items(), key=lambda x: x[1], reverse=True)
    paged_citations, cite_meta = _paginate_list(citations, limit=citations_limit, offset=citations_offset)
    paged_records = items[cite_meta["offset"] : cite_meta["offset"] + cite_meta["limit"]]
    return {
        "tool": "get_night_calls",
        "framing": "VERIFIABLE INDICATORS ONLY — not a conclusion of guilt",
        "case_id": case_id,
        "parameters": {"phone": phone, "start_hour": start_hour, "end_hour": end_hour},
        "total_case_cdr_scanned": len(all_rows),
        "match_count": len(matched),
        "total_duration_sec": total_duration,
        "top_counterparties": [{"number": n, "count": c} for n, c in top_peers[:5]],
        "towers_observed": [{"tower": t, "count": c} for t, c in sorted(tower_counts.items(), key=lambda x: x[1], reverse=True)],
        "records": paged_records,
        "citations": paged_citations,
        "citation_pagination": cite_meta,
    }


def find_mule_cascades(
    db: Session,
    case_id: int,
    window_minutes: int = 30,
    citations_limit: int = 50,
    citations_offset: int = 0,
) -> dict[str, Any]:
    """Tool 2: Detect rapid CREDIT -> DEBIT/split patterns within window_minutes."""
    txns = (
        db.query(BankTransaction)
        .filter(BankTransaction.case_id == case_id)
        .order_by(BankTransaction.account_number.asc(), BankTransaction.txn_datetime.asc())
        .all()
    )
    if not txns:
        return refuse_if_absent(db, case_id, "bank transaction statements")

    by_acct: dict[str, list[BankTransaction]] = defaultdict(list)
    for t in txns:
        by_acct[t.account_number].append(t)

    cascades: list[dict[str, Any]] = []
    citations: list[dict[str, Any]] = []
    seen_cite_ids: set[int] = set()

    for acct, rows in by_acct.items():
        credits = [r for r in rows if r.txn_type == "CREDIT"]
        debits = [r for r in rows if r.txn_type == "DEBIT"]
        for cr in credits:
            cutoff = cr.txn_datetime + timedelta(minutes=window_minutes)
            rapid_debits = [
                dr
                for dr in debits
                if cr.txn_datetime <= dr.txn_datetime <= cutoff
            ]
            if not rapid_debits:
                continue
            outflow = sum(dr.amount for dr in rapid_debits)
            pct = round((outflow / cr.amount) * 100, 1) if cr.amount > 0 else 0.0
            if len(rapid_debits) >= 2 or pct >= 70.0:
                cr_cite = _cite_bank(cr)
                if cr.id not in seen_cite_ids:
                    citations.append(cr_cite)
                    seen_cite_ids.add(cr.id)
                dr_items = []
                for dr in rapid_debits:
                    delta_min = round((dr.txn_datetime - cr.txn_datetime).total_seconds() / 60.0, 1)
                    dr_cite = _cite_bank(dr)
                    if dr.id not in seen_cite_ids:
                        citations.append(dr_cite)
                        seen_cite_ids.add(dr.id)
                    dr_items.append(
                        {
                            "timestamp": dr.txn_datetime.strftime("%Y-%m-%d %H:%M:%S"),
                            "minutes_after_credit": delta_min,
                            "amount": dr.amount,
                            "channel": dr.channel,
                            "counterparty_account": dr.counterparty_account,
                            "counterparty_name": dr.counterparty_name,
                            "utr_ref": dr.utr_ref,
                            "citation": dr_cite,
                        }
                    )
                cascades.append(
                    {
                        "account_number": acct,
                        "account_holder": cr.account_holder,
                        "bank_name": cr.bank_name,
                        "credit_timestamp": cr.txn_datetime.strftime("%Y-%m-%d %H:%M:%S"),
                        "credit_amount": cr.amount,
                        "credit_utr": cr.utr_ref,
                        "credit_citation": cr_cite,
                        "rapid_debit_count": len(rapid_debits),
                        "total_outflow": round(outflow, 2),
                        "outflow_percent": pct,
                        "retained_amount": round(max(cr.amount - outflow, 0.0), 2),
                        "window_minutes": window_minutes,
                        "indicator_label": "Verifiable indicator: Rapid pass-through / layering pattern",
                        "debits": dr_items,
                    }
                )

    paged_citations, cite_meta = _paginate_list(citations, limit=citations_limit, offset=citations_offset)
    return {
        "tool": "find_mule_cascades",
        "framing": "VERIFIABLE INDICATORS ONLY — accounts may belong to victims or unwitting intermediaries; verify via KYC & Section 94 BNSS.",
        "case_id": case_id,
        "parameters": {"window_minutes": window_minutes},
        "total_bank_rows_scanned": len(txns),
        "cascade_count": len(cascades),
        "total_flagged_inflow": round(sum(c["credit_amount"] for c in cascades), 2),
        "total_flagged_outflow": round(sum(c["total_outflow"] for c in cascades), 2),
        "cascades": cascades,
        "citations": paged_citations,
        "citation_pagination": cite_meta,
    }


def correlate_call_to_bank(
    db: Session,
    case_id: int,
    window_minutes: int = 15,
    citations_limit: int = 50,
    citations_offset: int = 0,
    pairs_limit: int = 25,
    pairs_offset: int = 0,
) -> dict[str, Any]:
    """Tool 3: Temporal correlation between CDR calls and bank transactions within ±window_minutes."""
    cdrs = db.query(CDRRecord).filter(CDRRecord.case_id == case_id).order_by(CDRRecord.call_datetime.asc()).all()
    txns = db.query(BankTransaction).filter(BankTransaction.case_id == case_id).order_by(BankTransaction.txn_datetime.asc()).all()

    if not cdrs or not txns:
        missing = "CDR records" if not cdrs else "bank transaction records"
        return refuse_if_absent(db, case_id, f"{missing} required for call-to-bank correlation")

    matches: list[dict[str, Any]] = []
    citations: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, int]] = set()

    for txn in txns:
        for call in cdrs:
            delta_sec = (txn.txn_datetime - call.call_datetime).total_seconds()
            if abs(delta_sec) <= window_minutes * 60:
                c_call = _cite_cdr(call)
                c_bank = _cite_bank(txn)
                for key, cite in ((("cdr", call.id), c_call), (("bank", txn.id), c_bank)):
                    if key not in seen_keys:
                        seen_keys.add(key)
                        citations.append(cite)
                direction = "BEFORE" if delta_sec >= 0 else "AFTER"
                matches.append(
                    {
                        "delta_minutes": round(abs(delta_sec) / 60.0, 1),
                        "relation": f"Call occurred {round(abs(delta_sec) / 60.0, 1)} min {direction} bank {txn.txn_type}",
                        "call_time": call.call_datetime.strftime("%Y-%m-%d %H:%M:%S"),
                        "calling_number": call.calling_number,
                        "called_number": call.called_number,
                        "call_duration_sec": call.duration_sec,
                        "txn_time": txn.txn_datetime.strftime("%Y-%m-%d %H:%M:%S"),
                        "txn_type": txn.txn_type,
                        "amount": txn.amount,
                        "account_number": txn.account_number,
                        "utr_ref": txn.utr_ref,
                        "call_citation": c_call,
                        "bank_citation": c_bank,
                    }
                )

    matches.sort(key=lambda m: (m["delta_minutes"], -m["amount"]))
    paged_pairs, pairs_meta = _paginate_list(matches, limit=pairs_limit, offset=pairs_offset)
    paged_citations, cite_meta = _paginate_list(citations, limit=citations_limit, offset=citations_offset)
    return {
        "tool": "correlate_call_to_bank",
        "framing": "VERIFIABLE INDICATORS ONLY — temporal proximity does not establish causation without subscriber/voice/IP verification.",
        "case_id": case_id,
        "parameters": {"window_minutes": window_minutes},
        "cdr_rows_scanned": len(cdrs),
        "bank_rows_scanned": len(txns),
        "correlation_count": len(matches),
        "correlations": paged_pairs,
        "correlation_pagination": {
            "total_pairs": pairs_meta["total_citations"],
            "returned_pairs": pairs_meta["returned_citations"],
            "offset": pairs_meta["offset"],
            "limit": pairs_meta["limit"],
            "has_more": pairs_meta["has_more"],
        },
        "citations": paged_citations,
        "citation_pagination": cite_meta,
    }


def find_cross_case_links(
    db: Session,
    current_case_id: int,
    citations_limit: int = 100,
    citations_offset: int = 0,
) -> dict[str, Any]:
    """Tool 4: Detect shared Phone Numbers, IMEIs, Public IPs, and Bank Accounts across cases.
    Uses batched SQL GROUP BY / IN queries (zero N+1 pattern) and exact row hit counts.
    Preserves strict chat history isolation while surfacing cross-case entity overlaps.
    """
    cases = {c.id: c for c in db.query(Case).all()}
    other_case_ids = [cid for cid in cases if cid != current_case_id]
    if not other_case_ids:
        return {
            "tool": "find_cross_case_links",
            "framing": "VERIFIABLE INDICATORS ONLY",
            "case_id": current_case_id,
            "link_count": 0,
            "links": [],
            "citations": [],
            "note": "No other cases exist in the local database yet.",
        }

    links: list[dict[str, Any]] = []
    citations: list[dict[str, Any]] = []
    seen_cite_keys: set[tuple[str, int]] = set()

    def _add_cite(c: dict[str, Any]) -> None:
        key = (c["table"], c["record_id"])
        if key not in seen_cite_keys:
            seen_cite_keys.add(key)
            citations.append(c)

    # 1. Shared IMEIs in CDR (2 batched SQL GROUP BY queries — zero N+1!)
    cur_imei_stats = {
        imei: (cnt, min_id)
        for imei, cnt, min_id in db.query(
            CDRRecord.imei, func.count(CDRRecord.id), func.min(CDRRecord.id)
        )
        .filter(CDRRecord.case_id == current_case_id, CDRRecord.imei != "")
        .group_by(CDRRecord.imei)
        .all()
    }
    imei_matches: list[tuple[str, int, int, int, int, int]] = []
    if cur_imei_stats:
        oth_imei_rows = (
            db.query(
                CDRRecord.imei,
                CDRRecord.case_id,
                func.count(CDRRecord.id),
                func.min(CDRRecord.id),
            )
            .filter(
                CDRRecord.case_id != current_case_id,
                CDRRecord.imei != "",
            )
            .group_by(CDRRecord.imei, CDRRecord.case_id)
            .all()
        )
        for imei, oth_cid, oth_cnt, oth_min_id in oth_imei_rows:
            if imei in cur_imei_stats:
                cur_cnt, cur_min_id = cur_imei_stats[imei]
                imei_matches.append((imei, cur_cnt, cur_min_id, oth_cid, oth_cnt, oth_min_id))

    # 2. Shared Phone Numbers (CDR calling/called — 2 lightweight column-only scans, exact row hits)
    cur_phone_counts: dict[str, int] = defaultdict(int)
    cur_phone_sample: dict[str, int] = {}
    for row_id, calling, called in (
        db.query(CDRRecord.id, CDRRecord.calling_number, CDRRecord.called_number)
        .filter(CDRRecord.case_id == current_case_id)
        .all()
    ):
        for p in {calling, called}:
            if p:
                cur_phone_counts[p] += 1
                if p not in cur_phone_sample or row_id < cur_phone_sample[p]:
                    cur_phone_sample[p] = row_id

    oth_phone_counts: dict[tuple[str, int], int] = defaultdict(int)
    oth_phone_sample: dict[tuple[str, int], int] = {}
    if cur_phone_counts:
        for row_id, oth_cid, calling, called in (
            db.query(
                CDRRecord.id,
                CDRRecord.case_id,
                CDRRecord.calling_number,
                CDRRecord.called_number,
            )
            .filter(CDRRecord.case_id != current_case_id)
            .all()
        ):
            for p in {calling, called}:
                if p and p in cur_phone_counts:
                    key = (p, oth_cid)
                    oth_phone_counts[key] += 1
                    if key not in oth_phone_sample or row_id < oth_phone_sample[key]:
                        oth_phone_sample[key] = row_id

    # Fetch ONLY matched CDR sample rows in ONE batched IN query
    cdr_sample_ids: set[int] = set()
    for _, _, cur_id, _, _, oth_id in imei_matches:
        cdr_sample_ids.add(cur_id)
        cdr_sample_ids.add(oth_id)
    for (phone, oth_cid) in oth_phone_counts:
        cdr_sample_ids.add(cur_phone_sample[phone])
        cdr_sample_ids.add(oth_phone_sample[(phone, oth_cid)])
    cdr_by_id = (
        {r.id: r for r in db.query(CDRRecord).filter(CDRRecord.id.in_(cdr_sample_ids)).all()}
        if cdr_sample_ids
        else {}
    )

    for imei, cur_cnt, cur_id, oth_cid, oth_cnt, oth_id in sorted(imei_matches):
        oth_case = cases.get(oth_cid)
        c1 = _cite_cdr(cdr_by_id[cur_id])
        c2 = _cite_cdr(cdr_by_id[oth_id])
        _add_cite(c1)
        _add_cite(c2)
        links.append(
            {
                "entity_type": "IMEI",
                "entity_value": imei,
                "current_case_hits": cur_cnt,
                "linked_case_id": oth_cid,
                "linked_case_number": oth_case.case_number if oth_case else f"Case #{oth_cid}",
                "linked_case_title": oth_case.title if oth_case else "",
                "linked_case_hits": oth_cnt,
                "indicator": f"Same handset IMEI observed across both cases ({cur_cnt} vs {oth_cnt} CDR rows)",
                "sample_citations": [c1, c2],
            }
        )

    for (phone, oth_cid), oth_cnt in sorted(oth_phone_counts.items()):
        cur_cnt = cur_phone_counts[phone]
        oth_case = cases.get(oth_cid)
        c1 = _cite_cdr(cdr_by_id[cur_phone_sample[phone]])
        c2 = _cite_cdr(cdr_by_id[oth_phone_sample[(phone, oth_cid)]])
        _add_cite(c1)
        _add_cite(c2)
        links.append(
            {
                "entity_type": "PHONE",
                "entity_value": phone,
                "current_case_hits": cur_cnt,
                "linked_case_id": oth_cid,
                "linked_case_number": oth_case.case_number if oth_case else f"Case #{oth_cid}",
                "linked_case_title": oth_case.title if oth_case else "",
                "linked_case_hits": oth_cnt,
                "indicator": f"Shared phone number across cases ({cur_cnt} vs {oth_cnt} CDR rows)",
                "sample_citations": [c1, c2],
            }
        )

    # 3. Shared Bank Accounts (primary or counterparty — exact row hits, batched sample fetch)
    cur_acct_counts: dict[str, int] = defaultdict(int)
    cur_acct_sample: dict[str, int] = {}
    for row_id, acct, cp_acct in (
        db.query(BankTransaction.id, BankTransaction.account_number, BankTransaction.counterparty_account)
        .filter(BankTransaction.case_id == current_case_id)
        .all()
    ):
        for a in {acct, cp_acct}:
            if a:
                cur_acct_counts[a] += 1
                if a not in cur_acct_sample or row_id < cur_acct_sample[a]:
                    cur_acct_sample[a] = row_id

    oth_acct_counts: dict[tuple[str, int], int] = defaultdict(int)
    oth_acct_sample: dict[tuple[str, int], int] = {}
    if cur_acct_counts:
        for row_id, oth_cid, acct, cp_acct in (
            db.query(
                BankTransaction.id,
                BankTransaction.case_id,
                BankTransaction.account_number,
                BankTransaction.counterparty_account,
            )
            .filter(BankTransaction.case_id != current_case_id)
            .all()
        ):
            for a in {acct, cp_acct}:
                if a and a in cur_acct_counts:
                    key = (a, oth_cid)
                    oth_acct_counts[key] += 1
                    if key not in oth_acct_sample or row_id < oth_acct_sample[key]:
                        oth_acct_sample[key] = row_id

    bank_sample_ids: set[int] = set()
    for (acct, oth_cid) in oth_acct_counts:
        bank_sample_ids.add(cur_acct_sample[acct])
        bank_sample_ids.add(oth_acct_sample[(acct, oth_cid)])
    bank_by_id = (
        {r.id: r for r in db.query(BankTransaction).filter(BankTransaction.id.in_(bank_sample_ids)).all()}
        if bank_sample_ids
        else {}
    )

    for (acct, oth_cid), oth_cnt in sorted(oth_acct_counts.items()):
        cur_cnt = cur_acct_counts[acct]
        oth_case = cases.get(oth_cid)
        c1 = _cite_bank(bank_by_id[cur_acct_sample[acct]])
        c2 = _cite_bank(bank_by_id[oth_acct_sample[(acct, oth_cid)]])
        _add_cite(c1)
        _add_cite(c2)
        links.append(
            {
                "entity_type": "BANK_ACCOUNT",
                "entity_value": acct,
                "current_case_hits": cur_cnt,
                "linked_case_id": oth_cid,
                "linked_case_number": oth_case.case_number if oth_case else f"Case #{oth_cid}",
                "linked_case_title": oth_case.title if oth_case else "",
                "linked_case_hits": oth_cnt,
                "indicator": f"Shared bank account across cases ({cur_cnt} vs {oth_cnt} txn references)",
                "sample_citations": [c1, c2],
            }
        )

    # 4. Shared Public IPs (IPDR — 2 batched SQL GROUP BY queries, zero N+1!)
    cur_ip_stats = {
        pub_ip: (cnt, min_id)
        for pub_ip, cnt, min_id in db.query(
            IPDRRecord.public_ip, func.count(IPDRRecord.id), func.min(IPDRRecord.id)
        )
        .filter(IPDRRecord.case_id == current_case_id, IPDRRecord.public_ip != "")
        .group_by(IPDRRecord.public_ip)
        .all()
    }
    ip_matches: list[tuple[str, int, int, int, int, int]] = []
    if cur_ip_stats:
        oth_ip_rows = (
            db.query(
                IPDRRecord.public_ip,
                IPDRRecord.case_id,
                func.count(IPDRRecord.id),
                func.min(IPDRRecord.id),
            )
            .filter(IPDRRecord.case_id != current_case_id, IPDRRecord.public_ip != "")
            .group_by(IPDRRecord.public_ip, IPDRRecord.case_id)
            .all()
        )
        for pub_ip, oth_cid, oth_cnt, oth_min_id in oth_ip_rows:
            if pub_ip in cur_ip_stats:
                cur_cnt, cur_min_id = cur_ip_stats[pub_ip]
                ip_matches.append((pub_ip, cur_cnt, cur_min_id, oth_cid, oth_cnt, oth_min_id))

    ip_sample_ids: set[int] = set()
    for _, _, cur_id, _, _, oth_id in ip_matches:
        ip_sample_ids.add(cur_id)
        ip_sample_ids.add(oth_id)
    ip_by_id = (
        {r.id: r for r in db.query(IPDRRecord).filter(IPDRRecord.id.in_(ip_sample_ids)).all()}
        if ip_sample_ids
        else {}
    )

    for pub_ip, cur_cnt, cur_id, oth_cid, oth_cnt, oth_id in sorted(ip_matches):
        oth_case = cases.get(oth_cid)
        c1 = _cite_ipdr(ip_by_id[cur_id])
        c2 = _cite_ipdr(ip_by_id[oth_id])
        _add_cite(c1)
        _add_cite(c2)
        links.append(
            {
                "entity_type": "PUBLIC_IP",
                "entity_value": pub_ip,
                "current_case_hits": cur_cnt,
                "linked_case_id": oth_cid,
                "linked_case_number": oth_case.case_number if oth_case else f"Case #{oth_cid}",
                "linked_case_title": oth_case.title if oth_case else "",
                "linked_case_hits": oth_cnt,
                "indicator": f"Shared NAT/exit public IP across cases ({cur_cnt} vs {oth_cnt} IPDR sessions)",
                "sample_citations": [c1, c2],
            }
        )

    paged_citations, cite_meta = _paginate_list(citations, limit=citations_limit, offset=citations_offset)
    return {
        "tool": "find_cross_case_links",
        "framing": "VERIFIABLE INDICATORS ONLY — shared identifiers warrant coordinated review between respective IOs.",
        "case_id": current_case_id,
        "link_count": len(links),
        "links": links,
        "citations": paged_citations,
        "citation_pagination": cite_meta,
    }


def lookup_entity_exact(db: Session, case_id: int, phone: str | None = None, ip: str | None = None, other: str | None = None) -> dict[str, Any]:
    """Check if a specific phone, IP, account, or IMEI exists in the current case DB."""
    citations: list[dict[str, Any]] = []
    hits: list[dict[str, Any]] = []
    query_val = phone or ip or other or ""

    if phone:
        cdrs = db.query(CDRRecord).filter(CDRRecord.case_id == case_id, or_(CDRRecord.calling_number == phone, CDRRecord.called_number == phone)).all()
        cafs = db.query(CAFRecord).filter(CAFRecord.case_id == case_id, CAFRecord.phone_number == phone).all()
        for r in cdrs:
            c = _cite_cdr(r)
            citations.append(c)
            hits.append({"type": "CDR", "summary": c["summary"], "citation": c})
        for r in cafs:
            c = _cite_caf(r)
            citations.append(c)
            hits.append({"type": "CAF", "summary": c["summary"], "citation": c})

    if ip:
        ipdrs = db.query(IPDRRecord).filter(IPDRRecord.case_id == case_id, or_(IPDRRecord.public_ip == ip, IPDRRecord.dest_ip == ip, IPDRRecord.private_ip == ip)).all()
        for r in ipdrs:
            c = _cite_ipdr(r)
            citations.append(c)
            hits.append({"type": "IPDR", "summary": c["summary"], "citation": c})

    if other:
        banks = db.query(BankTransaction).filter(BankTransaction.case_id == case_id, or_(BankTransaction.account_number == other, BankTransaction.counterparty_account == other, BankTransaction.utr_ref == other)).all()
        cdrs_imei = db.query(CDRRecord).filter(CDRRecord.case_id == case_id, CDRRecord.imei == other).all()
        for r in banks:
            c = _cite_bank(r)
            citations.append(c)
            hits.append({"type": "BANK", "summary": c["summary"], "citation": c})
        for r in cdrs_imei:
            c = _cite_cdr(r)
            citations.append(c)
            hits.append({"type": "CDR_IMEI", "summary": c["summary"], "citation": c})

    if not hits:
        return refuse_if_absent(db, case_id, f"identifier '{query_val}'")

    return {
        "tool": "lookup_entity_exact",
        "framing": "VERIFIABLE INDICATORS ONLY",
        "case_id": case_id,
        "queried_entity": query_val,
        "match_count": len(hits),
        "hits": hits[:20],
        "citations": citations[:20],
    }


def suggest_next_steps(db: Session, case_id: int) -> dict[str, Any]:
    """Tool 5: Deterministic investigative checklist computed from actual DB state."""
    case = db.query(Case).filter(Case.id == case_id).first()
    ev_files = db.query(EvidenceFile).filter(EvidenceFile.case_id == case_id).all()
    cdr_count = db.query(CDRRecord).filter(CDRRecord.case_id == case_id).count()
    ipdr_count = db.query(IPDRRecord).filter(IPDRRecord.case_id == case_id).count()
    caf_count = db.query(CAFRecord).filter(CAFRecord.case_id == case_id).count()
    bank_count = db.query(BankTransaction).filter(BankTransaction.case_id == case_id).count()

    steps: list[dict[str, str]] = []
    pending_parse = [e.source_file for e in ev_files if e.status == "SCANNED"]
    pending_ocr = [e.source_file for e in ev_files if e.status == "OCR_REVIEW"]
    rejected_total = sum(e.rejected_rows_count for e in ev_files)

    if pending_parse:
        steps.append({
            "priority": "HIGH",
            "action": f"Review and Approve & Parse {len(pending_parse)} scanned file(s): {', '.join(pending_parse)}.",
            "rationale": "Human-in-the-loop gate requires IO approval before ingestion.",
        })
    if pending_ocr:
        steps.append({
            "priority": "HIGH",
            "action": f"Verify low-confidence OCR fields for {', '.join(pending_ocr)} and confirm CAF ingestion.",
            "rationale": "Automated OCR flags ambiguous fields (<85% confidence) for officer review.",
        })
    if rejected_total > 0:
        steps.append({
            "priority": "MEDIUM",
            "action": f"Inspect {rejected_total} rejected row(s) in the Evidence Inspector pane and document vendor data anomalies.",
            "rationale": "Ensures zero silent row loss for Section 63 BSA admissibility chain.",
        })
    if cdr_count == 0:
        steps.append({
            "priority": "HIGH",
            "action": "Issue Section 94 BNSS notice to TSP Nodal Officer requesting CDR + Cell ID + CAF.",
            "rationale": "No parsed CDR records currently present in this case.",
        })
    if bank_count > 0:
        cascades = find_mule_cascades(db, case_id, window_minutes=30)
        if cascades.get("cascade_count", 0) > 0:
            accts = sorted({c["account_number"] for c in cascades["cascades"]})
            steps.append({
                "priority": "HIGH",
                "action": f"Draft Section 94 BNSS Bank Preservation / Freeze Notice for account(s): {', '.join(accts)}.",
                "rationale": f"Detected {cascades['cascade_count']} rapid credit→debit indicator(s) within 30 min.",
            })
    if ipdr_count == 0:
        steps.append({
            "priority": "MEDIUM",
            "action": "Request IPDR logs covering fraud window to correlate NAT exit IPs with UPI/Telegram sessions.",
            "rationale": "No IPDR logs currently parsed for this case.",
        })
    if caf_count == 0 and cdr_count > 0:
        steps.append({
            "priority": "MEDIUM",
            "action": "Obtain Customer Application Form (CAF) PDFs for top night-call counterparties and run Local OCR.",
            "rationale": "Subscriber identity linkage missing for CDR numbers.",
        })

    links = find_cross_case_links(db, case_id)
    if links.get("link_count", 0) > 0:
        linked_cases = sorted({l["linked_case_number"] for l in links["links"]})
        steps.append({
            "priority": "HIGH",
            "action": f"Coordinate with Investigating Officer of {', '.join(linked_cases)} regarding {links['link_count']} shared identifier(s).",
            "rationale": "Cross-case overlap detected on deterministic phone/IMEI/account/IP match.",
        })

    steps.append({
        "priority": "STANDARD",
        "action": "Preserve SHA-256 hashes of all raw files and generated notices in the Case Diary for Section 63 BSA electronic record certification.",
        "rationale": "Maintains court-ready chain of custody.",
    })

    return {
        "tool": "suggest_next_steps",
        "framing": "ADVISORY INVESTIGATIVE CHECKLIST — IO retains full decision authority",
        "case_id": case_id,
        "case_number": case.case_number if case else str(case_id),
        "evidence_snapshot": {
            "files_tracked": len(ev_files),
            "cdr_rows": cdr_count,
            "ipdr_rows": ipdr_count,
            "caf_rows": caf_count,
            "bank_rows": bank_count,
            "rejected_rows": rejected_total,
        },
        "step_count": len(steps),
        "steps": steps,
        "citations": [],
    }


# On-demand legal advisory database (BNS / BNSS / BSA / IT Act)
LEGAL_PROVISIONS: list[dict[str, Any]] = [
    {
        "keywords": ["94", "bnss", "notice", "summon", "production", "bank", "cdr", "ipdr", "document", "telecom"],
        "act": "Bharatiya Nagarik Suraksha Sanhita, 2023 (BNSS)",
        "section": "Section 94 BNSS (formerly Section 91 CrPC)",
        "title": "Summons to produce document or other thing",
        "relevance": "Authorizes Investigating Officer/Court to issue written order directing TSP Nodal Officers (CDR/IPDR/CAF) or Banks (KYC/statements/IP logs) to produce records necessary for investigation.",
    },
    {
        "keywords": ["106", "bnss", "freeze", "seize", "lien", "debit freeze", "bank"],
        "act": "Bharatiya Nagarik Suraksha Sanhita, 2023 (BNSS)",
        "section": "Section 106 BNSS (formerly Section 102 CrPC)",
        "title": "Power of police officer to seize certain property",
        "relevance": "Commonly cited alongside Section 94 BNSS for debit-freezing suspected proceeds of cybercrime in bank accounts, subject to reporting to Magistrate.",
    },
    {
        "keywords": ["63", "bsa", "certificate", "hash", "sha", "electronic", "evidence", "court", "admissible", "65b"],
        "act": "Bharatiya Sakshya Adhiniyam, 2023 (BSA)",
        "section": "Section 63 BSA (formerly Section 65B IEA)",
        "title": "Admissibility of electronic records",
        "relevance": "Requires hash value (SHA-256) and certificate in the prescribed Schedule format from custodian/expert for secondary electronic evidence such as CDRs, IPDRs, and bank CSVs.",
    },
    {
        "keywords": ["318", "bns", "cheat", "fraud", "420", "scam", "task", "investment", "kyc"],
        "act": "Bharatiya Nyaya Sanhita, 2023 (BNS)",
        "section": "Section 318(4) BNS (formerly Section 420 IPC)",
        "title": "Cheating and dishonestly inducing delivery of property",
        "relevance": "Applicable to online investment/task fraud, fake KYC phishing, and UPI scams inducing victims to transfer funds.",
    },
    {
        "keywords": ["319", "bns", "impersonat", "419", "fake", "officer", "bank"],
        "act": "Bharatiya Nyaya Sanhita, 2023 (BNS)",
        "section": "Section 319(2) BNS (formerly Section 419 IPC)",
        "title": "Cheating by personation",
        "relevance": "Applies when suspects pose as bank officials, police, or legitimate platforms via WhatsApp/Telegram/phone.",
    },
    {
        "keywords": ["66d", "it act", "impersonat", "computer", "online", "telegram", "phish"],
        "act": "Information Technology Act, 2000",
        "section": "Section 66D IT Act",
        "title": "Cheating by personation by using computer resource",
        "relevance": "Covers impersonation and fraudulent inducement committed via mobile apps, websites, SMS/WhatsApp links, or APK files.",
    },
    {
        "keywords": ["66c", "it act", "identity", "otp", "password", "sim", "kyc"],
        "act": "Information Technology Act, 2000",
        "section": "Section 66C IT Act",
        "title": "Identity theft",
        "relevance": "Covers fraudulent use of electronic signatures, passwords, OTPs, or other unique identification features.",
    },
    {
        "keywords": ["61", "bns", "conspiracy", "mule", "gang", "network", "120b"],
        "act": "Bharatiya Nyaya Sanhita, 2023 (BNS)",
        "section": "Section 61(2) BNS (formerly Section 120B IPC)",
        "title": "Criminal conspiracy",
        "relevance": "Relevant when coordinated multi-account mule layering and shared devices/SIMs indicate an organized syndicate — verify with prosecution/Legal Cell.",
    },
]


def get_legal_advisory(query: str) -> dict[str, Any]:
    """On-demand-only BNS/BNSS/BSA/IT Act advisory tool."""
    low = query.lower()
    matched = []
    for item in LEGAL_PROVISIONS:
        score = sum(1 for kw in item["keywords"] if kw in low)
        if score > 0:
            matched.append((score, item))
    matched.sort(key=lambda x: x[0], reverse=True)
    provisions = [m[1] for m in matched[:5]] if matched else LEGAL_PROVISIONS[:4]

    return {
        "tool": "get_legal_advisory",
        "is_advisory": True,
        "disclaimer": "Advisory only — verify with Legal Cell.",
        "query": query,
        "provision_count": len(provisions),
        "provisions": provisions,
        "citations": [],
    }


def refuse_if_absent(db: Session, case_id: int, missing_subject: str) -> dict[str, Any]:
    """Tool 6: Explicit anti-fabrication refusal when queried data does not exist in parsed DB evidence."""
    case = db.query(Case).filter(Case.id == case_id).first()
    case_label = case.case_number if case else f"Case #{case_id}"
    return {
        "tool": "refuse_if_absent",
        "refused": True,
        "case_id": case_id,
        "missing_subject": missing_subject,
        "reason": (
            f"NO VERIFIED RECORD FOUND: {missing_subject} is not present in the approved, parsed database "
            f"records for {case_label}. AayvuDesk AI will NOT fabricate, guess, or extrapolate missing evidence. "
            f"Please scan and approve the relevant raw source file first, or verify the identifier."
        ),
        "citations": [],
    }
