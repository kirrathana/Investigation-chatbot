"""Versioned Section 94 BNSS notice (.docx) compiler with SHA-256 stamping,
missing-field prompts, and copy-ready plain-text email draft (never auto-sent).
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor
from sqlalchemy import func
from sqlalchemy.orm import Session

from ..models import BankTransaction, CDRRecord, Case, EvidenceFile, GeneratedNotice

NOTICES_DIR = Path(__file__).resolve().parent.parent.parent / "generated_notices"
NOTICES_DIR.mkdir(parents=True, exist_ok=True)


def _set_repeating_header(row) -> None:  # type: ignore[no-untyped-def]
    """Mark a Word table row as repeating header across page breaks."""
    trPr = row._tr.get_or_add_trPr()
    trPr.append(OxmlElement("w:tblHeader"))


def _prevent_row_split(row) -> None:  # type: ignore[no-untyped-def]
    """Prevent a Word table row from splitting mid-row across pages."""
    trPr = row._tr.get_or_add_trPr()
    trPr.append(OxmlElement("w:cantSplit"))


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            h.update(chunk)
    return h.hexdigest()


def compile_section_94_notice(
    db: Session,
    *,
    case: Case,
    notice_type: str,  # "TELECOM_CDR" or "BANK_FREEZE"
    recipient_entity: str,
    recipient_email: str,
    officer_name: str,
    officer_rank: str,
    officer_phone: str,
    officer_email: str,
    target_identifiers: list[str] | None = None,
    date_range: str = "",
    created_by: str = "io_chennai",
) -> dict[str, Any]:
    """Generate a versioned .docx Section 94 BNSS notice + plain-text email draft."""
    ntype = notice_type.upper().strip()
    if ntype not in {"TELECOM_CDR", "BANK_FREEZE"}:
        raise ValueError("notice_type must be TELECOM_CDR or BANK_FREEZE")

    # Missing-field validation (returns actionable prompts instead of inventing data)
    missing_fields: list[dict[str, str]] = []
    if not case.fir_number.strip():
        missing_fields.append({"field": "fir_number", "prompt": "Enter FIR / CSR Number registered at the Police Station."})
    if not recipient_entity.strip():
        missing_fields.append({"field": "recipient_entity", "prompt": "Specify TSP Nodal Officer / Bank Branch name."})
    if not recipient_email.strip():
        missing_fields.append({"field": "recipient_email", "prompt": "Enter official nodal email address (e.g., nodal.tn@airtel.com)."})
    if not officer_name.strip():
        missing_fields.append({"field": "officer_name", "prompt": "Enter Investigating Officer full name."})
    if not officer_phone.strip():
        missing_fields.append({"field": "officer_phone", "prompt": "Enter official contact number of Investigating Officer."})

    # Pull ALL deterministic identifiers from parsed DB (zero silent truncation!)
    ev_files = db.query(EvidenceFile).filter(EvidenceFile.case_id == case.id, EvidenceFile.status == "PARSED").all()
    if not target_identifiers:
        if ntype == "TELECOM_CDR":
            cdrs = db.query(CDRRecord).filter(CDRRecord.case_id == case.id).all()
            nums = sorted({r.calling_number for r in cdrs if r.calling_number} | {r.called_number for r in cdrs if r.called_number})
            imeis = sorted({r.imei for r in cdrs if r.imei})
            target_identifiers = [f"Mobile: {n}" for n in nums] + [f"IMEI: {im}" for im in imeis]
        else:
            txns = db.query(BankTransaction).filter(BankTransaction.case_id == case.id).all()
            accts = sorted({t.account_number for t in txns if t.account_number} | {t.counterparty_account for t in txns if t.counterparty_account})
            utrs = sorted({t.utr_ref for t in txns if t.utr_ref})
            target_identifiers = [f"Account: {a}" for a in accts] + [f"UTR: {u}" for u in utrs]

    if not target_identifiers:
        missing_fields.append({"field": "target_identifiers", "prompt": "No parsed phone/IMEI/account identifiers found — parse evidence or enter manually."})

    # Compute next version for this case & notice_type
    max_ver = (
        db.query(func.max(GeneratedNotice.version))
        .filter(GeneratedNotice.case_id == case.id, GeneratedNotice.notice_type == ntype)
        .scalar()
        or 0
    )
    version = max_ver + 1
    now_local = datetime.now(timezone.utc)
    date_str = now_local.strftime("%d-%m-%Y")
    ref_no = f"TNCCW/{case.case_number}/{ntype}/V{version}"

    safe_case = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in case.case_number)
    filename = f"Sec94_BNSS_{safe_case}_{ntype}_v{version}.docx"
    out_path = NOTICES_DIR / filename

    doc = Document()
    for section in doc.sections:
        section.top_margin = Inches(0.75)
        section.bottom_margin = Inches(0.75)
        section.left_margin = Inches(0.85)
        section.right_margin = Inches(0.85)

    navy = RGBColor(0x0F, 0x1F, 0x3A)
    muted = RGBColor(0x4B, 0x55, 0x63)

    # Header
    h = doc.add_paragraph()
    h.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r1 = h.add_run("TAMIL NADU POLICE — CYBER CRIME WING\n")
    r1.bold = True
    r1.font.size = Pt(14)
    r1.font.color.rgb = navy
    r2 = h.add_run(f"{case.police_station} | District: {case.district}\n")
    r2.font.size = Pt(10.5)
    r2.font.color.rgb = muted
    r3 = h.add_run("NOTICE UNDER SECTION 94 OF BHARATIYA NAGARIK SURAKSHA SANHITA (BNSS), 2023\n")
    r3.bold = True
    r3.font.size = Pt(11)
    r3.font.color.rgb = navy
    r4 = h.add_run("(Formerly Section 91 of CrPC, 1973)")
    r4.italic = True
    r4.font.size = Pt(9.5)
    r4.font.color.rgb = muted

    doc.add_paragraph("─" * 78)

    meta_tbl = doc.add_table(rows=3, cols=2)
    meta_tbl.style = "Table Grid"
    meta_rows = [
        ("Notice Reference No.", ref_no),
        ("Date / Version", f"{date_str} (Version {version})"),
        ("FIR / Case Reference", f"{case.fir_number or '[PENDING FIR NUMBER]'} | {case.case_number} — {case.title}"),
    ]
    for i, (k, v) in enumerate(meta_rows):
        meta_tbl.rows[i].cells[0].text = k
        meta_tbl.rows[i].cells[0].paragraphs[0].runs[0].bold = True
        meta_tbl.rows[i].cells[1].text = v

    doc.add_paragraph()
    to_p = doc.add_paragraph()
    to_p.add_run("To:\n").bold = True
    to_p.add_run(f"{recipient_entity or '[RECIPIENT ENTITY — ACTION REQUIRED]'}\n")
    to_p.add_run(f"Official Email: {recipient_email or '[OFFICIAL EMAIL — ACTION REQUIRED]'}\n")

    subj_text = (
        "Requisition for Certified CDR, Cell-ID, IPDR, CAF & Tower Dump Records under Section 94 BNSS, 2023"
        if ntype == "TELECOM_CDR"
        else "Requisition for Certified Bank Statement, KYC, IP Logs & Preservation/Hold under Section 94 BNSS, 2023"
    )
    sp = doc.add_paragraph()
    sp.add_run("Subject: ").bold = True
    sp.add_run(subj_text)

    body = doc.add_paragraph()
    body.paragraph_format.space_before = Pt(6)
    body.add_run("Sir / Madam,\n\n")
    body.add_run(
        f"In connection with the investigation of the cybercrime case registered vide {case.fir_number or '[FIR NUMBER PENDING]'} "
        f"({case.case_number}: {case.crime_type}, alleged loss ₹{case.amount_lost_inr:,.2f}) at {case.police_station}, "
        f"the under-mentioned electronic/financial records are necessary for the purpose of investigation under "
        f"Section 94 of the Bharatiya Nagarik Suraksha Sanhita (BNSS), 2023. "
        f"You are hereby requested to furnish the certified records (with SHA-256 hash value and certificate under Section 63 BSA, 2023, where applicable) "
        f"for the identifiers listed in Annexure-A"
        + (f" covering the period {date_range}" if date_range else " covering the relevant incident period")
        + " within 48 hours of receipt of this notice.\n"
    )

    if ntype == "BANK_FREEZE":
        p_note = doc.add_paragraph()
        r_note = p_note.add_run(
            "Note (Advisory — Verify with Legal Cell): Where proceeds of cybercrime are reasonably suspected to remain in the account(s), "
            "please consider appropriate preservation/lien measures in accordance with Section 106 BNSS and NCRP/CFCFRMS guidelines."
        )
        r_note.italic = True
        r_note.font.size = Pt(9.5)

    doc.add_paragraph()
    ax = doc.add_paragraph()
    ax.add_run("ANNEXURE-A: Target Identifiers (Deterministic DB Extract)").bold = True

    t_id = doc.add_table(rows=1, cols=2)
    t_id.style = "Table Grid"
    t_id.rows[0].cells[0].text = "S.No."
    t_id.rows[0].cells[1].text = f"Identifier (Complete List — {len(target_identifiers)} items; verify by IO)"
    _set_repeating_header(t_id.rows[0])
    _prevent_row_split(t_id.rows[0])
    for idx, ident in enumerate(target_identifiers, start=1):
        row = t_id.add_row()
        _prevent_row_split(row)
        row.cells[0].text = str(idx)
        row.cells[1].text = ident

    if ev_files:
        doc.add_paragraph()
        ev_h = doc.add_paragraph()
        ev_h.add_run(f"Referenced Local Evidence Integrity Manifest (SHA-256 — {len(ev_files)} files)").bold = True
        t_ev = doc.add_table(rows=1, cols=3)
        t_ev.style = "Table Grid"
        t_ev.rows[0].cells[0].text = "Source File"
        t_ev.rows[0].cells[1].text = "Type"
        t_ev.rows[0].cells[2].text = "SHA-256 Digest"
        _set_repeating_header(t_ev.rows[0])
        _prevent_row_split(t_ev.rows[0])
        for ef in ev_files:
            row = t_ev.add_row()
            _prevent_row_split(row)
            row.cells[0].text = ef.source_file
            row.cells[1].text = ef.file_type
            row.cells[2].text = ef.sha256

    if missing_fields:
        doc.add_paragraph()
        mf_p = doc.add_paragraph()
        mr = mf_p.add_run("DRAFT WARNING — MISSING FIELDS TO COMPLETE BEFORE SIGNING:\n")
        mr.bold = True
        mr.font.color.rgb = RGBColor(0xB4, 0x53, 0x09)
        for mf in missing_fields:
            mf_p.add_run(f"• {mf['field']}: {mf['prompt']}\n")

    doc.add_paragraph()
    sig = doc.add_paragraph()
    sig.add_run("Yours faithfully,\n\n\n")
    sig.add_run(f"{officer_name or '[OFFICER NAME]'}\n").bold = True
    sig.add_run(f"{officer_rank or 'Inspector of Police'}\n")
    sig.add_run(f"{case.police_station}\n")
    sig.add_run(f"Contact: {officer_phone or '[PHONE]'} | Email: {officer_email or '[OFFICIAL EMAIL]'}\n\n")

    foot = doc.add_paragraph()
    fr = foot.add_run(
        f"Generated offline by AayvuDesk AI (127.0.0.1) | Ref: {ref_no} | "
        f"Human-in-the-loop draft — requires IO verification, signature, and manual dispatch. "
        f"Never auto-sent."
    )
    fr.font.size = Pt(8)
    fr.font.color.rgb = muted

    doc.save(out_path)
    docx_sha = _sha256_file(out_path)

    # Copy-ready plain-text email draft (NEVER auto-sent!)
    ident_lines = "\n".join(f"  {i}. {x}" for i, x in enumerate(target_identifiers, start=1))
    missing_banner = ""
    if missing_fields:
        missing_banner = (
            "\n[ACTION REQUIRED — COMPLETE THESE FIELDS BEFORE SENDING]\n"
            + "\n".join(f"  - {m['field']}: {m['prompt']}" for m in missing_fields)
            + "\n"
        )
    email_draft = (
        f"To: {recipient_email or '[ENTER OFFICIAL NODAL EMAIL]'}\n"
        f"Subject: [{ref_no}] Notice u/s 94 BNSS, 2023 — {case.fir_number or '[FIR PENDING]'} ({case.case_number})\n"
        f"Attachment: {filename} (SHA-256: {docx_sha})\n"
        f"{'-' * 68}"
        f"{missing_banner}\n"
        f"Sir / Madam,\n\n"
        f"Please find attached Notice No. {ref_no} dated {date_str} issued under Section 94 of the "
        f"Bharatiya Nagarik Suraksha Sanhita (BNSS), 2023, in connection with {case.fir_number or '[FIR PENDING]'} "
        f"at {case.police_station}, {case.district} ({case.crime_type}).\n\n"
        f"Requested details pertain to the following identifiers:\n{ident_lines}\n\n"
        + (f"Relevant Time Period: {date_range}\n\n" if date_range else "")
        + f"Kindly provide certified electronic records along with the Section 63 BSA, 2023 certificate "
        f"and SHA-256 hash verification via reply to this official email within 48 hours.\n\n"
        f"Regards,\n"
        f"{officer_name or '[OFFICER NAME]'}\n"
        f"{officer_rank or 'Inspector of Police'}, {case.police_station}\n"
        f"Phone: {officer_phone or '[PHONE]'} | Email: {officer_email or '[OFFICIAL EMAIL]'}\n\n"
        f"[DRAFT ONLY — COPY & SEND FROM OFFICIAL @tnpolice.gov.in MAIL CLIENT. AayvuDesk AI NEVER auto-sends emails.]"
    )

    payload = {
        "ref_no": ref_no,
        "recipient_entity": recipient_entity,
        "recipient_email": recipient_email,
        "officer_name": officer_name,
        "officer_rank": officer_rank,
        "officer_phone": officer_phone,
        "officer_email": officer_email,
        "target_identifiers": target_identifiers,
        "date_range": date_range,
    }

    rec = GeneratedNotice(
        case_id=case.id,
        version=version,
        notice_type=ntype,
        recipient_entity=recipient_entity,
        recipient_email=recipient_email,
        docx_filename=filename,
        docx_path=str(out_path),
        docx_sha256=docx_sha,
        email_draft_text=email_draft,
        missing_fields_json=json.dumps(missing_fields),
        payload_json=json.dumps(payload),
        created_by=created_by,
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)

    return {
        "id": rec.id,
        "case_id": case.id,
        "version": version,
        "ref_no": ref_no,
        "notice_type": ntype,
        "docx_filename": filename,
        "docx_sha256": docx_sha,
        "download_url": f"/api/notices/{rec.id}/download",
        "missing_fields": missing_fields,
        "has_missing_fields": len(missing_fields) > 0,
        "email_draft_text": email_draft,
        "never_auto_sent": True,
        "created_at": rec.created_at.isoformat(),
    }
