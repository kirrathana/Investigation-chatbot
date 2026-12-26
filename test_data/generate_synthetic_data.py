"""Synthetic Tamil Nadu Cyber Crime test-data generator for AayvuDesk AI.
Generates 2 linked cases (Case A & Case B) sharing:
  - Handset IMEI: 864209051738294
  - Mule Bank Account: 40981277654321
  - Common Suspect Phone: 9840911223
  - Common NAT Exit IP: 103.168.42.19
Includes Airtel-style & Jio-style CDR headers (to demonstrate Learn-Once fingerprinting),
intentional malformed rows (to demonstrate rejected-row logging), realistic mule cascades,
call-to-bank temporal proximity, IPDRs, and scanned CAF PDFs with low-confidence fields.
"""

from __future__ import annotations

import csv
from pathlib import Path

import fitz  # PyMuPDF

BASE_DIR = Path(__file__).resolve().parent / "cases"
CASE_A = BASE_DIR / "Case_A_Chennai_TaskFraud"
CASE_B = BASE_DIR / "Case_B_Coimbatore_KYCFraud"

SHARED_IMEI = "864209051738294"
SHARED_MULE_ACCT = "40981277654321"
SHARED_SUSPECT_PHONE = "9840911223"
SHARED_PUBLIC_IP = "103.168.42.19"


def _write_csv(path: Path, headers: list[str], rows: list[list[object]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(headers)
        w.writerows(rows)


def _create_caf_pdf(
    path: Path,
    *,
    operator: str,
    title: str,
    fields: list[tuple[str, str]],
    note: str,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = fitz.open()
    page = doc.new_page(width=595, height=842)

    # Header band
    page.draw_rect(fitz.Rect(36, 36, 559, 96), color=(0.06, 0.12, 0.23), fill=(0.06, 0.12, 0.23))
    page.insert_text((52, 64), f"{operator} — CUSTOMER APPLICATION FORM (CAF)", fontsize=14, color=(1, 1, 1))
    page.insert_text((52, 84), f"SYNTHETIC FORENSIC SAMPLE | {title}", fontsize=9.5, color=(0.85, 0.72, 0.30))

    y = 132
    for label, value in fields:
        page.draw_rect(fitz.Rect(42, y - 16, 552, y + 12), color=(0.85, 0.87, 0.90), fill=(0.98, 0.99, 1.0))
        page.insert_text((54, y), f"{label}: {value}", fontsize=11, color=(0.08, 0.12, 0.18))
        y += 38

    page.draw_rect(fitz.Rect(42, y + 12, 552, y + 66), color=(0.75, 0.45, 0.05), fill=(1.0, 0.97, 0.90))
    page.insert_text((54, y + 34), "SCAN / OCR QUALITY NOTE:", fontsize=10, color=(0.60, 0.30, 0.02))
    page.insert_text((54, y + 52), note, fontsize=9.5, color=(0.35, 0.22, 0.05))

    page.insert_text(
        (54, 790),
        "SYNTHETIC DATA FOR TN POLICE HACKATHON 2026 — NOT A REAL SUBSCRIBER RECORD",
        fontsize=8.5,
        color=(0.45, 0.48, 0.52),
    )
    doc.save(path)
    doc.close()


def generate_all() -> None:
    CASE_A.mkdir(parents=True, exist_ok=True)
    CASE_B.mkdir(parents=True, exist_ok=True)

    # ---------- CASE A: CHENNAI TASK FRAUD ----------
    # Airtel-style CDR headers + 2 intentional malformed rows
    airtel_headers = [
        "A_Party", "B_Party", "Call_Type", "Call_Date_Time",
        "Duration_Sec", "IMEI", "IMSI", "First_CGI", "Tower_Location", "Circle",
    ]
    airtel_rows = [
        ["9840911223", "9790112233", "OUT", "2026-11-12 02:14:09", "245", SHARED_IMEI, "404400981122001", "404-40-112-401", "T. Nagar Usman Rd, Chennai", "TN"],
        ["9840911223", "9003445566", "OUT", "2026-11-12 02:38:44", "182", SHARED_IMEI, "404400981122001", "404-40-112-401", "T. Nagar Usman Rd, Chennai", "TN"],
        ["9003445566", "9840911223", "IN",  "2026-11-12 03:07:19", "96",  SHARED_IMEI, "404400981122001", "404-40-112-409", "Kodambakkam Bridge, Chennai", "TN"],
        ["9840911223", "9790112233", "OUT", "2026-11-12 03:49:02", "312", SHARED_IMEI, "404400981122001", "404-40-112-409", "Kodambakkam Bridge, Chennai", "TN"],
        ["9840911223", "9884007788", "OUT", "2026-11-12 10:12:30", "140", SHARED_IMEI, "404400981122001", "404-40-118-205", "Anna Nagar 2nd Ave, Chennai", "TN"],
        ["9840911223", "9790112233", "OUT", "2026-11-12 11:06:15", "88",  SHARED_IMEI, "404400981122001", "404-40-118-205", "Anna Nagar 2nd Ave, Chennai", "TN"],
        ["9840911223", "9003445566", "OUT", "2026-11-12 11:19:40", "164", SHARED_IMEI, "404400981122001", "404-40-118-205", "Anna Nagar 2nd Ave, Chennai", "TN"],
        ["9884007788", "9840911223", "IN",  "2026-11-12 14:42:10", "205", SHARED_IMEI, "404400981122001", "404-40-121-102", "Guindy Industrial Est, Chennai", "TN"],
        ["9840911223", "9176554433", "SMS", "2026-11-12 14:51:03", "0",   SHARED_IMEI, "404400981122001", "404-40-121-102", "Guindy Industrial Est, Chennai", "TN"],
        ["9840911223", "9790112233", "OUT", "2026-11-13 02:26:55", "410", SHARED_IMEI, "404400981122001", "404-40-112-401", "T. Nagar Usman Rd, Chennai", "TN"],
        ["9840911223", "9003445566", "OUT", "2026-11-13 03:18:11", "129", SHARED_IMEI, "404400981122001", "404-40-112-401", "T. Nagar Usman Rd, Chennai", "TN"],
        # Intentional malformed rows for rejected-row logging verification
        ["9840911223", "BAD",        "OUT", "NOT_A_DATE",          "50",  SHARED_IMEI, "404400981122001", "404-40-112-401", "Corrupted Vendor Row", "TN"],
        ["9840911223", "9790112233", "OUT", "2026-11-13 09:00:00", "-15", SHARED_IMEI, "404400981122001", "404-40-112-401", "Negative Duration Row", "TN"],
    ]
    _write_csv(CASE_A / "airtel_cdr_case_a.csv", airtel_headers, airtel_rows)

    # IPDR Case A
    ipdr_headers = [
        "MSISDN", "Private_IP", "Public_IP", "NAT_Port", "Dest_IP", "Dest_Port",
        "Protocol", "Start_Time", "End_Time", "Bytes_Up", "Bytes_Down", "Cell_ID",
    ]
    ipdr_rows = [
        [SHARED_SUSPECT_PHONE, "10.42.18.104", SHARED_PUBLIC_IP, "49122", "149.154.167.91", "443", "TCP", "2026-11-12 02:10:00", "2026-11-12 02:45:00", "248190", "1894022", "404-40-112-401"],
        [SHARED_SUSPECT_PHONE, "10.42.18.104", SHARED_PUBLIC_IP, "49208", "149.154.167.91", "443", "TCP", "2026-11-12 10:55:00", "2026-11-12 11:30:00", "512000", "4210000", "404-40-118-205"],
        [SHARED_SUSPECT_PHONE, "10.42.19.88",  SHARED_PUBLIC_IP, "50114", "172.67.184.22",  "443", "TCP", "2026-11-12 14:35:00", "2026-11-12 15:02:00", "134000", "980000",  "404-40-121-102"],
        ["9790112233",         "10.44.8.12",   "49.207.211.77",  "51400", "149.154.167.50", "443", "TCP", "2026-11-13 02:22:00", "2026-11-13 03:00:00", "88400",  "620000",  "404-40-112-409"],
    ]
    _write_csv(CASE_A / "ipdr_logs_case_a.csv", ipdr_headers, ipdr_rows)

    # Bank Statement Case A (clear mule cascade + call-to-bank proximity)
    bank_headers = [
        "Account_Number", "Account_Holder", "Bank_Name", "IFSC",
        "Txn_DateTime", "Txn_Type", "Amount", "Balance_After",
        "Counterparty_Account", "Counterparty_Name", "UTR_Ref", "Channel", "Narration",
    ]
    bank_rows = [
        [SHARED_MULE_ACCT, "R. Vigneshwaran", "Indian Overseas Bank", "IOBA0000142", "2026-11-12 10:18:00", "CREDIT", "200000", "204250", "50100455981234", "S. Praveen Kumar", "UTR261112A001", "IMPS", "IMPS/TaskDeposit-1"],
        [SHARED_MULE_ACCT, "R. Vigneshwaran", "Indian Overseas Bank", "IOBA0000142", "2026-11-12 10:25:00", "DEBIT",  "85000",  "119250", "91802003344551", "M. Arun Kumar",    "UTR261112A002", "IMPS", "IMPS/SplitOut-A"],
        [SHARED_MULE_ACCT, "R. Vigneshwaran", "Indian Overseas Bank", "IOBA0000142", "2026-11-12 10:31:00", "DEBIT",  "75000",  "44250",  "33219876541200", "K. Selvam",        "UTR261112A003", "UPI",  "UPI/Layer2-Fast"],
        [SHARED_MULE_ACCT, "R. Vigneshwaran", "Indian Overseas Bank", "IOBA0000142", "2026-11-12 10:39:00", "DEBIT",  "36000",  "8250",   "ATM-CHN-4409",   "ATM Cash WDL",     "ATM261112A004", "ATM",  "ATM/T.NagarCash"],
        [SHARED_MULE_ACCT, "R. Vigneshwaran", "Indian Overseas Bank", "IOBA0000142", "2026-11-12 11:12:00", "CREDIT", "285000", "293250", "50100455981234", "S. Praveen Kumar", "UTR261112A005", "NEFT", "NEFT/VIP-Task-Final"],
        [SHARED_MULE_ACCT, "R. Vigneshwaran", "Indian Overseas Bank", "IOBA0000142", "2026-11-12 11:22:00", "DEBIT",  "140000", "153250", "91802003344551", "M. Arun Kumar",    "UTR261112A006", "IMPS", "IMPS/SplitOut-B1"],
        [SHARED_MULE_ACCT, "R. Vigneshwaran", "Indian Overseas Bank", "IOBA0000142", "2026-11-12 11:28:00", "DEBIT",  "130000", "23250",  "77654411229900", "CryptoP2P-Desk",   "UTR261112A007", "IMPS", "IMPS/P2P-Exit"],
        [SHARED_MULE_ACCT, "R. Vigneshwaran", "Indian Overseas Bank", "IOBA0000142", "2026-11-12 14:48:00", "DEBIT",  "20000",  "3250",   "ATM-CHN-4418",   "ATM Cash WDL",     "ATM261112A008", "ATM",  "ATM/GuindyCash"],
        # Intentional malformed bank row
        [SHARED_MULE_ACCT, "R. Vigneshwaran", "Indian Overseas Bank", "IOBA0000142", "2026-11-12 15:00:00", "INVALID", "-500",  "3250",   "",               "",                 "BADROW",        "UNK",  "Corrupted row for QA"],
    ]
    _write_csv(CASE_A / "bank_statement_case_a.csv", bank_headers, bank_rows)

    # CAF PDF Case A (with one intentionally smudged/low-confidence field for IO review)
    _create_caf_pdf(
        CASE_A / "caf_airtel_9840911223.pdf",
        operator="BHARTI AIRTEL LTD (TN CIRCLE)",
        title="Case A — TN-CCW-2026-0142",
        fields=[
            ("Mobile No", "9840911223"),
            ("Subscriber Name", "Vigneshwaran Rajendran"),
            ("Father Name", "Rajendran M"),
            ("DOB", "14-06-1994"),
            ("Address", "No. 18, [SMUDGED?] West Mambalam, Chennai - 600033"),
            ("ID Type", "Aadhaar"),
            ("ID Number", "XXXX-XXXX-7?42"),
            ("Activation Date", "02-09-2025"),
            ("Circle", "Tamil Nadu"),
            ("Operator", "Airtel"),
            ("IMEI", SHARED_IMEI),
        ],
        note="LOW-CONFIDENCE annotation detected on Address and ID Number fields due to smudged photocopy. IO verification required.",
    )

    (CASE_A / "README_EVIDENCE.txt").write_text(
        "Case A (TN-CCW-2026-0142) — Synthetic TN Police Cyber Crime Wing Evidence Bundle\n"
        "All files are strictly read-only synthetic records created for hackathon evaluation.\n",
        encoding="utf-8",
    )

    # ---------- CASE B: COIMBATORE KYC / APK FRAUD ----------
    # Jio-style DIFFERENT CDR headers (demonstrates Learn-Once column-mapping fingerprinting!)
    jio_headers = [
        "Calling_Party", "Called_Party", "Service_Type", "Timestamp",
        "Call_Duration", "Device_IMEI", "SIM_IMSI", "CGI", "Site_Address", "LSA",
    ]
    jio_rows = [
        ["9444822109", SHARED_SUSPECT_PHONE, "VOICE_OUT", "2026-11-18 02:19:00", "178", SHARED_IMEI, "405854112299004", "405-85-204-11", "Gandhipuram Bus Stand, Coimbatore", "TN"],
        [SHARED_SUSPECT_PHONE, "9444822109", "VOICE_IN",  "2026-11-18 03:02:41", "264", SHARED_IMEI, "405854112299004", "405-85-204-11", "Gandhipuram Bus Stand, Coimbatore", "TN"],
        ["9444822109", "9894331122",         "VOICE_OUT", "2026-11-18 03:35:15", "92",  SHARED_IMEI, "405854112299004", "405-85-219-03", "Peelamedu Avinashi Rd, Coimbatore", "TN"],
        ["9444822109", "9894331122",         "VOICE_OUT", "2026-11-18 11:41:20", "156", SHARED_IMEI, "405854112299004", "405-85-219-03", "Peelamedu Avinashi Rd, Coimbatore", "TN"],
        [SHARED_SUSPECT_PHONE, "9444822109", "VOICE_IN",  "2026-11-18 11:52:05", "110", SHARED_IMEI, "405854112299004", "405-85-219-03", "Peelamedu Avinashi Rd, Coimbatore", "TN"],
        ["9444822109", "9894331122",         "SMS_OUT",   "2026-11-18 11:54:40", "0",   SHARED_IMEI, "405854112299004", "405-85-219-03", "Peelamedu Avinashi Rd, Coimbatore", "TN"],
    ]
    _write_csv(CASE_B / "jio_cdr_case_b.csv", jio_headers, jio_rows)

    # IPDR Case B (shares exit public IP with Case A!)
    ipdr_b_rows = [
        ["9444822109",         "10.88.14.21", SHARED_PUBLIC_IP, "53210", "185.220.101.45", "443", "TCP", "2026-11-18 02:15:00", "2026-11-18 03:10:00", "410200", "2180400", "405-85-204-11"],
        [SHARED_SUSPECT_PHONE, "10.88.14.21", SHARED_PUBLIC_IP, "53902", "149.154.167.91", "443", "TCP", "2026-11-18 11:38:00", "2026-11-18 12:15:00", "305000", "1950000", "405-85-219-03"],
    ]
    _write_csv(CASE_B / "ipdr_logs_case_b.csv", ipdr_headers, ipdr_b_rows)

    # Bank Statement Case B (shares mule account 40981277654321 with Case A!)
    bank_b_headers = [
        "Acct_No", "Customer_Name", "Bank", "IFSC_Code",
        "Transaction_DateTime", "Dr_Cr", "Txn_Amount", "Closing_Balance",
        "Beneficiary_Account", "Beneficiary_Name", "Reference_No", "Mode", "Particulars",
    ]
    bank_b_rows = [
        ["60228877441100", "S. Muthuraj", "HDFC Bank", "HDFC0001892", "2026-11-18 11:46:00", "CR", "320000", "321500", "20100988776655", "L. Kavitha Devi", "UTR261118B001", "IMPS", "IMPS/KYC-APK-Debit"],
        ["60228877441100", "S. Muthuraj", "HDFC Bank", "HDFC0001892", "2026-11-18 11:51:00", "DR", "180000", "141500", SHARED_MULE_ACCT, "R. Vigneshwaran", "UTR261118B002", "IMPS", "IMPS/ForwardToIOBMule"],
        ["60228877441100", "S. Muthuraj", "HDFC Bank", "HDFC0001892", "2026-11-18 11:59:00", "DR", "130000", "11500",  "91802003344551", "M. Arun Kumar",   "UTR261118B003", "UPI",  "UPI/SplitOut-CBE"],
    ]
    _write_csv(CASE_B / "bank_statement_case_b.csv", bank_b_headers, bank_b_rows)

    _create_caf_pdf(
        CASE_B / "caf_jio_9444822109.pdf",
        operator="RELIANCE JIO INFOCOMM LTD (TN CIRCLE)",
        title="Case B — TN-CCW-2026-0189",
        fields=[
            ("Mobile No", "9444822109"),
            ("Subscriber Name", "Muthuraj Subramanian"),
            ("Father Name", "Subramanian P"),
            ("DOB", "22-03-1991"),
            ("Address", "42, Cross Cut Road, Gandhipuram, Coimbatore - 641012"),
            ("ID Type", "Aadhaar"),
            ("ID Number", "XXXX-XXXX-8819"),
            ("Activation Date", "17-08-2025"),
            ("Circle", "Tamil Nadu"),
            ("Operator", "Jio"),
            ("IMEI", SHARED_IMEI),
        ],
        note="Clear digital scan. Verify subscriber KYC against issuing retailer before citing in charge sheet.",
    )

    (CASE_B / "README_EVIDENCE.txt").write_text(
        "Case B (TN-CCW-2026-0189) — Synthetic TN Police Cyber Crime Wing Evidence Bundle\n"
        "Linked to Case A via shared IMEI, mule account, suspect phone, and public IP.\n",
        encoding="utf-8",
    )

    print(f"Generated synthetic evidence bundles:\n  - {CASE_A}\n  - {CASE_B}")


if __name__ == "__main__":
    generate_all()
