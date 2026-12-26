# AayvuDesk AI — Local Forensic Investigation Prototype

**Tamil Nadu Police Cyber Crime Wing — Hackathon 2026 (Track 1: Agentic AI for Cybercrime Investigation)**

AayvuDesk AI is a localhost-only (`127.0.0.1`) forensic investigation **prototype** built with FastAPI, SQLAlchemy, Polars, PyMuPDF, `python-docx`, and a zero-CDN vanilla HTML/CSS/JS three-pane UI.

> **Important Prototype & Legal Notice:** This repository is a **hackathon prototype using synthetic data only**. It is **not** certified as production-ready or court-admissible. All analytical outputs are framed as **verifiable indicators** for Investigating Officer review, never conclusions of guilt. Legal provisions returned on demand are labeled *"Advisory only — verify with Legal Cell."* Draft notices and plain-text emails are **never auto-sent**.

---

## Architecture Overview

```mermaid
flowchart LR
  IO["Investigating Officer (IO)"] -->|Read-Only Scan (allowed roots)| SCAN["scanner.py (SHA-256)"]
  SCAN -->|Manual Approval Gate| PARSE["parsers.py (Polars + openpyxl + bulk insert + fingerprints)"]
  SCAN -->|Manual Trigger (CAF PDF)| OCR["PyMuPDF text layer (+ optional local Tesseract)"]
  OCR -->|Low-Conf Flags + IO Review| DB[("PostgreSQL or local SQLite")]
  PARSE -->|Validated Rows + Rejected-Row Log| DB
  IO -->|EN / தமிழ் / Tanglish Query| NORM["normalizer.py (TN Police Glossary)"]
  NORM --> ROUTER["router.py (Deterministic + optional 127.0.0.1 Ollama)"]
  ROUTER --> TOOLS["tools.py (Read-Only SQL/Python Sandbox + Pagination)"]
  TOOLS <--> DB
  TOOLS -->|Citation Pills: File + Row + SHA-256| UI["3-Pane Offline UI"]
  UI -->|Click Pill| INSP["Evidence Inspector (Raw Row + Context + SHA-256)"]
  IO -->|Draft Notice| DOC["compiler.py (Sec 94 BNSS .docx + Email Draft)"]
  ADM["Admin Role (403 on IO Ops)"] --> AUDIT["DB-Trigger Append-Only Audit Logs + CSV Export + PII Preview"]
```

---

## Folder Structure

```text
aayvudesk-ai/
├── .env.example                      # Placeholder env vars only (copy to .env)
├── .gitignore                        # Excludes *.db, .env, generated_notices/, caches
├── README.md
├── backend/
│   ├── requirements.txt
│   └── app/
│       ├── __init__.py
│       ├── main.py                   # FastAPI server (127.0.0.1:8000) + static UI serving
│       ├── database.py               # PostgreSQL primary, SQLite fallback, audit triggers
│       ├── models.py                 # 11 SQLAlchemy ORM tables
│       ├── auth.py                   # bcrypt, JWT, 30-min lock, strict IO/Admin RBAC
│       ├── audit.py                  # SHA-256 hash-chained audit logger
│       ├── anonymizer.py             # Admin-only PII anonymization preview
│       ├── agent/
│       │   ├── __init__.py
│       │   ├── normalizer.py         # Tamil / Tanglish / English glossary & intent router
│       │   ├── router.py             # Local deterministic router (+ optional 127.0.0.1 Ollama)
│       │   └── tools.py              # Forensic SQL/Python tools + pagination
│       ├── docs/
│       │   ├── __init__.py
│       │   └── compiler.py           # Versioned Sec 94 BNSS .docx + plain-text email draft
│       └── ingestion/
│           ├── __init__.py
│           ├── scanner.py            # Read-only scanner + SHA-256 + allowed_roots guard
│           └── parsers.py            # Polars CSV/XLSX parsers + bulk insert + local OCR
├── frontend/
│   ├── index.html                    # 3-pane UI (zero external CDNs/fonts)
│   ├── styles.css
│   └── app.js
└── test_data/
    ├── generate_synthetic_data.py    # Synthetic linked TN cyber fraud case generator
    └── cases/
        ├── Case_A_Chennai_TaskFraud/ # Airtel CDR (+2 bad rows), IPDR, IOB Bank, CAF PDF
        └── Case_B_Coimbatore_KYCFraud/ # Jio CDR, IPDR, HDFC Bank, CAF PDF
```

*(Note: Runtime SQLite files `backend/aayvudesk.db*` and generated notices `backend/generated_notices/*.docx` are created at runtime and excluded via `.gitignore`.)*

---

## Installation & Local Setup

### Prerequisites
- Python 3.12+ (tested locally on Windows PowerShell with Python 3.12.10)
- No GPU required. Optional PostgreSQL and optional local Ollama (`127.0.0.1:11434`).

### 1. Install Dependencies
```bash
cd aayvudesk-ai/backend
pip install -r requirements.txt
```

**Dependencies (`backend/requirements.txt`):** `fastapi`, `uvicorn`, `sqlalchemy`, `psycopg2-binary`, `polars`, `pymupdf`, `python-docx`, `openpyxl` (used as the explicit `.xlsx` engine), `bcrypt`, `pydantic`, `pyjwt`, `python-multipart`, `httpx`.

*(For air-gapped machines without internet access during setup, pre-download wheels on a staging machine with `pip download -r requirements.txt -d wheels/` and install offline with `pip install --no-index --find-links=wheels -r requirements.txt`.)*

### 2. Configure Environment (No Default Passwords Shipped)
```bash
cd aayvudesk-ai
copy .env.example .env   # or cp .env.example .env on Linux/macOS
```
Set strong local values in your `.env` (never commit `.env`):
- `AAYVUDESK_IO_PASS` — password for seeded `io_chennai` account on a fresh DB
- `AAYVUDESK_ADMIN_PASS` — password for seeded `admin_wing` account on a fresh DB
- `AAYVUDESK_JWT_SECRET` — JWT signing secret (if unset, an ephemeral CSPRNG secret is generated per process)
- `AAYVUDESK_ANONYMIZER_SALT` — salt for Admin PII preview pseudonyms (if unset, an ephemeral CSPRNG salt is generated per process)
- `AAYVUDESK_ALLOWED_EVIDENCE_ROOTS` — approved scan directories (`;` separated on Windows, `:` on Linux; defaults to `test_data/cases`)
- `DATABASE_URL` — optional PostgreSQL connection URI (falls back automatically to local SQLite `backend/aayvudesk.db`)
- `USE_LOCAL_OLLAMA=0` — set to `1` only to enable optional strictly-localhost Ollama phrasing polish (never used for math/filtering)

If `AAYVUDESK_IO_PASS` or `AAYVUDESK_ADMIN_PASS` is left unset when seeding a fresh database, **strong random one-time passwords are generated automatically and printed once to the local startup console.**

### 3. Synthetic Demo Data
Pre-generated synthetic bundles exist under `test_data/cases/` (Case A & Case B share IMEI `864209051738294`, mule account `40981277654321`, suspect phone `9840911223`, and exit IP `103.168.42.19`). To regenerate:
```bash
cd aayvudesk-ai
python test_data/generate_synthetic_data.py
```

### 4. Start Backend & Open Local Frontend
```bash
cd aayvudesk-ai/backend
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```
- **Web UI:** `http://127.0.0.1:8000`
- **Offline API Docs (Swagger):** `http://127.0.0.1:8000/docs`

---

## Supported Evidence Formats & Implemented Features

- **Read-Only Folder Intake (`scanner.py`):** Streaming SHA-256 hashing, zero source file mutation, `allowed_roots` enforcement (`Path.resolve()` + `is_relative_to()`), HTTP `403` on outside/traversal paths.
- **CSV & Excel `.xlsx` (`parsers.py`):** Polars parsing with explicit `engine="openpyxl"` for `.xlsx` (legacy binary `.xls` is rejected with an explicit message to convert to `.xlsx`/`.csv`). Batched SQLAlchemy Core `insert()` (`BATCH_SIZE=5000`), Learn-Once header fingerprints, rejected-row audit log with exact original row numbers & reasons.
- **Indian Bank Statement Variations:** Header synonyms covering IOB, SBI, HDFC, ICICI, and Axis exports (`Withdrawal Amt.`, `Deposit Amt.`, `Withdrawal Amount (INR )`, `Deposit Amount (INR )`, `Tran Date`, `Transaction Date`, `DR`/`CR`, `Narration`/`Particulars`, `Reference Number`/`UTR`) plus statement-level `default_account_number` and filename account extraction.
- **Forensic Sandbox (`tools.py`):** Deterministic SQL/Python tools (`get_night_calls`, `find_mule_cascades`, `correlate_call_to_bank`, `find_cross_case_links` with batched SQL `GROUP BY`/no N+1 queries, `suggest_next_steps`, on-demand `get_legal_advisory`, `refuse_if_absent`). Returns `citation_pagination` metadata instead of flooding responses.
- **Bilingual Normalizer (`normalizer.py`):** Tamil script, Tanglish, and English intent routing with specific intents evaluated before generic `"link"` / `"தொடர்பு"` and AM/PM hour-range support.
- **Case Memory Isolation:** `chat_messages` strictly partitioned by `case_id`; `find_cross_case_links()` surfaces deterministic entity overlaps without mixing chat histories.
- **Section 94 BNSS Notices (`compiler.py`):** Generates versioned `.docx` notices containing **all** parsed identifiers and evidence hashes (repeating Word table headers across pages, no silent truncation), SHA-256 stamp, missing-field warnings, and a copy-ready plain-text email draft (never auto-sent).
- **RBAC & Tamper-Evident Audit Logs (`auth.py`, `audit.py`, `database.py`):** Backend-enforced `IO` vs `ADMIN` separation (`HTTP 403` both ways), 30-minute inactivity & manual lock (`HTTP 423`), SHA-256 hash chaining, CSV export, Admin PII anonymization preview, and DB-level `BEFORE UPDATE` / `BEFORE DELETE` triggers on `audit_logs` (SQLite and PostgreSQL SQL paths implemented).

---

## Known Limitations (Honest Disclosure)

1. **Image-Only Scanned PDF OCR:** Built-in PDF extraction uses PyMuPDF's embedded text layer. Pure image-only scanned PDFs return 0 fields unless a local `tesseract` binary and `pytesseract` are installed separately. Page-level OCR confidence breakdown is not yet implemented (overall + per-field confidence only).
2. **Offline Verification Scope:** Static inspection verified zero external URLs/CDNs in `frontend/` and localhost-only URLs in `backend/app/agent/router.py` (gated behind `USE_LOCAL_OLLAMA=0`). **OS-level Airplane Mode / network-disabled runtime testing has not yet been executed in an isolated physical environment.**
3. **PostgreSQL Runtime Testing:** PostgreSQL fallback code and PL/pgSQL audit triggers are implemented in `database.py`, but automated runtime verification was performed against SQLite only.
4. **DOCX Only for Notices:** `compiler.py` generates `.docx` notices and plain-text email drafts; direct PDF notice export is not implemented.
5. **JWT Storage & Session Persistence:** The frontend stores the bearer token in `localStorage`, and leaving `AAYVUDESK_JWT_SECRET` blank causes sessions to invalidate on server restart.
6. **100K-Row Scaling Notes:** On SQLite (100,000 synthetic CDRs, isolated temp DB): bulk `parse_evidence_file()` took ~30.5s, `find_cross_case_links()` took ~1.8–3.0s (down from 44.2s pre-optimization), and `correlate_call_to_bank()` (100k × 100) took ~10s.
7. **Legacy `.xls` Files:** Unsupported by `openpyxl`; convert to `.xlsx` or `.csv`.

---

## Testing Instructions

From `aayvudesk-ai/backend/`, verify syntax and imports:
```bash
python -m compileall app
python -c "import app.main; print('Imports OK')"
```
Verify live health (server running on `127.0.0.1:8000`):
```bash
curl http://127.0.0.1:8000/api/health
```
Interactive endpoint verification is available offline at `http://127.0.0.1:8000/docs`.
