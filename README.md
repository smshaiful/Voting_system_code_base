# Smart E-Voting System (IoT Biometric EVM)

An end-to-end, cryptographically verified, and hardware-integrated Electronic Voting Machine (EVM) system. It combines an offline/edge **ESP32 microcontroller** with optical biometric sensors (**R307**) and a secure **Python Flask** edge backend utilizing an HMAC-SHA256 hash-chained cryptographic audit ledger.

---

## 📁 Ideal Project Directory Structure

```text
smart-evoting/
├── backend/                  # Flask Edge Backend & Cryptographic Engine
│   ├── app.py                # Core Flask application & routing
│   ├── voting_api.py         # Hardware REST API for ESP32 devices
│   ├── ledger.py             # HMAC-SHA256 Hash Chain & digital audit ledger
│   ├── crypto.py             # AES-256 (Fernet) & voter ID hashing
│   ├── db.py                 # SQLite connection & WAL mode configuration
│   ├── init_db.py            # Database schema migration & initialization
│   ├── results.py            # Election tallying & immutable archive export
│   ├── manage_admin.py       # Admin account CLI manager
│   ├── check_consistency.py  # Automated health and consistency audit tool
│   ├── verify_ledger.py      # Independent cryptographic ledger verifier
│   ├── schema.sql            # Relational database schema
│   ├── instance/             # Local database (voting.db) & ledger anchors (gitignored)
│   ├── static/               # CSS styles & web assets
│   ├── templates/            # Jinja2 HTML templates for admin & live results
│   ├── uploads/              # Voter & candidate photo uploads
│   └── requirements.txt      # Python backend dependencies
│
├── firmware/                 # Microcontroller & Hardware Subsystem
│   ├── esp32_voting/         # ESP32 Arduino / C++ firmware
│   │   ├── esp32_voting.ino  # Main voting & biometric verification logic
│   │   └── config.h          # Hardware pinouts & backend network configuration
│   └── wokwi/                # Hardware simulation diagram & config
│
├── docs/                     # Documentation, Academic Proposals & Guides
│   ├── PROJECT_IMPROVEMENTS_AND_GUIDE.md
│   ├── PROJECT_ANALYSIS_AND_EVM_COMPARISON_BN.md
│   ├── PROJECT_BUDGET_PROPOSAL_ACADEMIC.md
│   └── VIDEO_EXPLANATION_SCRIPT_BN.md
│
├── .venv/                    # Python virtual environment (gitignored)
├── env.sh                    # Active environment variables (gitignored)
├── env.example               # Template environment configuration
├── .gitignore                # Git ignore patterns
└── README.md                 # Project root overview
```

---

## 🚀 Quick Start Guide

### 1. Environment Setup

Configure your environment variables from `env.example`:

```bash
cp env.example env.sh
# Edit env.sh to set your EVOTE_SECRET_KEY, EVOTE_DATA_KEY, and admin credentials
source env.sh
```

### 2. Initialize the Database

Initialize tables with WAL (Write-Ahead Logging) mode and default administrative credentials:

```bash
python backend/init_db.py
```

### 3. Run the Backend Server

Start the Flask application (automatically delegates to `.venv` if available):

```bash
python backend/app.py
```
> The dashboard will be accessible at `http://127.0.0.1:5000` or `https://127.0.0.1:5000` (if SSL certs are generated).

---

## 🛠️ Verification & Management CLI Tools

All CLI tools can be run directly from the project root:

* **Verify Cryptographic Ledger:**
  ```bash
  python backend/verify_ledger.py
  ```
  *Verifies the HMAC-SHA256 audit chain and cryptographic anchor signature.*

* **Check System & Database Consistency:**
  ```bash
  python backend/check_consistency.py
  ```
  *Audits voter states, orphan votes, biometric ID mappings, and election configurations.*

* **Manage Admin Accounts:**
  ```bash
  python backend/manage_admin.py list
  python backend/manage_admin.py create --username <username>
  python backend/manage_admin.py reset-password <username>
  ```

---

## 🔒 Security Architecture Highlights

1. **HMAC-SHA256 Audit Chain:** Every administrative action and vote event is immutably recorded into a tamper-evident keyed hash chain.
2. **Encrypted Voter Privacy:** Sensitive voter credentials are encrypted at rest using AES-256 (Fernet) with salted blind indexing.
3. **Hardware Device Isolation:** ESP32 devices authenticate using bearer tokens and communicate over encrypted local channels.
4. **SQLite WAL High-Concurrency:** SQLite configured in Write-Ahead Logging (`WAL`) mode with automatic busy timeout protection to handle concurrent biometric polling without database locks.
# Voting_system_code_base
