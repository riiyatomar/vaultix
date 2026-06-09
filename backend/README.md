# Vaultix

**Zero-Knowledge Password-Protected File Encryption Backend with Auto-Expiry and Tamper Detection**

---

## Quick Start

```bash
# Navigate to the backend directory
cd backend

# Create virtual environment
python -m venv venv
venv\Scripts\activate          # Windows
# source venv/bin/activate     # macOS/Linux

# Install dependencies
pip install -r requirements.txt

# Start the server
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Server runs at: **http://localhost:8000**

Interactive docs: **http://localhost:8000/docs**

---

## API Endpoints

| Method | Endpoint                              | Description                      |
| ------ | ------------------------------------- | -------------------------------- |
| `POST` | `/api/v1/documents/protect`           | Upload & encrypt a file          |
| `POST` | `/api/v1/documents/unlock`            | Decrypt a file (rate-limited)    |
| `POST` | `/api/v1/documents/generate-download` | Generate one-time download token |
| `GET`  | `/api/v1/documents/download/{token}`  | Download via token               |
| `GET`  | `/api/v1/documents/status/{file_id}`  | File status / deletion warning   |
| `GET`  | `/api/v1/documents/{file_id}`         | File metadata                    |
| `GET`  | `/api/v1/health`                      | Health check                     |
| `GET`  | `/api/v1/audit/verify`                | Verify audit chain integrity     |

---

## Postman Testing Guide

### 1. Health Check

```
GET http://localhost:8000/api/v1/health
```

**Expected Response:**

```json
{
  "status": "healthy",
  "service": "Vaultix",
  "version": "1.0.0"
}
```

---

### 2. Upload & Encrypt a File

```
POST http://localhost:8000/api/v1/documents/protect
```

**Body** → `form-data`:

| Key      | Type | Value                |
| -------- | ---- | -------------------- |
| file     | File | Select a PDF/PNG/JPG |
| password | Text | `MyP@ss1234`         |

**Expected Response (201):**

```json
{
  "message": "File encrypted and stored successfully.",
  "file_id": "a1b2c3d4-...",
  "original_filename": "report.pdf",
  "file_type": "pdf",
  "file_size": 102400,
  "upload_timestamp": "2026-03-08T...",
  "auto_delete_at": "2026-03-08T..."
}
```

> **Save the `file_id`** — you'll need it for all subsequent requests.

---

### 3. Decrypt a File

```
POST http://localhost:8000/api/v1/documents/unlock
```

**Body** → `form-data`:

| Key      | Type | Value           |
| -------- | ---- | --------------- |
| file_id  | Text | _(from step 2)_ |
| password | Text | `MyP@ss1234`    |

**Expected Response:** The decrypted file is returned as a downloadable attachment.

**Error Response (401):**

```json
{
  "detail": "Invalid password."
}
```

---

### 4. Generate Download Token

```
POST http://localhost:8000/api/v1/documents/generate-download
```

**Body** → `form-data`:

| Key      | Type | Value           |
| -------- | ---- | --------------- |
| file_id  | Text | _(from step 2)_ |
| password | Text | `MyP@ss1234`    |

**Expected Response:**

```json
{
  "message": "Download token generated.",
  "temporary_token": "e5f6g7h8-...",
  "expires_at": "2026-03-08T..."
}
```

---

### 5. Download via Token

```
GET http://localhost:8000/api/v1/documents/download/{temporary_token}
```

Replace `{temporary_token}` with the token from step 4.

**Expected Response:** The encrypted file is returned. Token is consumed after one use.

---

### 6. Check File Status

```
GET http://localhost:8000/api/v1/documents/status/{file_id}
```

**Active file response:**

```json
{
  "file_id": "a1b2c3d4-...",
  "status": "active",
  "upload_timestamp": "2026-03-08T...",
  "auto_delete_at": "2026-03-08T...",
  "remaining_seconds": 600
}
```

**Deletion warning response (after 10 minutes):**

```json
{
  "file_id": "a1b2c3d4-...",
  "status": "scheduled_for_deletion",
  "warning": "File will be automatically deleted in 5 minutes.",
  "auto_delete_at": "2026-03-08T..."
}
```

---

### 7. Get File Metadata

```
GET http://localhost:8000/api/v1/documents/{file_id}
```

**Expected Response:**

```json
{
  "file_id": "a1b2c3d4-...",
  "original_filename": "report.pdf",
  "file_type": "pdf",
  "file_size": 102400,
  "upload_timestamp": "2026-03-08T...",
  "is_deleted": false,
  "deletion_timestamp": null,
  "auto_delete_at": "2026-03-08T..."
}
```

---

### 8. Verify Audit Chain

```
GET http://localhost:8000/api/v1/audit/verify
```

**Expected Response:**

```json
{
  "chain_valid": true,
  "message": "Audit chain is intact."
}
```

---

## Security Architecture

| Layer            | Technology                           | Purpose                                   |
| ---------------- | ------------------------------------ | ----------------------------------------- |
| Password Hashing | Argon2id                             | Zero-knowledge password storage           |
| Key Derivation   | PBKDF2-HMAC-SHA256 (200K iterations) | Derive AES key from password              |
| File Encryption  | AES-256-GCM                          | Authenticated encryption                  |
| PDF Protection   | pikepdf                              | Password protection + permission lockdown |
| Integrity        | SHA-256                              | Tamper detection on decryption            |
| Audit            | SHA-256 chained logs                 | Tamper-evident event ledger               |
| Rate Limiting    | slowapi                              | Brute-force protection (5/min/IP)         |
| Auto-Deletion    | APScheduler                          | Files auto-delete after 15 min            |

---

## Project Structure

```
backend/
├── app/
│   ├── main.py              # FastAPI application entry point
│   ├── config.py             # Environment configuration
│   ├── database.py           # SQLAlchemy setup
│   ├── security/
│   │   ├── encryption.py     # AES-256-GCM encrypt/decrypt
│   │   ├── key_derivation.py # PBKDF2-HMAC-SHA256
│   │   ├── password_hashing.py # Argon2id
│   │   └── hashing.py        # SHA-256 integrity
│   ├── services/
│   │   ├── file_service.py   # Encrypt/decrypt orchestrator
│   │   ├── pdf_service.py    # pikepdf protection
│   │   ├── token_service.py  # One-time download tokens
│   │   ├── scheduler_service.py # Auto-deletion scheduler
│   │   └── audit_service.py  # Tamper-detection chain
│   ├── api/routes/
│   │   └── documents.py      # All API endpoints
│   ├── models/
│   │   └── metadata_model.py # SQLAlchemy models
│   └── utils/
│       └── validators.py     # Input validation
├── storage/
│   ├── encrypted_files/      # Encrypted file blobs
│   └── metadata.db           # SQLite database
├── logs/
│   └── app.log               # Application logs
├── .env                      # Configuration
└── requirements.txt          # Python dependencies
```
