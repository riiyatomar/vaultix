"""
Vaultix — Application Configuration
Loads settings from .env via python-dotenv and exposes them as typed constants.
"""

import os
from pathlib import Path
from dotenv import load_dotenv

# ── Load .env ───────────────────────────────────────────────────────────────
BASE_DIR = Path(__file__).resolve().parent.parent  # backend/
load_dotenv(BASE_DIR / ".env")

# ── Application ─────────────────────────────────────────────────────────────
APP_NAME: str = os.getenv("APP_NAME", "Vaultix")
APP_VERSION: str = os.getenv("APP_VERSION", "1.0.0")
DEBUG: bool = os.getenv("DEBUG", "False").lower() in ("true", "1", "yes")

# ── Server ──────────────────────────────────────────────────────────────────
HOST: str = os.getenv("HOST", "0.0.0.0")
PORT: int = int(os.getenv("PORT", "8000"))

# ── Storage ─────────────────────────────────────────────────────────────────
STORAGE_DIR: Path = BASE_DIR / os.getenv("STORAGE_DIR", "storage")
ENCRYPTED_FILES_DIR: Path = BASE_DIR / os.getenv("ENCRYPTED_FILES_DIR", "storage/encrypted_files")
DATABASE_URL: str = os.getenv("DATABASE_URL", f"sqlite:///{STORAGE_DIR / 'metadata.db'}")

# ── Security — PBKDF2 ──────────────────────────────────────────────────────
PBKDF2_ITERATIONS: int = int(os.getenv("PBKDF2_ITERATIONS", "200000"))
AES_KEY_LENGTH: int = int(os.getenv("AES_KEY_LENGTH", "32"))
AES_IV_LENGTH: int = int(os.getenv("AES_IV_LENGTH", "12"))

# ── File Settings ───────────────────────────────────────────────────────────
MAX_FILE_SIZE_MB: int = int(os.getenv("MAX_FILE_SIZE_MB", "20"))
MAX_FILE_SIZE_BYTES: int = MAX_FILE_SIZE_MB * 1024 * 1024
ALLOWED_EXTENSIONS: list[str] = os.getenv("ALLOWED_EXTENSIONS", "pdf,png,jpg,jpeg").split(",")

# ── Auto-Deletion ──────────────────────────────────────────────────────────
FILE_LIFETIME_MINUTES: int = int(os.getenv("FILE_LIFETIME_MINUTES", "15"))
DELETION_WARNING_AFTER_MINUTES: int = int(os.getenv("DELETION_WARNING_AFTER_MINUTES", "10"))

# ── Rate Limiting ──────────────────────────────────────────────────────────
RATE_LIMIT: str = os.getenv("RATE_LIMIT", "5/minute")

# ── Download Token ─────────────────────────────────────────────────────────
DOWNLOAD_TOKEN_EXPIRY_MINUTES: int = int(os.getenv("DOWNLOAD_TOKEN_EXPIRY_MINUTES", "10"))

# ── Logging ─────────────────────────────────────────────────────────────────
LOG_FILE: Path = BASE_DIR / os.getenv("LOG_FILE", "logs/app.log")

# ── Ensure directories exist ───────────────────────────────────────────────
STORAGE_DIR.mkdir(parents=True, exist_ok=True)
ENCRYPTED_FILES_DIR.mkdir(parents=True, exist_ok=True)
LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
