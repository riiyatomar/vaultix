"""
Vaultix — Document Routes
All /api/v1/documents/* endpoints.
"""

import io
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, File, Form, UploadFile, HTTPException, status, Request
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session
from loguru import logger
from slowapi import Limiter
from slowapi.util import get_remote_address

from app.database import get_db
from app.config import FILE_LIFETIME_MINUTES, DELETION_WARNING_AFTER_MINUTES, RATE_LIMIT
from app.utils.validators import validate_file_type, validate_file_size, validate_password_strength
from app.services.file_service import encrypt_and_store, decrypt_and_return
from app.services.token_service import create_download_token, validate_and_consume_token
from app.services.audit_service import record_event, verify_chain
from app.models.metadata_model import FileMetadata

router = APIRouter(prefix="/api/v1/documents", tags=["Documents"])
limiter = Limiter(key_func=get_remote_address)


def _deletion_info(meta: FileMetadata) -> dict:
    """Compute auto-deletion countdown for a file."""
    upload_ts = meta.upload_timestamp
    if upload_ts.tzinfo is None:
        upload_ts = upload_ts.replace(tzinfo=timezone.utc)
    expiry = upload_ts + timedelta(minutes=FILE_LIFETIME_MINUTES)
    remaining = (expiry - datetime.now(timezone.utc)).total_seconds()
    minutes_left = max(0, int(remaining // 60))
    seconds_left = max(0, int(remaining))
    return {
        "auto_delete_at": expiry.isoformat(),
        "remaining_minutes": minutes_left,
        "remaining_seconds": seconds_left,
        # Full warning for JSON bodies (supports Unicode)
        "warning": f"\u26a0\ufe0f This file will be permanently deleted from the server in {minutes_left} minute(s).",
        # ASCII-safe warning for HTTP headers
        "header_warning": f"WARNING: This file will be permanently deleted from the server in {minutes_left} minute(s).",
    }


# ── POST /protect ───────────────────────────────────────────────────────────
@router.post("/protect", status_code=status.HTTP_201_CREATED)
async def protect_document(
    file: UploadFile = File(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    """Upload and encrypt a file with a user-supplied password."""
    # Validate file type
    file_type = validate_file_type(file)

    # Read file bytes
    file_bytes = await file.read()

    # Validate size
    validate_file_size(file_bytes)

    # Validate password strength
    validate_password_strength(password)

    # Encrypt and store
    meta = encrypt_and_store(
        db=db,
        file_bytes=file_bytes,
        original_filename=file.filename or "unknown",
        file_type=file_type,
        password=password,
    )

    deletion = _deletion_info(meta)

    return {
        "message": "File encrypted and stored successfully.",
        "file_id": meta.file_id,
        "original_filename": meta.original_filename,
        "file_type": meta.file_type,
        "file_size": meta.file_size,
        "upload_timestamp": meta.upload_timestamp.isoformat(),
        "auto_delete_at": deletion["auto_delete_at"],
        "remaining_minutes": deletion["remaining_minutes"],
        "warning": deletion["warning"],
    }


# ── POST /unlock ────────────────────────────────────────────────────────────
@router.post("/unlock")
@limiter.limit(RATE_LIMIT)
async def unlock_document(
    request: Request,
    file_id: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    """
    Decrypt a file and stream the password-protected PDF.
    In Postman: use "Save response to file" → save as .pdf → open in Chrome.
    """
    try:
        decrypted_bytes, meta = decrypt_and_return(db, file_id, password)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc))

    # Build clean .pdf filename
    if meta.file_type in ("png", "jpg", "jpeg"):
        base = meta.original_filename.rsplit(".", 1)[0] if "." in meta.original_filename else meta.original_filename
        download_name = f"{base}_protected.pdf"
    else:
        download_name = meta.original_filename

    return StreamingResponse(
        io.BytesIO(decrypted_bytes),
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{download_name}"',
            "Content-Length": str(len(decrypted_bytes)),
            "Cache-Control": "no-store",
        },
    )


# ── POST /generate-download ────────────────────────────────────────────────
@router.post("/generate-download")
@limiter.limit(RATE_LIMIT)
async def generate_download(
    request: Request,
    file_id: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    """
    Generate a one-time, expiring download token.
    Requires correct password to ensure only authorised users can download.
    """
    from app.security.password_hashing import verify_password
    from app.security.key_derivation import derive_key

    meta = (
        db.query(FileMetadata)
        .filter(FileMetadata.file_id == file_id, FileMetadata.is_deleted == False)  # noqa: E712
        .first()
    )
    if meta is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found or deleted.")

    if not verify_password(password, meta.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid password.")

    # Derive AES key so the token download can decrypt without password
    salt = bytes.fromhex(meta.salt)
    aes_key = derive_key(password, salt)

    token = create_download_token(db, file_id, aes_key_hex=aes_key.hex())
    record_event(db, "token_generated", file_id, f"Token {token.token}")

    deletion = _deletion_info(meta)

    return {
        "message": "Download token generated.",
        "temporary_token": token.token,
        "expires_at": token.expires_at.isoformat(),
        "file_auto_delete_at": deletion["auto_delete_at"],
        "remaining_minutes": deletion["remaining_minutes"],
        "warning": deletion["warning"],
    }


# ── GET /view/{token} ───────────────────────────────────────────────────────
@router.get("/view/{token}")
async def view_by_token(
    token: str,
    db: Session = Depends(get_db),
):
    """
    View a decrypted file in the browser using a one-time token.
    Open this URL in Chrome — the PDF viewer will prompt for the password.
    """
    from app.config import ENCRYPTED_FILES_DIR
    from app.security.encryption import decrypt_data

    tk = validate_and_consume_token(db, token)
    if tk is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token is invalid, expired, or already used.",
        )

    meta = (
        db.query(FileMetadata)
        .filter(FileMetadata.file_id == tk.file_id, FileMetadata.is_deleted == False)  # noqa: E712
        .first()
    )
    if meta is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found or deleted.")

    # Read the encrypted file from disk
    filepath = ENCRYPTED_FILES_DIR / meta.stored_filename
    if not filepath.exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Encrypted file missing.")

    encrypted_bytes = filepath.read_bytes()

    # Decrypt using the AES key stored in the token
    if tk.aes_key:
        iv = bytes.fromhex(meta.iv)
        auth_tag = bytes.fromhex(meta.auth_tag)
        aes_key = bytes.fromhex(tk.aes_key)
        try:
            decrypted_bytes = decrypt_data(aes_key, iv, encrypted_bytes, auth_tag)
        except Exception:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Decryption failed — file may have been tampered with.",
            )
    else:
        decrypted_bytes = encrypted_bytes

    record_event(db, "file_download", tk.file_id, f"Viewed via token {token}")

    # Determine filename
    if meta.file_type in ("png", "jpg", "jpeg"):
        base = meta.original_filename.rsplit(".", 1)[0] if "." in meta.original_filename else meta.original_filename
        download_name = f"{base}_protected.pdf"
    else:
        download_name = meta.original_filename

    # Content-Disposition: inline → Chrome renders the PDF in its viewer
    # Chrome's PDF viewer will prompt for the password automatically
    return StreamingResponse(
        io.BytesIO(decrypted_bytes),
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'inline; filename="{download_name}"',
            "Content-Length": str(len(decrypted_bytes)),
            "Cache-Control": "no-store",
        },
    )


# ── GET /download/{token} ──────────────────────────────────────────────────
@router.get("/download/{token}")
async def download_by_token(
    token: str,
    db: Session = Depends(get_db),
):
    """Download a file using a one-time token (saves to disk)."""
    from app.config import ENCRYPTED_FILES_DIR
    from app.security.encryption import decrypt_data

    tk = validate_and_consume_token(db, token)
    if tk is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token is invalid, expired, or already used.",
        )

    meta = (
        db.query(FileMetadata)
        .filter(FileMetadata.file_id == tk.file_id, FileMetadata.is_deleted == False)  # noqa: E712
        .first()
    )
    if meta is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found or deleted.")

    filepath = ENCRYPTED_FILES_DIR / meta.stored_filename
    if not filepath.exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Encrypted file missing.")

    encrypted_bytes = filepath.read_bytes()

    if tk.aes_key:
        iv = bytes.fromhex(meta.iv)
        auth_tag = bytes.fromhex(meta.auth_tag)
        aes_key = bytes.fromhex(tk.aes_key)
        try:
            decrypted_bytes = decrypt_data(aes_key, iv, encrypted_bytes, auth_tag)
        except Exception:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Decryption failed — file may have been tampered with.",
            )
    else:
        decrypted_bytes = encrypted_bytes

    record_event(db, "file_download", tk.file_id, f"Downloaded via token {token}")

    if meta.file_type in ("png", "jpg", "jpeg"):
        base = meta.original_filename.rsplit(".", 1)[0] if "." in meta.original_filename else meta.original_filename
        download_name = f"{base}_protected.pdf"
    else:
        download_name = meta.original_filename

    return StreamingResponse(
        io.BytesIO(decrypted_bytes),
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{download_name}"',
            "Content-Length": str(len(decrypted_bytes)),
            "Cache-Control": "no-store",
        },
    )


# ── GET /status/{file_id} ──────────────────────────────────────────────────
@router.get("/status/{file_id}")
async def file_status(file_id: str, db: Session = Depends(get_db)):
    """
    Return file status, including deletion warning when within
    the configured warning window before expiry.
    """
    meta = db.query(FileMetadata).filter(FileMetadata.file_id == file_id).first()
    if meta is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found.")

    if meta.is_deleted:
        return {
            "file_id": file_id,
            "status": "deleted",
            "message": "File has been permanently deleted.",
            "deletion_timestamp": meta.deletion_timestamp.isoformat() if meta.deletion_timestamp else None,
        }

    now = datetime.now(timezone.utc)
    # SQLite returns timezone-naive datetimes; attach UTC if missing
    upload_ts = meta.upload_timestamp
    if upload_ts.tzinfo is None:
        upload_ts = upload_ts.replace(tzinfo=timezone.utc)
    expiry = upload_ts + timedelta(minutes=FILE_LIFETIME_MINUTES)
    warning_at = upload_ts + timedelta(minutes=DELETION_WARNING_AFTER_MINUTES)
    remaining = (expiry - now).total_seconds()

    if now >= warning_at:
        minutes_left = max(0, int(remaining // 60))
        return {
            "file_id": file_id,
            "status": "scheduled_for_deletion",
            "warning": f"File will be automatically deleted in {minutes_left} minutes.",
            "auto_delete_at": expiry.isoformat(),
        }

    return {
        "file_id": file_id,
        "status": "active",
        "upload_timestamp": meta.upload_timestamp.isoformat(),
        "auto_delete_at": expiry.isoformat(),
        "remaining_seconds": int(remaining),
    }


# ── GET /{file_id} (metadata) ──────────────────────────────────────────────
@router.get("/{file_id}")
async def get_metadata(file_id: str, db: Session = Depends(get_db)):
    """Return public metadata for a file (no sensitive fields)."""
    meta = db.query(FileMetadata).filter(FileMetadata.file_id == file_id).first()
    if meta is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found.")

    # SQLite returns timezone-naive datetimes; attach UTC if missing
    upload_ts = meta.upload_timestamp
    if upload_ts.tzinfo is None:
        upload_ts = upload_ts.replace(tzinfo=timezone.utc)
    expiry = upload_ts + timedelta(minutes=FILE_LIFETIME_MINUTES)

    return {
        "file_id": meta.file_id,
        "original_filename": meta.original_filename,
        "file_type": meta.file_type,
        "file_size": meta.file_size,
        "upload_timestamp": meta.upload_timestamp.isoformat(),
        "is_deleted": meta.is_deleted,
        "deletion_timestamp": meta.deletion_timestamp.isoformat() if meta.deletion_timestamp else None,
        "auto_delete_at": expiry.isoformat(),
    }
