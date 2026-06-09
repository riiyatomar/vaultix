"""
Vaultix — File Service
Orchestrates the full encrypt / decrypt lifecycle, delegating to
the security layer and pdf_service.
"""

import uuid
from pathlib import Path

from sqlalchemy.orm import Session
from loguru import logger

from app.config import ENCRYPTED_FILES_DIR
from app.security.password_hashing import hash_password, verify_password
from app.security.key_derivation import generate_salt, derive_key
from app.security.encryption import encrypt_data, decrypt_data
from app.security.hashing import compute_sha256, verify_sha256
from app.services.pdf_service import protect_pdf
from app.services.image_service import protect_image
from app.services.audit_service import record_event
from app.models.metadata_model import FileMetadata


# ── Encrypt & Store ─────────────────────────────────────────────────────────

def encrypt_and_store(
    db: Session,
    file_bytes: bytes,
    original_filename: str,
    file_type: str,
    password: str,
) -> FileMetadata:
    """
    Full encryption pipeline:
    1. Hash original file (SHA-256)
    2. If PDF → apply pikepdf password protection first
    3. Derive AES key (PBKDF2) → encrypt with AES-256-GCM
    4. Store encrypted blob to disk, metadata to DB
    """
    # 1 — integrity hash of the raw upload
    file_hash = compute_sha256(file_bytes)

    # 2 — Native password protection before AES encryption
    data_to_encrypt = file_bytes
    if file_type == "pdf":
        try:
            data_to_encrypt = protect_pdf(file_bytes, password)
            logger.info(f"PDF password protected: {original_filename}")
        except Exception as exc:
            logger.warning(f"PDF protection failed, encrypting raw bytes: {exc}")
            data_to_encrypt = file_bytes
    elif file_type in ("png", "jpg", "jpeg"):
        try:
            data_to_encrypt = protect_image(file_bytes, original_filename, password)
            logger.info(f"Image wrapped in password-protected PDF: {original_filename}")
        except Exception as exc:
            logger.warning(f"Image PDF protection failed, encrypting raw bytes: {exc}")
            data_to_encrypt = file_bytes

    # 3 — key derivation + AES encryption
    salt = generate_salt()
    key = derive_key(password, salt)
    iv, ciphertext, auth_tag = encrypt_data(key, data_to_encrypt)

    # 4 — persist encrypted file
    stored_filename = f"{uuid.uuid4().hex}.enc"
    filepath = ENCRYPTED_FILES_DIR / stored_filename
    filepath.write_bytes(ciphertext)

    # 5 — persist metadata
    password_hash = hash_password(password)

    meta = FileMetadata(
        original_filename=original_filename,
        file_type=file_type,
        stored_filename=stored_filename,
        password_hash=password_hash,
        salt=salt.hex(),
        iv=iv.hex(),
        auth_tag=auth_tag.hex(),
        file_hash=file_hash,
        file_size=len(file_bytes),
    )
    db.add(meta)
    db.commit()
    db.refresh(meta)

    # 6 — audit
    record_event(db, "file_upload", meta.file_id, f"Uploaded {original_filename}")
    record_event(db, "file_encryption", meta.file_id, f"Encrypted as {stored_filename}")

    logger.info(f"Encrypted and stored: {meta.file_id} ({original_filename})")
    return meta


# ── Decrypt & Return ────────────────────────────────────────────────────────

def decrypt_and_return(
    db: Session,
    file_id: str,
    password: str,
) -> tuple[bytes, FileMetadata]:
    """
    Full decryption pipeline:
    1. Look up metadata
    2. Verify password (Argon2)
    3. Derive key → decrypt AES-256-GCM
    4. Verify SHA-256 integrity of original

    Returns (decrypted_bytes, metadata).
    Raises ValueError on any failure.
    """
    meta: FileMetadata | None = (
        db.query(FileMetadata)
        .filter(FileMetadata.file_id == file_id, FileMetadata.is_deleted == False)  # noqa: E712
        .first()
    )
    if meta is None:
        record_event(db, "decryption_attempt", file_id, "File not found or deleted")
        raise ValueError("File not found or has been deleted.")

    # 1 — password check
    if not verify_password(password, meta.password_hash):
        record_event(db, "decryption_attempt", file_id, "Invalid password")
        raise ValueError("Invalid password.")

    # 2 — read encrypted blob
    filepath = ENCRYPTED_FILES_DIR / meta.stored_filename
    if not filepath.exists():
        record_event(db, "decryption_attempt", file_id, "Encrypted file missing from disk")
        raise ValueError("Encrypted file missing from storage.")

    ciphertext = filepath.read_bytes()
    salt = bytes.fromhex(meta.salt)
    iv = bytes.fromhex(meta.iv)
    auth_tag = bytes.fromhex(meta.auth_tag)

    # 3 — derive key & decrypt
    key = derive_key(password, salt)
    try:
        decrypted = decrypt_data(key, iv, ciphertext, auth_tag)
    except Exception:
        record_event(db, "decryption_attempt", file_id, "Decryption failed (tampered?)")
        raise ValueError("Decryption failed — file may have been tampered with.")

    # 4 — integrity check
    #     PDFs and images are transformed before encryption (pikepdf / ZIP),
    #     so their decrypted bytes won't match the original upload hash.
    #     The AES-GCM auth_tag already guarantees tamper detection for those.
    if meta.file_type not in ("pdf", "png", "jpg", "jpeg"):
        if not verify_sha256(decrypted, meta.file_hash):
            record_event(db, "decryption_attempt", file_id, "SHA-256 integrity mismatch")
            raise ValueError("Integrity check failed — file may have been tampered with.")

    record_event(db, "file_download", file_id, "Decrypted and served")
    logger.info(f"Decrypted and served: {file_id}")
    return decrypted, meta
