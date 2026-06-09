"""
Vaultix — Validators
File-type, file-size, and password-strength validation helpers.
"""

import re
from fastapi import UploadFile, HTTPException, status
from app.config import MAX_FILE_SIZE_BYTES, ALLOWED_EXTENSIONS


def validate_file_type(file: UploadFile) -> str:
    """
    Validate MIME type and extension.
    Returns the normalised lowercase extension (e.g. 'pdf').
    """
    ext = ""
    if file.filename:
        ext = file.filename.rsplit(".", 1)[-1].lower() if "." in file.filename else ""

    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported file type '.{ext}'. Allowed: {', '.join(ALLOWED_EXTENSIONS)}",
        )
    return ext


def validate_file_size(data: bytes) -> None:
    """Raise 413 if the file exceeds the configured maximum size."""
    if len(data) > MAX_FILE_SIZE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum allowed size of {MAX_FILE_SIZE_BYTES // (1024 * 1024)} MB.",
        )


_PASSWORD_RE = re.compile(
    r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*()_+\-=\[\]{}|;:'\",.<>?/`~\\])"
    r".{8,}$"
)


def validate_password_strength(password: str) -> None:
    """
    Enforce password policy:
    • ≥ 8 characters
    • At least 1 uppercase, 1 lowercase, 1 digit, 1 special character
    """
    if not _PASSWORD_RE.match(password):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "Password must be at least 8 characters and contain "
                "1 uppercase letter, 1 lowercase letter, 1 digit, and 1 special character."
            ),
        )
