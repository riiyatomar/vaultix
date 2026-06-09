"""
Vaultix — Token Service
One-time, time-limited download tokens.
"""

import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.models.metadata_model import DownloadToken
from app.config import DOWNLOAD_TOKEN_EXPIRY_MINUTES


def create_download_token(db: Session, file_id: str, aes_key_hex: str | None = None) -> DownloadToken:
    """Generate a one-time download token that expires in N minutes."""
    token = DownloadToken(
        token=str(uuid.uuid4()),
        file_id=file_id,
        aes_key=aes_key_hex,
        created_at=datetime.now(timezone.utc),
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=DOWNLOAD_TOKEN_EXPIRY_MINUTES),
        is_used=False,
    )
    db.add(token)
    db.commit()
    db.refresh(token)
    return token


def validate_and_consume_token(db: Session, token_str: str) -> DownloadToken | None:
    """
    Look up the token. Return it (and mark used) if valid.
    Return None if missing, expired, or already used.
    """
    token = db.query(DownloadToken).filter(DownloadToken.token == token_str).first()
    if token is None:
        return None
    if token.is_used:
        return None

    # SQLite returns timezone-naive datetimes; attach UTC if missing
    expires = token.expires_at
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)

    if expires < datetime.now(timezone.utc):
        return None

    token.is_used = True
    db.commit()
    db.refresh(token)
    return token
