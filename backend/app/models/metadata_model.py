"""
Vaultix — SQLAlchemy Models
FileMetadata stores every field needed for zero-knowledge encryption lifecycle.
DownloadToken stores one-time, expiring download tokens.
AuditLog stores chained tamper-detection entries.
"""

import uuid
from datetime import datetime, timezone

from sqlalchemy import Column, String, Integer, DateTime, Boolean, Text
from app.database import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class FileMetadata(Base):
    __tablename__ = "file_metadata"

    file_id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    original_filename = Column(String, nullable=False)
    file_type = Column(String, nullable=False)
    stored_filename = Column(String, nullable=False)  # UUID-based name on disk
    password_hash = Column(String, nullable=False)
    salt = Column(String, nullable=False)             # hex-encoded
    iv = Column(String, nullable=False)               # hex-encoded
    auth_tag = Column(String, nullable=False)          # hex-encoded
    file_hash = Column(String, nullable=False)         # SHA-256 of original
    file_size = Column(Integer, nullable=False)
    upload_timestamp = Column(DateTime, default=_utcnow)
    deletion_timestamp = Column(DateTime, nullable=True)
    is_deleted = Column(Boolean, default=False)


class DownloadToken(Base):
    __tablename__ = "download_tokens"

    token = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    file_id = Column(String, nullable=False)
    aes_key = Column(String, nullable=True)  # hex-encoded AES key for decryption
    created_at = Column(DateTime, default=_utcnow)
    expires_at = Column(DateTime, nullable=False)
    is_used = Column(Boolean, default=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=_utcnow)
    event_type = Column(String, nullable=False)
    file_id = Column(String, nullable=True)
    details = Column(Text, nullable=True)
    previous_hash = Column(String, nullable=True)   # hash of previous entry
    entry_hash = Column(String, nullable=False)      # hash of this entry
