"""
Vaultix — Audit Service (Tamper-Detection Chain)
Every important event is logged with a SHA-256 link to the previous entry,
creating an append-only, tamper-evident chain.
"""

import json
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.models.metadata_model import AuditLog
from app.security.hashing import compute_sha256


def _build_entry_payload(
    timestamp: datetime,
    event_type: str,
    file_id: str | None,
    details: str | None,
    previous_hash: str | None,
) -> str:
    """Canonical JSON representation used as input to the hash function."""
    return json.dumps(
        {
            "timestamp": timestamp.isoformat(),
            "event_type": event_type,
            "file_id": file_id,
            "details": details,
            "previous_hash": previous_hash,
        },
        sort_keys=True,
    )


def record_event(
    db: Session,
    event_type: str,
    file_id: str | None = None,
    details: str | None = None,
) -> AuditLog:
    """
    Append a new tamper-detection log entry.

    The entry_hash is computed over (timestamp, event_type, file_id,
    details, previous_hash) so that any later modification of the
    chain is detectable.
    """
    # Fetch the hash of the most recent entry (if any)
    last_entry = (
        db.query(AuditLog)
        .order_by(AuditLog.id.desc())
        .first()
    )
    previous_hash = last_entry.entry_hash if last_entry else None

    now = datetime.now(timezone.utc)
    payload = _build_entry_payload(now, event_type, file_id, details, previous_hash)
    entry_hash = compute_sha256(payload.encode("utf-8"))

    log = AuditLog(
        timestamp=now,
        event_type=event_type,
        file_id=file_id,
        details=details,
        previous_hash=previous_hash,
        entry_hash=entry_hash,
    )
    db.add(log)
    db.commit()
    db.refresh(log)
    return log


def verify_chain(db: Session) -> bool:
    """
    Walk the entire audit chain and return True if no entry has
    been tampered with.
    """
    entries = db.query(AuditLog).order_by(AuditLog.id.asc()).all()
    prev_hash: str | None = None
    for entry in entries:
        # SQLite returns timezone-naive datetimes; reattach UTC so that
        # isoformat() produces the same string used when the hash was created
        ts = entry.timestamp
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)

        expected_payload = _build_entry_payload(
            ts,
            entry.event_type,
            entry.file_id,
            entry.details,
            prev_hash,
        )
        expected_hash = compute_sha256(expected_payload.encode("utf-8"))
        if entry.entry_hash != expected_hash or entry.previous_hash != prev_hash:
            return False
        prev_hash = entry.entry_hash
    return True
