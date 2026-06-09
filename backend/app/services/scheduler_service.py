"""
Vaultix — Scheduler Service (APScheduler)
Auto-deletes encrypted files and metadata after FILE_LIFETIME_MINUTES.
Also cleans up expired/used download tokens.
"""

from datetime import datetime, timedelta, timezone

from apscheduler.schedulers.background import BackgroundScheduler
from loguru import logger

from app.config import FILE_LIFETIME_MINUTES
from app.database import SessionLocal
from app.models.metadata_model import FileMetadata, DownloadToken
from app.config import ENCRYPTED_FILES_DIR
from app.services.audit_service import record_event

scheduler = BackgroundScheduler()


def _cleanup_expired_files() -> None:
    """
    Background job that runs every 60 s.
    Deletes encrypted files whose lifetime has elapsed, records
    the deletion timestamp, and logs an audit event for each.
    Also purges expired/used download tokens older than 1 hour.
    """
    db = SessionLocal()
    try:
        cutoff = datetime.now(timezone.utc) - timedelta(minutes=FILE_LIFETIME_MINUTES)
        expired = (
            db.query(FileMetadata)
            .filter(
                FileMetadata.is_deleted == False,  # noqa: E712
                FileMetadata.upload_timestamp <= cutoff,
            )
            .all()
        )
        for meta in expired:
            # Delete the physical file
            filepath = ENCRYPTED_FILES_DIR / meta.stored_filename
            if filepath.exists():
                filepath.unlink()
                logger.info(f"Auto-deleted expired file: {meta.file_id} ({meta.original_filename})")

            meta.is_deleted = True
            meta.deletion_timestamp = datetime.now(timezone.utc)

            # Record audit event for the auto-deletion
            record_event(db, "file_auto_deleted", meta.file_id, f"Auto-deleted {meta.original_filename}")

        # ── Clean up old download tokens ────────────────────────────────
        token_cutoff = datetime.now(timezone.utc) - timedelta(hours=1)
        stale_tokens = (
            db.query(DownloadToken)
            .filter(
                (DownloadToken.is_used == True) | (DownloadToken.expires_at <= token_cutoff)  # noqa: E712
            )
            .all()
        )
        if stale_tokens:
            for tk in stale_tokens:
                # Clear the stored AES key before deleting the row
                tk.aes_key = None
            db.flush()
            for tk in stale_tokens:
                db.delete(tk)
            logger.info(f"Cleaned up {len(stale_tokens)} expired/used download token(s)")

        db.commit()
    except Exception as exc:
        logger.error(f"Cleanup job error: {exc}")
        db.rollback()
    finally:
        db.close()


def start_scheduler() -> None:
    """Start the background scheduler with a 60-second interval job."""
    scheduler.add_job(_cleanup_expired_files, "interval", seconds=60, id="cleanup_expired")
    scheduler.start()
    logger.info("APScheduler started — expired-file cleanup every 60 s")


def stop_scheduler() -> None:
    """Gracefully shut down the scheduler."""
    scheduler.shutdown(wait=False)
    logger.info("APScheduler shut down")

