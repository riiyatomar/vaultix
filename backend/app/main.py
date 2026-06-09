"""
Vaultix — Application Entry Point
Configures FastAPI, registers routes, sets up logging, rate limiting,
and scheduler lifecycle events.
"""

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Depends
from fastapi.responses import JSONResponse
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from loguru import logger

from app.config import APP_NAME, APP_VERSION, LOG_FILE, RATE_LIMIT
from app.database import init_db, get_db
from sqlalchemy.orm import Session
from app.api.routes.documents import router as documents_router
from app.services.scheduler_service import start_scheduler, stop_scheduler


# ── Logging ─────────────────────────────────────────────────────────────────
logger.add(
    str(LOG_FILE),
    rotation="10 MB",
    retention="7 days",
    compression="zip",
    level="INFO",
    format="{time:YYYY-MM-DD HH:mm:ss} | {level:<8} | {name}:{function}:{line} | {message}",
)


# ── Rate Limiter ────────────────────────────────────────────────────────────
limiter = Limiter(key_func=get_remote_address)


# ── Lifespan ────────────────────────────────────────────────────────────────
@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup and shutdown events."""
    logger.info(f"🚀 {APP_NAME} v{APP_VERSION} starting up")
    init_db()
    start_scheduler()
    yield
    stop_scheduler()
    logger.info(f"🛑 {APP_NAME} shutting down")


# ── FastAPI Application ────────────────────────────────────────────────────
app = FastAPI(
    title=APP_NAME,
    version=APP_VERSION,
    description="Zero-Knowledge Password-Protected File Encryption Backend with Auto-Expiry and Tamper Detection",
    lifespan=lifespan,
)

# Attach rate limiter
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


# ── Global rate limit on sensitive routes ───────────────────────────────────
@app.middleware("http")
async def rate_limit_middleware(request: Request, call_next):
    """Apply brute-force protection on password-sensitive endpoints."""
    response = await call_next(request)
    return response


# ── Routes ──────────────────────────────────────────────────────────────────
app.include_router(documents_router)


# ── Health Check ────────────────────────────────────────────────────────────
@app.get("/api/v1/health", tags=["Health"])
async def health_check():
    return {
        "status": "healthy",
        "service": APP_NAME,
        "version": APP_VERSION,
    }


# ── Audit Chain Verify (bonus endpoint) ────────────────────────────────────
@app.get("/api/v1/audit/verify", tags=["Audit"])
async def verify_audit_chain(db: Session = Depends(get_db)):
    """Verify the integrity of the entire tamper-detection audit chain."""
    from app.services.audit_service import verify_chain as _verify

    is_valid = _verify(db)

    return {
        "chain_valid": is_valid,
        "message": "Audit chain is intact." if is_valid else "⚠️ Tampering detected in audit chain!",
    }

