"""
Vaultix — Key Derivation (PBKDF2-HMAC-SHA256)
Derives a 32-byte AES key from the user's password + a random salt.
"""

import os
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from app.config import PBKDF2_ITERATIONS, AES_KEY_LENGTH


def generate_salt() -> bytes:
    """Return a cryptographically-random 16-byte salt."""
    return os.urandom(16)


def derive_key(password: str, salt: bytes) -> bytes:
    """
    Derive a 32-byte AES-256 key from *password* and *salt*
    using PBKDF2-HMAC-SHA256 with 200 000 iterations.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=AES_KEY_LENGTH,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))
