"""
Vaultix — Password Hashing (Argon2)
Zero-knowledge: only the hash is stored, never the plaintext password.
"""

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

_ph = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
)


def hash_password(password: str) -> str:
    """Return an Argon2id hash of *password*."""
    return _ph.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Return True if *password* matches *password_hash*, else False."""
    try:
        return _ph.verify(password_hash, password)
    except VerifyMismatchError:
        return False
