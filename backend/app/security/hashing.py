"""
Vaultix — File Integrity Hashing (SHA-256)
Creates and verifies SHA-256 digests of original file content.
"""

import hashlib


def compute_sha256(data: bytes) -> str:
    """Return the hex-encoded SHA-256 digest of *data*."""
    return hashlib.sha256(data).hexdigest()


def verify_sha256(data: bytes, expected_hash: str) -> bool:
    """Return True if the SHA-256 of *data* matches *expected_hash*."""
    return compute_sha256(data) == expected_hash
