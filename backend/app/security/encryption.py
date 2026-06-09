"""
Vaultix — AES-256-GCM Encryption / Decryption
Authenticated encryption ensuring confidentiality + integrity.
"""

import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from app.config import AES_IV_LENGTH


def encrypt_data(key: bytes, plaintext: bytes) -> tuple[bytes, bytes, bytes]:
    """
    Encrypt *plaintext* with AES-256-GCM.

    Returns
    -------
    (iv, ciphertext, auth_tag)
        iv         – 12-byte initialisation vector
        ciphertext – encrypted payload (without tag)
        auth_tag   – 16-byte GCM authentication tag
    """
    iv = os.urandom(AES_IV_LENGTH)
    aesgcm = AESGCM(key)
    # AESGCM.encrypt appends the 16-byte tag to the ciphertext
    ct_with_tag = aesgcm.encrypt(iv, plaintext, None)
    ciphertext = ct_with_tag[:-16]
    auth_tag = ct_with_tag[-16:]
    return iv, ciphertext, auth_tag


def decrypt_data(key: bytes, iv: bytes, ciphertext: bytes, auth_tag: bytes) -> bytes:
    """
    Decrypt *ciphertext* with AES-256-GCM.

    Raises
    ------
    cryptography.exceptions.InvalidTag
        If the auth_tag doesn't match (tampered data).
    """
    aesgcm = AESGCM(key)
    ct_with_tag = ciphertext + auth_tag
    return aesgcm.decrypt(iv, ct_with_tag, None)
