"""
Password-based encryption/decryption for data that will be hidden by the
steganography modules.

Uses PBKDF2-HMAC-SHA256 to turn a password into a key, then Fernet
(AES-128-CBC + HMAC) for authenticated encryption. The random salt used
for key derivation is stored alongside the ciphertext so decryption only
needs the password, not a separately-saved key.
"""

import os
import base64

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.fernet import Fernet, InvalidToken

SALT_SIZE = 16
KDF_ITERATIONS = 200_000


def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=KDF_ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))


def encrypt(data: bytes, password: str) -> bytes:
    """Return salt(16 bytes) + Fernet token."""
    salt = os.urandom(SALT_SIZE)
    key = derive_key(password, salt)
    token = Fernet(key).encrypt(data)
    return salt + token


def decrypt(blob: bytes, password: str) -> bytes:
    """Reverse of encrypt(). Raises ValueError on wrong password/corruption."""
    if len(blob) < SALT_SIZE:
        raise ValueError("Encrypted blob is too short to contain a salt.")
    salt, token = blob[:SALT_SIZE], blob[SALT_SIZE:]
    key = derive_key(password, salt)
    try:
        return Fernet(key).decrypt(token)
    except InvalidToken:
        raise ValueError("Decryption failed: wrong password or corrupted data.")
