"""Cryptographic helpers for encrypted vault payloads."""

from __future__ import annotations

import base64
import os
from collections.abc import Mapping
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from mini_secure_vault.errors import VaultAuthenticationError, VaultFormatError

FORMAT_VERSION = 1
KDF_NAME = "pbkdf2-sha256"
CIPHER_NAME = "aes-256-gcm"
KEY_LENGTH_BYTES = 32
SALT_LENGTH_BYTES = 16
NONCE_LENGTH_BYTES = 12
PBKDF2_ITERATIONS = 600_000


def encrypt_payload(master_password: str, plaintext: bytes) -> dict[str, Any]:
    """Encrypt a plaintext vault payload with a key derived from a password."""
    salt = os.urandom(SALT_LENGTH_BYTES)
    nonce = os.urandom(NONCE_LENGTH_BYTES)
    key = derive_key(master_password, salt, PBKDF2_ITERATIONS)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)

    return {
        "version": FORMAT_VERSION,
        "kdf": KDF_NAME,
        "iterations": PBKDF2_ITERATIONS,
        "salt": _b64encode(salt),
        "cipher": CIPHER_NAME,
        "nonce": _b64encode(nonce),
        "ciphertext": _b64encode(ciphertext),
    }


def decrypt_payload(master_password: str, envelope: Mapping[str, Any]) -> bytes:
    """Decrypt an encrypted payload envelope."""
    fields = _validate_envelope(envelope)
    key = derive_key(master_password, fields["salt"], fields["iterations"])

    try:
        return AESGCM(key).decrypt(fields["nonce"], fields["ciphertext"], None)
    except InvalidTag as exc:
        raise VaultAuthenticationError("Wrong password or tampered vault data.") from exc


def derive_key(master_password: str, salt: bytes, iterations: int) -> bytes:
    """Derive a 256-bit AES key from a master password."""
    if not master_password:
        raise VaultFormatError("Master password must not be empty.")
    if iterations <= 0:
        raise VaultFormatError("KDF iterations must be positive.")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_LENGTH_BYTES,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(master_password.encode("utf-8"))


def _validate_envelope(envelope: Mapping[str, Any]) -> dict[str, Any]:
    required = {
        "version",
        "kdf",
        "iterations",
        "salt",
        "cipher",
        "nonce",
        "ciphertext",
    }
    if not isinstance(envelope, Mapping) or required - envelope.keys():
        raise VaultFormatError("Encrypted payload is missing required fields.")
    if envelope["version"] != FORMAT_VERSION:
        raise VaultFormatError("Unsupported vault format version.")
    if envelope["kdf"] != KDF_NAME:
        raise VaultFormatError("Unsupported key derivation function.")
    if envelope["cipher"] != CIPHER_NAME:
        raise VaultFormatError("Unsupported cipher.")
    if not isinstance(envelope["iterations"], int):
        raise VaultFormatError("KDF iterations must be an integer.")

    salt = _b64decode(envelope["salt"], "salt")
    nonce = _b64decode(envelope["nonce"], "nonce")
    ciphertext = _b64decode(envelope["ciphertext"], "ciphertext")

    if len(salt) != SALT_LENGTH_BYTES:
        raise VaultFormatError("Invalid salt length.")
    if len(nonce) != NONCE_LENGTH_BYTES:
        raise VaultFormatError("Invalid nonce length.")
    if not ciphertext:
        raise VaultFormatError("Ciphertext must not be empty.")

    return {
        "iterations": envelope["iterations"],
        "salt": salt,
        "nonce": nonce,
        "ciphertext": ciphertext,
    }


def _b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64decode(value: Any, field_name: str) -> bytes:
    if not isinstance(value, str):
        raise VaultFormatError(f"{field_name} must be base64 text.")
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise VaultFormatError(f"{field_name} must be valid base64.") from exc
