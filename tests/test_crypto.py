import base64

import pytest

from mini_secure_vault.crypto import decrypt_payload, encrypt_payload
from mini_secure_vault.errors import VaultAuthenticationError, VaultFormatError


def test_encrypt_decrypt_round_trip():
    plaintext = b'{"version": 1, "entries": {}}'

    envelope = encrypt_payload("correct horse battery staple", plaintext)

    assert envelope["version"] == 1
    assert envelope["kdf"] == "pbkdf2-sha256"
    assert envelope["cipher"] == "aes-256-gcm"
    assert decrypt_payload("correct horse battery staple", envelope) == plaintext


def test_wrong_password_cannot_decrypt_payload():
    envelope = encrypt_payload("right-password", b"secret vault payload")

    with pytest.raises(VaultAuthenticationError):
        decrypt_payload("wrong-password", envelope)


def test_tampered_ciphertext_is_rejected():
    envelope = encrypt_payload("master-password", b"secret vault payload")
    ciphertext = bytearray(base64.b64decode(envelope["ciphertext"]))
    ciphertext[0] ^= 1
    envelope["ciphertext"] = base64.b64encode(bytes(ciphertext)).decode("ascii")

    with pytest.raises(VaultAuthenticationError):
        decrypt_payload("master-password", envelope)


def test_encrypting_same_plaintext_twice_uses_different_randomness():
    first = encrypt_payload("master-password", b"same plaintext")
    second = encrypt_payload("master-password", b"same plaintext")

    assert first["salt"] != second["salt"]
    assert first["nonce"] != second["nonce"]
    assert first["ciphertext"] != second["ciphertext"]


def test_invalid_payload_shape_is_rejected():
    with pytest.raises(VaultFormatError):
        decrypt_payload("master-password", {"version": 1})
