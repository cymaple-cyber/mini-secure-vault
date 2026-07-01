# Security Notes

## Cryptographic Choices

Mini Secure Vault uses established primitives through the `cryptography` package:

- PBKDF2-HMAC-SHA256 derives an encryption key from the master password.
- Each vault encryption uses a fresh 16-byte random salt.
- PBKDF2 runs for 600,000 iterations.
- AES-GCM encrypts and authenticates the complete vault payload.
- Each encryption uses a fresh 12-byte random nonce.

The vault file stores only the metadata needed to decrypt the ciphertext: format version, KDF name, iteration count, salt, cipher name, nonce, and ciphertext. It does not store the master password or derived key.

## Why AES-GCM

AES-GCM provides authenticated encryption. Decryption fails when the password is wrong or when the ciphertext is modified. This is important because encryption without authentication can let attackers modify encrypted data in ways the program may not detect.

## Why PBKDF2

PBKDF2 slows down offline password guessing by making each password attempt more expensive. This project uses PBKDF2 because it is widely available in standard cryptographic libraries and keeps the dependency set small.

Argon2id would be a strong future upgrade because it is memory-hard, which makes large-scale password guessing more expensive.

## Important Limitations

This project is not a production password manager. It does not provide:

- secure clipboard handling
- browser autofill
- hardware-backed secret storage
- cloud sync conflict handling
- phishing-resistant workflows
- audit logging
- account recovery
- multi-device key management

It also cannot protect secrets if the local machine is compromised or if another program can read the master password as it is typed.

## Safe Development Rules

- Do not commit real vault files.
- Do not use real passwords in examples or tests.
- Do not reuse the demo master password for any real account.
- Do not replace AES-GCM with a homemade cipher.
- Do not reuse a nonce with the same encryption key.
