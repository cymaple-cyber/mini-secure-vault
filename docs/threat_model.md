# Threat Model

## Assets

Mini Secure Vault tries to protect:

- usernames
- passwords
- URLs
- notes stored inside the vault

The encrypted vault file may be copied or inspected by an attacker.

## Trusted Components

The project assumes:

- the `cryptography` package implements PBKDF2 and AES-GCM correctly
- the operating system random number generator is secure
- the user chooses a strong master password
- the local Python runtime is not malicious
- the terminal does not leak typed passwords

## In-Scope Threats

The first version focuses on:

- offline inspection of the vault file
- offline password guessing resistance through PBKDF2
- ciphertext modification detection through AES-GCM
- accidental plaintext storage bugs
- wrong master password handling

## Out-Of-Scope Threats

The project does not defend against:

- malware running as the same user
- keyloggers
- memory scraping
- malicious shell history configuration
- screen recording
- compromised dependencies
- weak master passwords
- social engineering
- phishing pages
- cloud backup exposure after the vault is unlocked elsewhere

## Security Properties To Test

The automated tests check that:

- correct passwords decrypt the vault
- wrong passwords fail
- modified ciphertext fails
- each encryption uses fresh randomness
- vault operations do not store plaintext entries in the file
- master-password rotation makes the old password fail and the new password work

These tests do not prove production security, but they make the main security assumptions concrete and repeatable.
