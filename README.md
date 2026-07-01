# Mini Secure Vault

Mini Secure Vault is a local encrypted command-line password vault. It stores entries in an AES-GCM encrypted file protected by a master password.

This is not a production password manager.

## Features

- Initialize a local encrypted vault file.
- Add, read, list, delete, and overwrite entries.
- Change the master password by re-encrypting the vault.
- Derive a 256-bit key from the master password with PBKDF2-HMAC-SHA256.
- Encrypt the full vault payload with AES-GCM.
- Reject wrong passwords and modified ciphertext.
- Test crypto, storage, and CLI behavior.

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

## Usage

Create a vault:

```bash
vault --vault demo.vault.json init
```

Add an entry:

```bash
vault --vault demo.vault.json add github \
  --username alice \
  --password example-password \
  --url https://github.com \
  --notes "personal account"
```

List entries:

```bash
vault --vault demo.vault.json list
```

Read an entry:

```bash
vault --vault demo.vault.json get github
```

Delete an entry:

```bash
vault --vault demo.vault.json delete github
```

Change the master password:

```bash
vault --vault demo.vault.json change-master-password
```

## Project Layout

```text
src/mini_secure_vault/
  cli.py       # argparse commands and user prompts
  crypto.py    # PBKDF2-HMAC-SHA256 and AES-GCM helpers
  errors.py    # typed project exceptions
  models.py    # serializable vault data structures
  store.py     # encrypted file persistence and entry operations
tests/
  test_cli.py
  test_crypto.py
  test_store.py
docs/
  security_notes.md
  threat_model.md
```

## Test

```bash
pytest -q
python3 -m compileall src
```

## Security Boundary

Mini Secure Vault does not protect against malware, keyloggers, compromised terminals, shell history leaks, unsafe backups, or an attacker who can observe the master password. See [docs/security_notes.md](docs/security_notes.md) and [docs/threat_model.md](docs/threat_model.md).
