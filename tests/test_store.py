import base64
import json

import pytest

from mini_secure_vault.errors import (
    EntryAlreadyExistsError,
    EntryNotFoundError,
    VaultAlreadyInitializedError,
    VaultAuthenticationError,
    VaultNotInitializedError,
)
from mini_secure_vault.store import VaultStore


def test_init_creates_encrypted_empty_vault(tmp_path):
    path = tmp_path / "vault.json"
    store = VaultStore(path)

    store.init("master-password")

    raw = path.read_text(encoding="utf-8")
    assert "entries" not in raw
    assert store.load("master-password").entries == {}


def test_init_rejects_existing_vault(tmp_path):
    store = VaultStore(tmp_path / "vault.json")
    store.init("master-password")

    with pytest.raises(VaultAlreadyInitializedError):
        store.init("master-password")


def test_load_missing_vault_raises_clear_error(tmp_path):
    store = VaultStore(tmp_path / "missing.json")

    with pytest.raises(VaultNotInitializedError):
        store.load("master-password")


def test_add_get_list_and_delete_entry(tmp_path):
    store = VaultStore(tmp_path / "vault.json")
    store.init("master-password")

    store.add_entry(
        "master-password",
        name="github",
        username="alice",
        password="github-password",
        url="https://github.com",
        notes="personal account",
    )
    store.add_entry(
        "master-password",
        name="email",
        username="alice@example.com",
        password="mail-secret",
    )

    github = store.get_entry("master-password", "github")
    assert github.username == "alice"
    assert github.password == "github-password"
    assert github.url == "https://github.com"
    assert github.notes == "personal account"
    assert [entry.name for entry in store.list_entries("master-password")] == [
        "email",
        "github",
    ]

    store.delete_entry("master-password", "github")

    with pytest.raises(EntryNotFoundError):
        store.get_entry("master-password", "github")


def test_add_rejects_duplicate_entry_without_overwrite(tmp_path):
    store = VaultStore(tmp_path / "vault.json")
    store.init("master-password")
    store.add_entry("master-password", "github", "alice", "first-secret")

    with pytest.raises(EntryAlreadyExistsError):
        store.add_entry("master-password", "github", "alice", "second-secret")


def test_add_can_overwrite_existing_entry(tmp_path):
    store = VaultStore(tmp_path / "vault.json")
    store.init("master-password")
    store.add_entry("master-password", "github", "alice", "first-secret")

    store.add_entry(
        "master-password",
        "github",
        "alice",
        "second-secret",
        overwrite=True,
    )

    assert store.get_entry("master-password", "github").password == "second-secret"


def test_wrong_master_password_cannot_load_vault(tmp_path):
    store = VaultStore(tmp_path / "vault.json")
    store.init("right-password")

    with pytest.raises(VaultAuthenticationError):
        store.load("wrong-password")


def test_tampered_vault_file_cannot_be_loaded(tmp_path):
    path = tmp_path / "vault.json"
    store = VaultStore(path)
    store.init("master-password")
    envelope = json.loads(path.read_text(encoding="utf-8"))
    ciphertext = bytearray(base64.b64decode(envelope["ciphertext"]))
    ciphertext[-1] ^= 1
    envelope["ciphertext"] = base64.b64encode(bytes(ciphertext)).decode("ascii")
    path.write_text(json.dumps(envelope), encoding="utf-8")

    with pytest.raises(VaultAuthenticationError):
        store.load("master-password")


def test_change_master_password_rotates_encryption_key(tmp_path):
    store = VaultStore(tmp_path / "vault.json")
    store.init("old-password")
    store.add_entry("old-password", "github", "alice", "github-password")

    store.change_master_password("old-password", "new-password")

    with pytest.raises(VaultAuthenticationError):
        store.load("old-password")
    assert store.get_entry("new-password", "github").password == "github-password"
