"""Encrypted vault file storage."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mini_secure_vault.crypto import decrypt_payload, encrypt_payload
from mini_secure_vault.errors import (
    EntryAlreadyExistsError,
    EntryNotFoundError,
    VaultAlreadyInitializedError,
    VaultFormatError,
    VaultNotInitializedError,
)
from mini_secure_vault.models import VaultData, VaultEntry, utc_now


class VaultStore:
    """Load, save, and update one encrypted vault file."""

    def __init__(self, path: str | Path):
        self.path = Path(path)

    def init(self, master_password: str) -> None:
        if self.path.exists():
            raise VaultAlreadyInitializedError(f"Vault already exists: {self.path}")
        self._save(master_password, VaultData())

    def load(self, master_password: str) -> VaultData:
        if not self.path.exists():
            raise VaultNotInitializedError(f"Vault does not exist: {self.path}")

        try:
            envelope = json.loads(self.path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise VaultFormatError("Vault file is not valid JSON.") from exc

        plaintext = decrypt_payload(master_password, envelope)
        try:
            payload = json.loads(plaintext.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise VaultFormatError("Decrypted vault payload is invalid.") from exc
        return VaultData.from_dict(payload)

    def add_entry(
        self,
        master_password: str,
        name: str,
        username: str,
        password: str,
        url: str = "",
        notes: str = "",
        *,
        overwrite: bool = False,
    ) -> VaultEntry:
        data = self.load(master_password)
        if name in data.entries and not overwrite:
            raise EntryAlreadyExistsError(f"Entry already exists: {name}")

        now = utc_now()
        created_at = data.entries[name].created_at if name in data.entries else now
        entry = VaultEntry(
            name=name,
            username=username,
            password=password,
            url=url,
            notes=notes,
            created_at=created_at,
            updated_at=now,
        )
        data.entries[name] = entry
        self._save(master_password, data)
        return entry

    def get_entry(self, master_password: str, name: str) -> VaultEntry:
        data = self.load(master_password)
        try:
            return data.entries[name]
        except KeyError as exc:
            raise EntryNotFoundError(f"Entry not found: {name}") from exc

    def list_entries(self, master_password: str) -> list[VaultEntry]:
        data = self.load(master_password)
        return [data.entries[name] for name in sorted(data.entries)]

    def delete_entry(self, master_password: str, name: str) -> None:
        data = self.load(master_password)
        if name not in data.entries:
            raise EntryNotFoundError(f"Entry not found: {name}")
        del data.entries[name]
        self._save(master_password, data)

    def change_master_password(self, old_password: str, new_password: str) -> None:
        data = self.load(old_password)
        self._save(new_password, data)

    def _save(self, master_password: str, data: VaultData) -> None:
        plaintext = json.dumps(
            data.to_dict(),
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        envelope = encrypt_payload(master_password, plaintext)
        self._write_json(envelope)

    def _write_json(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        encoded = json.dumps(data, sort_keys=True, indent=2)
        temporary_path = self.path.with_name(f"{self.path.name}.tmp")
        temporary_path.write_text(f"{encoded}\n", encoding="utf-8")
        temporary_path.replace(self.path)
