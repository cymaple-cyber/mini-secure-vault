"""Serializable vault data models."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from mini_secure_vault.errors import VaultFormatError

VAULT_DATA_VERSION = 1


def utc_now() -> str:
    """Return a compact UTC timestamp for vault records."""
    return datetime.now(UTC).replace(microsecond=0).isoformat()


@dataclass
class VaultEntry:
    name: str
    username: str
    password: str
    url: str = ""
    notes: str = ""
    created_at: str = field(default_factory=utc_now)
    updated_at: str = field(default_factory=utc_now)

    def to_dict(self) -> dict[str, str]:
        return {
            "name": self.name,
            "username": self.username,
            "password": self.password,
            "url": self.url,
            "notes": self.notes,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "VaultEntry":
        if not isinstance(data, dict):
            raise VaultFormatError("Vault entry must be an object.")

        required = {"name", "username", "password", "created_at", "updated_at"}
        if required - data.keys():
            raise VaultFormatError("Vault entry is missing required fields.")

        values: dict[str, str] = {}
        for field_name in (
            "name",
            "username",
            "password",
            "url",
            "notes",
            "created_at",
            "updated_at",
        ):
            value = data.get(field_name, "")
            if not isinstance(value, str):
                raise VaultFormatError(f"Vault entry field {field_name} must be text.")
            values[field_name] = value

        if not values["name"]:
            raise VaultFormatError("Vault entry name must not be empty.")
        return cls(**values)


@dataclass
class VaultData:
    entries: dict[str, VaultEntry] = field(default_factory=dict)
    version: int = VAULT_DATA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "entries": {
                name: entry.to_dict() for name, entry in sorted(self.entries.items())
            },
        }

    @classmethod
    def from_dict(cls, data: Any) -> "VaultData":
        if not isinstance(data, dict):
            raise VaultFormatError("Vault payload must be an object.")
        if data.get("version") != VAULT_DATA_VERSION:
            raise VaultFormatError("Unsupported vault payload version.")
        raw_entries = data.get("entries")
        if not isinstance(raw_entries, dict):
            raise VaultFormatError("Vault entries must be an object.")

        entries: dict[str, VaultEntry] = {}
        for name, raw_entry in raw_entries.items():
            if not isinstance(name, str) or not name:
                raise VaultFormatError("Vault entry keys must be non-empty text.")
            entry = VaultEntry.from_dict(raw_entry)
            if entry.name != name:
                raise VaultFormatError("Vault entry name does not match its key.")
            entries[name] = entry

        return cls(entries=entries)
