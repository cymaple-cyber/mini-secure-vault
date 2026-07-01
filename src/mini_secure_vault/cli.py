"""Command-line interface for Mini Secure Vault."""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import TextIO

from mini_secure_vault.errors import VaultError
from mini_secure_vault.store import VaultStore

PasswordFunc = Callable[[str], str]
InputFunc = Callable[[str], str]


def main(
    argv: Sequence[str] | None = None,
    *,
    password_func: PasswordFunc = getpass.getpass,
    input_func: InputFunc = input,
    stdout: TextIO = sys.stdout,
    stderr: TextIO = sys.stderr,
) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code)

    store = VaultStore(args.vault)

    try:
        if args.command == "init":
            return _cmd_init(store, password_func, stdout, stderr)
        if args.command == "add":
            return _cmd_add(store, args, password_func, input_func, stdout)
        if args.command == "get":
            return _cmd_get(store, args, password_func, stdout)
        if args.command == "list":
            return _cmd_list(store, password_func, stdout)
        if args.command == "delete":
            return _cmd_delete(store, args, password_func, stdout)
        if args.command == "change-master-password":
            return _cmd_change_master_password(store, password_func, stdout, stderr)
    except VaultError as exc:
        stderr.write(f"Error: {exc}\n")
        return 1

    stderr.write("Error: unknown command.\n")
    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vault",
        description="Local encrypted CLI password vault.",
    )
    parser.add_argument(
        "--vault",
        type=Path,
        default=_default_vault_path(),
        help="Path to the encrypted vault file.",
    )

    subcommands = parser.add_subparsers(dest="command", required=True)
    subcommands.add_parser("init", help="Create a new encrypted vault.")

    add_parser = subcommands.add_parser("add", help="Add an entry.")
    add_parser.add_argument("name")
    add_parser.add_argument("--username")
    add_parser.add_argument("--password")
    add_parser.add_argument("--url")
    add_parser.add_argument("--notes")
    add_parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Replace an existing entry with the same name.",
    )

    get_parser = subcommands.add_parser("get", help="Show one entry.")
    get_parser.add_argument("name")

    subcommands.add_parser("list", help="List entry names.")

    delete_parser = subcommands.add_parser("delete", help="Delete one entry.")
    delete_parser.add_argument("name")

    subcommands.add_parser(
        "change-master-password",
        help="Re-encrypt the vault with a new master password.",
    )
    return parser


def _cmd_init(
    store: VaultStore,
    password_func: PasswordFunc,
    stdout: TextIO,
    stderr: TextIO,
) -> int:
    password = password_func("New master password: ")
    confirmation = password_func("Confirm master password: ")
    if password != confirmation:
        stderr.write("Error: Master passwords do not match.\n")
        return 1
    store.init(password)
    stdout.write(f"Initialized vault: {store.path}\n")
    return 0


def _cmd_add(
    store: VaultStore,
    args: argparse.Namespace,
    password_func: PasswordFunc,
    input_func: InputFunc,
    stdout: TextIO,
) -> int:
    master_password = password_func("Master password: ")
    prompt_optional_fields = (
        args.username is None
        and args.password is None
        and args.url is None
        and args.notes is None
    )
    username = args.username if args.username is not None else input_func("Username: ")
    entry_password = (
        args.password
        if args.password is not None
        else password_func("Entry password: ")
    )
    url = (
        args.url
        if args.url is not None
        else input_func("URL (optional): ") if prompt_optional_fields else ""
    )
    notes = (
        args.notes
        if args.notes is not None
        else input_func("Notes (optional): ") if prompt_optional_fields else ""
    )

    entry = store.add_entry(
        master_password,
        args.name,
        username,
        entry_password,
        url=url,
        notes=notes,
        overwrite=args.overwrite,
    )
    stdout.write(f"Saved entry: {entry.name}\n")
    return 0


def _cmd_get(
    store: VaultStore,
    args: argparse.Namespace,
    password_func: PasswordFunc,
    stdout: TextIO,
) -> int:
    master_password = password_func("Master password: ")
    entry = store.get_entry(master_password, args.name)
    stdout.write(f"Name: {entry.name}\n")
    stdout.write(f"Username: {entry.username}\n")
    stdout.write(f"Password: {entry.password}\n")
    if entry.url:
        stdout.write(f"URL: {entry.url}\n")
    if entry.notes:
        stdout.write(f"Notes: {entry.notes}\n")
    return 0


def _cmd_list(
    store: VaultStore,
    password_func: PasswordFunc,
    stdout: TextIO,
) -> int:
    master_password = password_func("Master password: ")
    entries = store.list_entries(master_password)
    if not entries:
        stdout.write("No entries.\n")
        return 0
    for entry in entries:
        stdout.write(f"{entry.name}\t{entry.username}\t{entry.url}\n")
    return 0


def _cmd_delete(
    store: VaultStore,
    args: argparse.Namespace,
    password_func: PasswordFunc,
    stdout: TextIO,
) -> int:
    master_password = password_func("Master password: ")
    store.delete_entry(master_password, args.name)
    stdout.write(f"Deleted entry: {args.name}\n")
    return 0


def _cmd_change_master_password(
    store: VaultStore,
    password_func: PasswordFunc,
    stdout: TextIO,
    stderr: TextIO,
) -> int:
    old_password = password_func("Current master password: ")
    new_password = password_func("New master password: ")
    confirmation = password_func("Confirm new master password: ")
    if new_password != confirmation:
        stderr.write("Error: Master passwords do not match.\n")
        return 1
    store.change_master_password(old_password, new_password)
    stdout.write("Master password changed.\n")
    return 0


def _default_vault_path() -> Path:
    configured = os.environ.get("MINI_SECURE_VAULT_PATH")
    if configured:
        return Path(configured).expanduser()
    return Path("~/.mini-secure-vault.json").expanduser()


if __name__ == "__main__":
    raise SystemExit(main())
