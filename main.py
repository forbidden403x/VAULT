"""Vault command-line interface.

A single container file holds several independent, password-protected
Values. Each password opens a different Value.

    python main.py create  vault.vlt PASSWORD source_folder
    python main.py unlock  vault.vlt PASSWORD destination_folder
    python main.py add     vault.vlt PASSWORD source_folder
    python main.py change  vault.vlt OLD_PASSWORD NEW_PASSWORD
    python main.py remove  vault.vlt PASSWORD
    python main.py info    vault.vlt

``source_folder`` may also be a single file, in which case its raw bytes
are stored. ``unlock`` detects the folder format automatically and writes
either a directory tree or a single file.

Pass ``-`` as any password argument to be prompted without echoing. Note
that a password passed directly on the command line can be visible in the
process list and shell history; prefer the prompt for real vaults.

Implementation: fileops (folder <-> bytes), crypto (KDF + AEAD),
container (slots). See container_plan.md for the format.
"""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

import crypto
import fileops
from container import KdfParams, Vault

KDF_NAMES = {"argon2": crypto.KDF_ARGON2ID, "scrypt": crypto.KDF_SCRYPT, "pbkdf2": crypto.KDF_PBKDF2}


def _password(value: str) -> str:
    return getpass.getpass("Password: ") if value == "-" else value


def _load_value(source: Path, vault_path: Path) -> bytes:
    """Read a file or pack a folder into the plaintext Value."""
    exclude = []
    if source.is_dir():
        try:
            rel = vault_path.resolve().relative_to(source.resolve())
        except ValueError:
            pass
        else:
            exclude.append(rel.as_posix())
    return fileops.load_source(source, exclude=exclude)


def _write_value(value: bytes, destination: Path) -> None:
    """Unpack a folder Value or write a raw-file Value."""
    print(fileops.restore_value(value, destination))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vault", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("create", help="create a new vault with one password")
    p.add_argument("vault", type=Path)
    p.add_argument("password")
    p.add_argument("source", type=Path, help="folder or file to protect")
    p.add_argument("--pad-block", type=int, default=4096)
    p.add_argument("--kdf", choices=KDF_NAMES, default="argon2")

    p = sub.add_parser("add", help="add another independent password/Value")
    p.add_argument("vault", type=Path)
    p.add_argument("password")
    p.add_argument("source", type=Path)

    p = sub.add_parser("unlock", help="open the Value for a password")
    p.add_argument("vault", type=Path)
    p.add_argument("password")
    p.add_argument("destination", type=Path)

    p = sub.add_parser("change", help="change the password for one slot")
    p.add_argument("vault", type=Path)
    p.add_argument("old_password")
    p.add_argument("new_password")

    p = sub.add_parser("remove", help="delete the slot for a password")
    p.add_argument("vault", type=Path)
    p.add_argument("password")

    p = sub.add_parser("info", help="show container metadata")
    p.add_argument("vault", type=Path)

    sub.add_parser("gui", help="launch the graphical interface")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "gui":
            from gui import run

            run()
            return 0

        if args.command == "create":
            password = _password(args.password)
            value = _load_value(args.source, args.vault)
            Vault.create(
                args.vault,
                password,
                value,
                pad_block=args.pad_block,
                kdf_id=KDF_NAMES[args.kdf],
            )
            print(f"Created {args.vault} (1 slot)")

        elif args.command == "add":
            vault = Vault.load(args.vault)
            value = _load_value(args.source, args.vault)
            vault.add(_password(args.password), value)
            vault.save()
            print(f"Added slot ({vault.slot_count} total)")

        elif args.command == "unlock":
            vault = Vault.load(args.vault)
            value = vault.unlock(_password(args.password))
            if value is None:
                print("No slot opens with that password.", file=sys.stderr)
                return 1
            _write_value(value, args.destination)

        elif args.command == "change":
            vault = Vault.load(args.vault)
            vault.change(_password(args.old_password), _password(args.new_password))
            vault.save()
            print("Password changed")

        elif args.command == "remove":
            vault = Vault.load(args.vault)
            vault.remove(_password(args.password))
            vault.save()
            print(f"Slot removed ({vault.slot_count} remaining)")

        elif args.command == "info":
            vault = Vault.load(args.vault)
            size = args.vault.stat().st_size
            print(f"path:       {args.vault}")
            print(f"size:       {size} bytes")
            print(f"slots:      {vault.slot_count}")
            print(f"pad block:  {vault.pad_block} bytes")
            print(f"kdf id:     {vault.params.kdf_id}")
            print(f"kdf params: mem={vault.params.mem} time={vault.params.time} lanes={vault.params.parallel}")
    except (ValueError, fileops.VaultFormatError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
