"""Filesystem layer for Vault.

This module knows nothing about cryptography. Its only job is to convert
between two representations:

    folder on disk  <-- pack_folder / unpack_folder -->  a single ``bytes`` blob

That blob is what the (not-yet-written) crypto layer will treat as a
"Value" and encrypt under a password-derived key. Keeping this layer
separate means the storage format stays stable while the encryption
scheme can change later.

Wire format (v1), all integers big-endian::

    b"VFLD"           4 bytes  magic
    version           4 bytes  uint32
    entry_count       4 bytes  uint32
    per entry:
        kind          1 byte   0 = directory, 1 = file
        path_len      4 bytes  uint32
        path          N bytes  UTF-8, relative to the root, POSIX separators
        data_len      4 bytes  uint32
        data          N bytes  file contents (empty for directories)
"""

from __future__ import annotations

import os
import struct
from pathlib import Path, PurePosixPath
from typing import Iterable, Iterator

__all__ = [
    "MAGIC",
    "FORMAT_VERSION",
    "VaultFormatError",
    "iter_entries",
    "pack_folder",
    "unpack_folder",
    "read_vault",
    "write_vault",
    "load_source",
    "restore_value",
    "random_bytes",
]

MAGIC = b"VFLD"
FORMAT_VERSION = 1

_HEADER = struct.Struct(">4sII")  # magic, version, entry count
_ENTRY_HEAD = struct.Struct(">BII")  # kind, path length, data length

_DIR = 0
_FILE = 1


class VaultFormatError(ValueError):
    """Raised when a blob is not a valid Vault folder image."""


def _to_posix(relative: Path) -> str:
    """Return a stable, platform-independent relative path string."""
    return PurePosixPath(*relative.parts).as_posix()


def iter_entries(folder: str | os.PathLike[str], *, exclude: Iterable[str] = ()) -> Iterator[tuple[str, int, bytes]]:
    """Walk *folder* and yield ``(relative_path, kind, data)`` tuples.

    ``kind`` is :data:`_DIR` for directories and :data:`_FILE` for regular
    files. Directories are emitted before their children and everything is
    sorted, so packing the same tree twice gives identical output.

    Symlinks are skipped on purpose: following them could read data from
    outside the folder and silently bake it into the vault.

    Args:
        folder: Directory to walk.
        exclude: Paths relative to *folder* to leave out (e.g. the vault
            file itself, if you keep it inside the folder you are packing).
    """
    root = Path(folder)
    if not root.is_dir():
        raise NotADirectoryError(f"Not a directory: {root}")

    excluded = {PurePosixPath(item).as_posix().strip("/") for item in exclude}

    for current, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if not (Path(current) / d).is_symlink())
        filenames.sort()

        current_rel = Path(current).relative_to(root)
        for name in list(dirnames) + list(filenames):
            rel = current_rel / name
            posix = _to_posix(rel)
            if posix in excluded or any(posix == e or posix.startswith(e + "/") for e in excluded):
                continue

            full = Path(current) / name
            if full.is_symlink():
                continue
            if full.is_dir():
                yield posix, _DIR, b""
            elif full.is_file():
                yield posix, _FILE, full.read_bytes()


def pack_folder(folder: str | os.PathLike[str], *, exclude: Iterable[str] = ()) -> bytes:
    """Serialize a directory tree into one deterministic byte blob.

    The returned bytes are the plaintext "Value" a crypto layer would
    encrypt. See the module docstring for the exact format.
    """
    entries = list(iter_entries(folder, exclude=exclude))
    if len(entries) > 0xFFFFFFFF:
        raise ValueError("Too many entries to pack")

    out = bytearray()
    out.extend(_HEADER.pack(MAGIC, FORMAT_VERSION, len(entries)))

    for path, kind, data in entries:
        path_bytes = path.encode("utf-8")
        if len(path_bytes) > 0xFFFFFFFF or len(data) > 0xFFFFFFFF:
            raise ValueError(f"Entry too large to pack: {path}")
        out.extend(_ENTRY_HEAD.pack(kind, len(path_bytes), len(data)))
        out.extend(path_bytes)
        out.extend(data)

    return bytes(out)


def _safe_target(destination: Path, posix_path: str) -> Path:
    """Resolve *posix_path* under *destination*, rejecting traversal tricks."""
    pure = PurePosixPath(posix_path)
    if pure.is_absolute() or pure.drive or ".." in pure.parts:
        raise VaultFormatError(f"Unsafe path in vault image: {posix_path!r}")

    target = destination.joinpath(*pure.parts)
    if os.path.commonpath([str(destination.resolve()), str(target.resolve())]) != str(destination.resolve()):
        raise VaultFormatError(f"Path escapes destination: {posix_path!r}")
    return target


def unpack_folder(blob: bytes, destination: str | os.PathLike[str], *, overwrite: bool = False) -> list[Path]:
    """Rebuild a directory tree from a blob created by :func:`pack_folder`.

    Args:
        blob: Packed folder image.
        destination: Directory to recreate the tree inside (created if needed).
        overwrite: Allow replacing files that already exist.

    Returns:
        The list of paths that were written, in archive order.

    Raises:
        VaultFormatError: If the blob is malformed, truncated, has an
            unsupported version, or contains an unsafe path.
        FileExistsError: If a target already exists and *overwrite* is False.
    """
    if len(blob) < _HEADER.size:
        raise VaultFormatError("Blob is too short to contain a header")

    magic, version, count = _HEADER.unpack_from(blob)
    if magic != MAGIC:
        raise VaultFormatError(f"Bad magic: {magic!r}")
    if version != FORMAT_VERSION:
        raise VaultFormatError(f"Unsupported format version: {version}")

    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    dest_resolved = destination.resolve()

    written: list[Path] = []
    offset = _HEADER.size
    for _ in range(count):
        if offset + _ENTRY_HEAD.size > len(blob):
            raise VaultFormatError("Truncated entry header")
        kind, path_len, data_len = _ENTRY_HEAD.unpack_from(blob, offset)
        offset += _ENTRY_HEAD.size

        if offset + path_len + data_len > len(blob):
            raise VaultFormatError("Truncated entry body")
        try:
            posix = blob[offset : offset + path_len].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise VaultFormatError("Invalid UTF-8 in entry path") from exc
        offset += path_len
        data = blob[offset : offset + data_len]
        offset += data_len

        if not posix or kind not in (_DIR, _FILE):
            raise VaultFormatError(f"Invalid entry: kind={kind}, path={posix!r}")

        target = _safe_target(destination, posix)
        if kind == _DIR:
            if data_len:
                raise VaultFormatError(f"Directory entry carries data: {posix!r}")
            target.mkdir(parents=True, exist_ok=True)
        else:
            if target.exists() and not overwrite:
                raise FileExistsError(f"Refusing to overwrite: {target}")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        written.append(target)

    if offset != len(blob):
        raise VaultFormatError("Trailing bytes after final entry")

    return written


def read_vault(path: str | os.PathLike[str]) -> bytes:
    """Read the raw vault container from disk."""
    return Path(path).read_bytes()


def write_vault(path: str | os.PathLike[str], data: bytes, *, atomic: bool = True) -> None:
    """Write *data* as the vault container.

    With *atomic* enabled (the default) the bytes go to a temporary file in
    the same directory, are flushed to disk, and then replace the target.
    That prevents a crash or interruption from leaving a half-written vault.
    """
    target = Path(path)
    if not atomic:
        target.write_bytes(data)
        return

    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(target.name + ".tmp")
    with tmp.open("wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, target)


def load_source(source: str | os.PathLike[str], *, exclude: Iterable[str] = ()) -> bytes:
    """Return a plaintext Value from a file (raw bytes) or a folder (packed)."""
    path = Path(source)
    if path.is_dir():
        return pack_folder(path, exclude=exclude)
    if path.is_file():
        return path.read_bytes()
    raise FileNotFoundError(f"Source does not exist: {path}")


def restore_value(value: bytes, destination: str | os.PathLike[str], *, overwrite: bool = False) -> str:
    """Write a Value back out. Returns a short description of what was done.

    Folder images created by :func:`pack_folder` are unpacked into a
    directory; any other bytes are written to *destination* as a file.
    """
    if value.startswith(MAGIC):
        paths = unpack_folder(value, destination, overwrite=overwrite)
        return f"Restored {len(paths)} entries -> {destination}"
    write_vault(destination, value)
    return f"Restored file -> {destination}"


def random_bytes(count: int) -> bytes:
    """Return cryptographically strong random bytes (for salts/nonces)."""
    if count < 0:
        raise ValueError("count must be non-negative")
    return os.urandom(count)


if __name__ == "__main__":  # tiny smoke test
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "src"
        (src / "nested").mkdir(parents=True)
        (src / "hello.txt").write_text("hello vault", encoding="utf-8")
        (src / "nested" / "empty").mkdir()
        (src / "nested" / "data.bin").write_bytes(bytes(range(256)))

        blob = pack_folder(src)
        out = Path(tmp) / "out"
        unpack_folder(blob, out)

        assert sorted(p.relative_to(out).as_posix() for p in out.rglob("*")) == [
            "hello.txt",
            "nested",
            "nested/data.bin",
            "nested/empty",
        ]
        assert (out / "hello.txt").read_text(encoding="utf-8") == "hello vault"
        print(f"OK: packed {len(blob)} bytes, round-trip verified")
