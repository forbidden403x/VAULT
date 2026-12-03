"""The Vault container format: one file, many password-protected Values.

See ``container_plan.md`` for the byte-level specification. This module
parses and writes containers but delegates all cryptography to
``crypto.py`` and all raw disk I/O to ``fileops.py``.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

import crypto
from crypto import InvalidTag
from fileops import read_vault, write_vault

__all__ = [
    "ContainerFormatError",
    "KdfParams",
    "Slot",
    "Vault",
    "create_vault",
    "open_vault",
]

MAGIC = b"VLT1"
VERSION = 1

_HEADER_PREFIX = struct.Struct(">4sIIIIIIII")  # magic + 8 uint32 fields
_SLOT_PREFIX = struct.Struct(">I12sI")  # slot_id, nonce, ct_len
# AAD covers only immutable fields. slot_count is deliberately excluded:
# adding a slot must not invalidate the authentication of existing slots.
_AAD_CONTEXT = struct.Struct(">4sIIIIIII")  # magic, version, pad_block, KDF params, salt_len
_MAX_SLOTS = 1_000_000


class ContainerFormatError(ValueError):
    """Raised when a container is malformed, truncated, or unsupported."""


@dataclass(frozen=True)
class KdfParams:
    kdf_id: int
    mem: int
    time: int
    parallel: int

    def as_tuple(self) -> tuple[int, int, int, int]:
        return (self.kdf_id, self.mem, self.time, self.parallel)


@dataclass(frozen=True)
class Slot:
    slot_id: int
    nonce: bytes
    ciphertext: bytes


def _check_pad_block(pad_block: int) -> None:
    if not 256 <= pad_block <= 1 << 20 or pad_block & (pad_block - 1):
        raise ContainerFormatError(f"Invalid pad_block: {pad_block}")


def _check_password(password: str | bytes) -> None:
    secret = password.encode("utf-8") if isinstance(password, str) else password
    if not secret:
        raise ValueError("Password must not be empty")


class Vault:
    """An in-memory container. Use :meth:`create` or :meth:`load` to build one."""

    def __init__(
        self,
        params: KdfParams,
        salt: bytes,
        pad_block: int,
        slots: Iterable[Slot] = (),
        *,
        path: str | Path | None = None,
    ) -> None:
        _check_pad_block(pad_block)
        try:
            crypto.validate_params(*params.as_tuple())
        except ValueError as exc:
            raise ContainerFormatError(str(exc)) from exc
        self.params = params
        self.salt = salt
        self.pad_block = pad_block
        self.slots: list[Slot] = list(slots)
        self.path = Path(path) if path is not None else None

    # ------------------------------------------------------------------
    # construction / IO
    # ------------------------------------------------------------------
    @classmethod
    def create(
        cls,
        path: str | Path,
        password: str | bytes,
        value: bytes,
        *,
        pad_block: int = 4096,
        kdf_id: int | None = None,
        salt: bytes | None = None,
    ) -> "Vault":
        """Create a new container holding *value* under *password*."""
        _check_password(password)
        _check_pad_block(pad_block)
        kdf_id = crypto.KDF_ARGON2ID if kdf_id is None else kdf_id
        params = KdfParams(*crypto.default_params(kdf_id))
        salt = crypto.new_salt() if salt is None else salt
        if not 8 <= len(salt) <= 64:
            raise ValueError("Salt must be 8..64 bytes")

        vault = cls(params, salt, pad_block, path=path)
        vault.add(password, value)
        vault.save()
        return vault

    @classmethod
    def load(cls, path: str | Path) -> "Vault":
        """Parse a container from disk."""
        path = Path(path)
        data = read_vault(path)
        if len(data) < _HEADER_PREFIX.size:
            raise ContainerFormatError("Container is too short to contain a header")

        magic, version, slot_count, pad_block, kdf_id, mem, time, parallel, salt_len = (
            _HEADER_PREFIX.unpack_from(data)
        )
        if magic != MAGIC:
            raise ContainerFormatError(f"Bad magic: {magic!r}")
        if version != VERSION:
            raise ContainerFormatError(f"Unsupported version: {version}")
        if slot_count > _MAX_SLOTS:
            raise ContainerFormatError("Unreasonable slot count")
        _check_pad_block(pad_block)
        if not 8 <= salt_len <= 64:
            raise ContainerFormatError(f"Invalid salt length: {salt_len}")

        header_end = _HEADER_PREFIX.size + salt_len
        if header_end > len(data):
            raise ContainerFormatError("Truncated header salt")
        salt = data[_HEADER_PREFIX.size : header_end]
        params = KdfParams(kdf_id, mem, time, parallel)
        try:
            crypto.validate_params(*params.as_tuple())
        except ValueError as exc:
            raise ContainerFormatError(str(exc)) from exc

        slots: list[Slot] = []
        offset = header_end
        seen_ids: set[int] = set()
        for _ in range(slot_count):
            if offset + _SLOT_PREFIX.size > len(data):
                raise ContainerFormatError("Truncated slot header")
            slot_id, nonce, ct_len = _SLOT_PREFIX.unpack_from(data, offset)
            offset += _SLOT_PREFIX.size

            if slot_id == 0 or slot_id in seen_ids:
                raise ContainerFormatError(f"Invalid or duplicate slot id: {slot_id}")
            seen_ids.add(slot_id)
            if ct_len <= 0 or ct_len % pad_block:
                raise ContainerFormatError(f"Invalid ciphertext length: {ct_len}")
            if offset + ct_len > len(data):
                raise ContainerFormatError("Truncated slot ciphertext")

            slots.append(Slot(slot_id, nonce, data[offset : offset + ct_len]))
            offset += ct_len

        if offset != len(data):
            raise ContainerFormatError("Trailing bytes after final slot")

        return cls(params, salt, pad_block, slots, path=path)

    def to_bytes(self) -> bytes:
        """Serialize the container into a single byte string."""
        if len(self.slots) > _MAX_SLOTS:
            raise ValueError(f"Too many slots (max {_MAX_SLOTS})")
        header = self.header_bytes()
        out = bytearray(header)
        for slot in self.slots:
            out.extend(_SLOT_PREFIX.pack(slot.slot_id, slot.nonce, len(slot.ciphertext)))
            out.extend(slot.ciphertext)
        return bytes(out)

    def save(self, path: str | Path | None = None, *, atomic: bool = True) -> None:
        """Write the container to *path* (or its original path)."""
        if path is not None:
            self.path = Path(path)
        if self.path is None:
            raise ValueError("No path given to save to")
        write_vault(self.path, self.to_bytes(), atomic=atomic)

    # ------------------------------------------------------------------
    # crypto helpers
    # ------------------------------------------------------------------
    def header_bytes(self) -> bytes:
        """Serialize the header, including the current slot count."""
        return _HEADER_PREFIX.pack(
            MAGIC,
            VERSION,
            len(self.slots),
            self.pad_block,
            *self.params.as_tuple(),
            len(self.salt),
        ) + self.salt

    def aad_context(self) -> bytes:
        """Immutable header fields bound into every slot's AEAD AAD."""
        return _AAD_CONTEXT.pack(
            MAGIC,
            VERSION,
            self.pad_block,
            *self.params.as_tuple(),
            len(self.salt),
        ) + self.salt

    def _aad(self, slot: Slot) -> bytes:
        return (
            self.aad_context()
            + struct.pack(">I", slot.slot_id)
            + slot.nonce
            + struct.pack(">I", len(slot.ciphertext))
        )

    def _kek(self, password: str | bytes) -> bytes:
        _check_password(password)
        return crypto.derive_kek(password, self.salt, *self.params.as_tuple())

    def _try_slot(self, slot: Slot, kek: bytes) -> bytes | None:
        key = crypto.derive_slot_key(kek, slot.slot_id, slot.nonce)
        try:
            return crypto.unseal(key, slot.nonce, slot.ciphertext, self._aad(slot))
        except InvalidTag:
            return None

    def _find_slot(self, kek: bytes) -> tuple[int, bytes] | None:
        for index, slot in enumerate(self.slots):
            value = self._try_slot(slot, kek)
            if value is not None:
                return index, value
        return None

    def _new_slot_parts(self, password: str | bytes, value: bytes) -> tuple[Slot, bytes]:
        """Return ``(placeholder, key)`` for a not-yet-appended slot.

        The caller appends *placeholder*, seals using its AAD, then replaces
        it with the real ciphertext. Keeping the slot list stable during
        sealing also protects the invariant if AAD is extended later.
        """
        _check_password(password)
        if not isinstance(value, bytes):
            raise TypeError("Value must be bytes")

        existing = {slot.slot_id for slot in self.slots}
        slot_id = crypto.new_slot_id(existing)
        nonce = crypto.new_nonce()
        ct_len = crypto.ciphertext_length(len(value), self.pad_block)
        key = crypto.derive_slot_key(self._kek(password), slot_id, nonce)
        return Slot(slot_id, nonce, bytes(ct_len)), key

    # ------------------------------------------------------------------
    # public operations
    # ------------------------------------------------------------------
    @property
    def slot_count(self) -> int:
        return len(self.slots)

    def unlock(self, password: str | bytes) -> bytes | None:
        """Return the Value opened by *password*, or ``None`` if none match."""
        kek = self._kek(password)
        found = self._find_slot(kek)
        return None if found is None else found[1]

    def add(self, password: str | bytes, value: bytes) -> Slot:
        """Append an independent slot. No other password is required."""
        placeholder, key = self._new_slot_parts(password, value)
        self.slots.append(placeholder)
        try:
            ciphertext = crypto.seal(
                key, placeholder.nonce, value, self.pad_block, self._aad(placeholder)
            )
        except Exception:
            self.slots.pop()
            raise
        slot = Slot(placeholder.slot_id, placeholder.nonce, ciphertext)
        self.slots[-1] = slot
        return slot

    def change(self, old_password: str | bytes, new_password: str | bytes) -> None:
        """Re-key the slot opened by *old_password* to *new_password*.

        Every other slot is left byte-identical.
        """
        _check_password(new_password)
        old_kek = self._kek(old_password)
        found = self._find_slot(old_kek)
        if found is None:
            raise ValueError("Old password does not open any slot")
        index, value = found

        existing = {slot.slot_id for slot in self.slots}
        slot_id = crypto.new_slot_id(existing)
        nonce = crypto.new_nonce()
        ct_len = crypto.ciphertext_length(len(value), self.pad_block)
        key = crypto.derive_slot_key(self._kek(new_password), slot_id, nonce)
        placeholder = Slot(slot_id, nonce, bytes(ct_len))
        ciphertext = crypto.seal(key, nonce, value, self.pad_block, self._aad(placeholder))
        self.slots[index] = Slot(slot_id, nonce, ciphertext)

    def remove(self, password: str | bytes) -> None:
        """Delete the slot opened by *password*. Other slots are untouched."""
        found = self._find_slot(self._kek(password))
        if found is None:
            raise ValueError("Password does not open any slot")
        del self.slots[found[0]]


def create_vault(
    path: str | Path,
    password: str | bytes,
    value: bytes,
    **kwargs: object,
) -> Vault:
    """Convenience wrapper for :meth:`Vault.create`."""
    return Vault.create(path, password, value, **kwargs)  # type: ignore[arg-type]


def open_vault(path: str | Path) -> Vault:
    """Convenience wrapper for :meth:`Vault.load`."""
    return Vault.load(path)
