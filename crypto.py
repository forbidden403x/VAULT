"""Cryptographic primitives for Vault.

This module performs no file I/O. It turns passwords into keys and values
into authenticated ciphertext. The container format lives in
``container.py``; the folder format lives in ``fileops.py``.

Primitives:

    password --KDF--> KEK --HKDF(slot_id, nonce)--> slot key
    value --pad--> AES-256-GCM(slot key) --> ciphertext
"""

from __future__ import annotations

import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

try:  # Argon2id is optional; scrypt/PBKDF2 cover older installations.
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
except ImportError:  # pragma: no cover
    Argon2id = None  # type: ignore[assignment]

from fileops import random_bytes

__all__ = [
    "KDF_ARGON2ID",
    "KDF_SCRYPT",
    "KDF_PBKDF2",
    "KEY_LEN",
    "NONCE_LEN",
    "TAG_LEN",
    "InvalidTag",
    "is_argon2_available",
    "default_params",
    "validate_params",
    "derive_kek",
    "derive_slot_key",
    "ciphertext_length",
    "seal",
    "unseal",
    "new_nonce",
    "new_salt",
    "new_slot_id",
]

KDF_ARGON2ID = 1
KDF_SCRYPT = 2
KDF_PBKDF2 = 3

KEY_LEN = 32
NONCE_LEN = 12
TAG_LEN = 16

_HKDF_INFO = b"vault/slot/v1"
_MIN_PAD_BLOCK = 256
_MAX_PAD_BLOCK = 1 << 20


def is_argon2_available() -> bool:
    """Whether Argon2id can be used in this installation."""
    return Argon2id is not None


def default_params(kdf_id: int = KDF_ARGON2ID) -> tuple[int, int, int, int]:
    """Return ``(kdf_id, mem, time, parallel)`` defaults.

    *Argon2id*: 64 MiB, 3 passes, 1 lane.
    *scrypt*: `mem` stores log2(N)=15, r=8, p=1 (`time` unused).
    *PBKDF2*: 600 000 SHA-256 iterations.
    """
    if kdf_id == KDF_ARGON2ID:
        if not is_argon2_available():
            return default_params(KDF_SCRYPT)
        return (KDF_ARGON2ID, 65536, 3, 1)
    if kdf_id == KDF_SCRYPT:
        return (KDF_SCRYPT, 15, 1, 1)
    if kdf_id == KDF_PBKDF2:
        return (KDF_PBKDF2, 0, 600_000, 1)
    raise ValueError(f"Unknown KDF id: {kdf_id}")


def validate_params(kdf_id: int, mem: int, time: int, parallel: int) -> None:
    """Raise ``ValueError`` if KDF parameters are unusable or out of range."""
    if kdf_id not in (KDF_ARGON2ID, KDF_SCRYPT, KDF_PBKDF2):
        raise ValueError(f"Unknown KDF id: {kdf_id}")
    if mem < 0 or time < 0 or parallel < 0:
        raise ValueError("KDF parameters must be non-negative")
    if parallel > 2**32 - 1 or mem > 2**32 - 1 or time > 2**32 - 1:
        raise ValueError("KDF parameter out of 32-bit range")

    if kdf_id == KDF_ARGON2ID:
        if Argon2id is None:
            raise ValueError("Argon2id is not available in this installation")
        if not 8 <= mem <= 2**20 or parallel < 1 or parallel > 4 or time < 1:
            raise ValueError("Invalid Argon2id parameters")
        if mem < 8 * parallel:
            raise ValueError("Argon2id memory_cost must be at least 8 * lanes")
    elif kdf_id == KDF_SCRYPT:
        if not 8 <= mem <= 20 or time < 1 or parallel != 1:
            raise ValueError("Invalid scrypt parameters")
    else:  # PBKDF2
        if mem != 0 or time < 1 or parallel != 1:
            raise ValueError("Invalid PBKDF2 parameters")


def derive_kek(
    password: str | bytes,
    salt: bytes,
    kdf_id: int,
    mem: int,
    time: int,
    parallel: int,
) -> bytes:
    """Derive a 32-byte Key-Encryption Key from *password*."""
    validate_params(kdf_id, mem, time, parallel)
    if not 8 <= len(salt) <= 64:
        raise ValueError("Salt must be 8..64 bytes")

    secret = password.encode("utf-8") if isinstance(password, str) else password
    if not secret:
        raise ValueError("Password must not be empty")

    if kdf_id == KDF_ARGON2ID:
        kdf = Argon2id(
            salt=salt,
            length=KEY_LEN,
            iterations=time,
            lanes=parallel,
            memory_cost=mem,
        )
    elif kdf_id == KDF_SCRYPT:
        kdf = Scrypt(salt=salt, length=KEY_LEN, n=1 << mem, r=8, p=1)
    else:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=KEY_LEN,
            salt=salt,
            iterations=time,
        )
    return kdf.derive(secret)


def derive_slot_key(kek: bytes, slot_id: int, nonce: bytes) -> bytes:
    """Derive a slot-specific 32-byte AES key from the KEK."""
    if len(kek) != KEY_LEN:
        raise ValueError("KEK must be 32 bytes")
    if len(nonce) != NONCE_LEN:
        raise ValueError("Nonce must be 12 bytes")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_LEN,
        salt=struct.pack(">I", slot_id) + nonce,
        info=_HKDF_INFO,
    ).derive(kek)


def _check_pad_block(pad_block: int) -> None:
    if not _MIN_PAD_BLOCK <= pad_block <= _MAX_PAD_BLOCK:
        raise ValueError(f"pad_block must be {_MIN_PAD_BLOCK}..{_MAX_PAD_BLOCK}")
    if pad_block & (pad_block - 1):
        raise ValueError("pad_block must be a power of two")


def ciphertext_length(value_len: int, pad_block: int) -> int:
    """Return the padded ciphertext length for a Value of *value_len* bytes."""
    _check_pad_block(pad_block)
    return max(1, -(-(value_len + 4 + TAG_LEN) // pad_block)) * pad_block


def seal(slot_key: bytes, nonce: bytes, value: bytes, pad_block: int, aad: bytes) -> bytes:
    """Encrypt and pad *value*, returning ciphertext with a GCM tag.

    The result length is always a multiple of *pad_block*, so an observer
    learns only which size bucket a Value falls into.
    """
    _check_pad_block(pad_block)
    if len(slot_key) != KEY_LEN or len(nonce) != NONCE_LEN:
        raise ValueError("Invalid key or nonce length")

    padded_len = ciphertext_length(len(value), pad_block)
    inner_len = padded_len - TAG_LEN
    padding = inner_len - 4 - len(value)
    inner = struct.pack(">I", len(value)) + value + bytes(padding)

    ciphertext = AESGCM(slot_key).encrypt(nonce, inner, aad)
    assert len(ciphertext) == padded_len
    return ciphertext


def unseal(slot_key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    """Authenticate and decrypt a slot, returning the original Value.

    Raises ``InvalidTag`` if the key, nonce, AAD, or ciphertext was changed.
    """
    if len(slot_key) != KEY_LEN or len(nonce) != NONCE_LEN:
        raise ValueError("Invalid key or nonce length")
    if len(ciphertext) < TAG_LEN + 4:
        raise ValueError("Ciphertext is too short")

    inner = AESGCM(slot_key).decrypt(nonce, ciphertext, aad)
    if len(inner) < 4:
        raise ValueError("Invalid padded plaintext")
    plain_len = struct.unpack(">I", inner[:4])[0]
    if 4 + plain_len > len(inner):
        raise ValueError("Invalid plaintext length")
    if any(inner[4 + plain_len :]):
        raise ValueError("Invalid padding bytes")
    return inner[4 : 4 + plain_len]


def new_nonce() -> bytes:
    """Return a fresh random 96-bit GCM nonce."""
    return random_bytes(NONCE_LEN)


def new_salt(count: int = 16) -> bytes:
    """Return a fresh random KDF salt."""
    if not 8 <= count <= 64:
        raise ValueError("Salt length must be 8..64 bytes")
    return random_bytes(count)


def new_slot_id(existing: set[int] | frozenset[int]) -> int:
    """Return a random non-zero slot id not present in *existing*."""
    while True:
        value = struct.unpack(">I", random_bytes(4))[0]
        if value and value not in existing:
            return value
