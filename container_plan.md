# Vault container plan (v1)

This document freezes the design of the encrypted container before any
crypto code is written. Implementation files that follow it:

- `fileops.py` — done. Folder <-> plaintext blob ("Value").
- `crypto.py` — KDF, key derivation, AEAD primitives. No file I/O.
- `container.py` — the container format, slots, password management.
- `main.py` — thin CLI tying the three together.

---

## 1. Goal

One file (the "VAULT") that holds several independent plaintext Values.
Which Value you get depends entirely on the password you supply:

```
password A -> KEK_A -> slot A -> Value A
password B -> KEK_B -> slot B -> Value B
```

An attacker with no password sees only a header and N blocks of random
bytes. An attacker who knows password A can read Value A; nothing in the
format tells them how many other passwords exist or what they protect.

### Non-goals
- Hiding the *existence* of the container or its approximate size.
- Protecting against malware/key-loggers while a vault is unlocked.
- Multi-user access control or audit logs.

---

## 2. Layer stack

```
   main.py        CLI: create / unlock / add / change / remove / pack / unpack
       |
   container.py   parses/writes the container, owns slots and passwords
       |
   crypto.py      Argon2id -> HKDF -> AES-256-GCM
       |
   fileops.py     folder <-> plaintext bytes, atomic vault writes
```

Each layer only talks to the one below it. Crypto never touches files;
container never implements cryptography.

---

## 3. Container byte format (v1)

All integers are **big-endian**. All offsets are byte offsets from the
start of the container.

### Header (variable length, 36 bytes + salt)

| Offset | Size | Field | Notes |
|-------:|-----:|-------|-------|
| 0 | 4 | magic | `b"VLT1"` |
| 4 | 4 | version | `1` |
| 8 | 4 | slot_count | number of password slots |
| 12 | 4 | pad_block | padding block size, default 4096; power of two, 256..1 MiB |
| 16 | 4 | kdf_id | 1=Argon2id, 2=scrypt, 3=PBKDF2-SHA256 |
| 20 | 4 | kdf_mem | Argon2 memory in KiB (default 65536); scrypt N (log2 stored here); 0 for PBKDF2 |
| 24 | 4 | kdf_time | Argon2 time cost (3) or iteration count |
| 28 | 4 | kdf_parallel | Argon2 lanes (1..4); 1 for scrypt/PBKDF2 |
| 32 | 4 | salt_len | length of salt that follows (16..64) |
| 36 | S | salt | shared salt for password -> KEK |

Every slot's AEAD associated data is the **immutable part of the header**
(magic, version, `pad_block`, KDF parameters, and salt) followed by that
slot's `slot_id`, `nonce`, and `ct_len`. `slot_count` is deliberately
**not** in the AAD: adding or removing a slot changes the count, and must
not invalidate the authentication of other slots. KDF parameters, padding,
and salt are still bound, so they cannot be swapped between vaults.

### Slots (header is immediately followed by `slot_count` slots)

| Offset | Size | Field | Notes |
|-------:|-----:|-------|-------|
| 0 | 4 | slot_id | random non-zero uint32; unique per container |
| 4 | 12 | nonce | random, unique per slot encryption |
| 16 | 4 | ct_len | ciphertext length, always a multiple of `pad_block` |
| 20 | C | ciphertext | AES-256-GCM output **with 16-byte tag appended** |

Per-slot overhead: 20 bytes. There is no plaintext label, filename, or
owner field — a slot is anonymous until a password opens it.

### Plaintext inside a slot

Decrypting a slot yields:

```
[ 4 bytes: plain_len ][ plain_len bytes: Value ][ zero padding ]
```

Total inner plaintext length is `k * pad_block - 16` (k >= 1), so the
stored ciphertext length is exactly `k * pad_block`. The `plain_len`
prefix removes the need for an "is padded?" flag and makes unpadding
unambiguous.

This hides a Value's exact size down to a `pad_block`-sized bucket. To
hide relative sizes *between* slots, use a larger `pad_block` (e.g.
1 MiB) or pass `--pad-to` so every slot is the same size; that is a
space/deniability trade-off left to the caller.

---

## 4. Key schedule

```
KEK      = KDF(password, shared_salt, kdf params from header)
slot_key = HKDF-SHA256(IKM=KEK, salt=slot_id || nonce, info=b"vault/slot/v1", length=32)
plaintext = struct.pack(">I", len(value)) + value + padding
ciphertext = AES-256-GCM(slot_key, nonce, plaintext,
                         aad=context || slot_id || nonce || ct_len)
# context = magic || version || pad_block || KDF params || salt_len || salt
```

Rationale:

- **One KDF per unlock**, not one per slot. Argon2id at 64 MiB is
  deliberately expensive; deriving a KEK once then deriving cheap per-slot
  keys with HKDF keeps unlocking a 20-slot vault fast.
- **slot_id and nonce in HKDF salt and AAD** bind the derived key to one
  specific slot. A ciphertext cannot be moved to another slot or have its
  nonce swapped without failing authentication.
- **Independent passwords produce independent KEKs.** Knowing one KEK does
  not help derive another slot key, because KEKs differ by password.
- `ct_len` is in AAD so truncating a slot is detectable before decrypt.
- Missing/incorrect password: every slot fails GCM authentication and
  `unlock()` returns `None`. No "wrong password" oracle beyond that.

### KDF choices

| id | Algorithm | Default params | Why |
|---:|-----------|----------------|-----|
| 1 | Argon2id | 64 MiB, t=3, p=1, 16-byte salt | default; memory-hard |
| 2 | scrypt | N=2^15, r=8, p=1 | fallback on older `cryptography` |
| 3 | PBKDF2-HMAC-SHA256 | 600 000 iterations | maximum compatibility |

Parameters live in the header so future versions can raise them without
breaking old vaults.

---

## 5. Operations and their security rules

| Operation | Requires | Effect |
|-----------|----------|--------|
| `create` | new password + Value | writes header + one slot |
| `unlock` | password | tries every slot; returns the matching Value or `None` |
| `add` | new password + new Value | appends a slot; **never re-encrypts existing slots** |
| `change` | old password + new password | re-encrypts only that slot under the new KEK, with a fresh nonce and slot_id |
| `remove` | password | deletes that slot; no confirmation of other slots |
| `save` | — | atomic write via `fileops.write_vault` |

Rules:

1. Adding a password must not need any other password. Each slot stands
   alone.
2. Changing a password must not change any other slot's bytes.
3. Removing a slot must leave remaining slots byte-identical, so a holder
   of another password cannot detect that anything changed.
4. `slot_id` values are random and unique. Reuse is an error.
5. Nonces are random 96-bit values from `os.urandom`. With a fresh key per
   slot, random nonces are safe; no counter bookkeeping is needed.

---

## 6. Integrity and failure behaviour

- Any header/slot truncation, bad magic, unsupported version, or invalid
  ciphertext length raises `VaultFormatError` before crypto runs.
- GCM authentication failure means "this slot is not for that password",
  not a fatal error. Exhausting all slots returns `None`.
- Writes are atomic: temp file + `flush` + `fsync` + `os.replace`.
- No plaintext is ever written to disk by this layer. Callers decide where
  a decrypted Value goes (e.g. `fileops.unpack_folder`).

---

## 7. Open questions / future work

- **Genuine hidden-volume deniability:** a coerced user could be forced to
  reveal all passwords. True deniability would need a nested volume with
  an outer password and an inner volume hidden in "free" space; deferred.
- **Password strength feedback:** warn on short passphrases at `create`.
- **Key files:** allow a keyfile to be mixed into the password input.
- **Metadata erasure:** securely wiping temp files on Windows is not
  reliable with `os.replace`; out of scope for v1.
- **Format v2:** if the slot layout changes, bump magic/version; readers
  should refuse unknown versions rather than guessing.
