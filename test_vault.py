"""Fast end-to-end tests for fileops + crypto + container."""

import tempfile
import unittest
from pathlib import Path

import crypto
import fileops
from container import ContainerFormatError, KdfParams, Vault

PARAMS = KdfParams(crypto.KDF_ARGON2ID, 1024, 2, 1)  # small for speed


def make_vault(path):
    return Vault(PARAMS, crypto.new_salt(), 4096, path=path)


class VaultTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "vault.vlt"

    def tearDown(self):
        self.tmp.cleanup()

    def test_multi_password_roundtrip(self):
        v = make_vault(self.path)
        v.add("pw1", b"value one")
        v.add("pw2", b"a different value")
        v.save()

        loaded = Vault.load(self.path)
        self.assertEqual(loaded.slot_count, 2)
        self.assertEqual(loaded.unlock("pw1"), b"value one")
        self.assertEqual(loaded.unlock("pw2"), b"a different value")
        self.assertIsNone(loaded.unlock("wrong"))

    def test_empty_value(self):
        v = make_vault(self.path)
        v.add("pw", b"")
        v.save()
        self.assertEqual(Vault.load(self.path).unlock("pw"), b"")

    def test_add_does_not_need_other_passwords(self):
        v = make_vault(self.path)
        v.add("first", b"one")
        v.add("second", b"two")
        v.add("third", b"three")
        v.save()
        loaded = Vault.load(self.path)
        for pw, value in ((b"first", b"one"), (b"second", b"two"), (b"third", b"three")):
            self.assertEqual(loaded.unlock(pw), value)

    def test_change_leaves_other_slots_untouched(self):
        v = make_vault(self.path)
        v.add("old", b"secret a")
        v.add("other", b"secret b")
        other_before = v.slots[1]
        v.change("old", "new")
        self.assertEqual(v.slots[1], other_before)
        v.save()

        loaded = Vault.load(self.path)
        self.assertIsNone(loaded.unlock("old"))
        self.assertEqual(loaded.unlock("new"), b"secret a")
        self.assertEqual(loaded.unlock("other"), b"secret b")

    def test_remove_leaves_other_slots_untouched(self):
        v = make_vault(self.path)
        v.add("a", b"A")
        v.add("b", b"B")
        a_before = v.slots[0]
        v.remove("b")
        self.assertEqual(v.slots[0], a_before)
        v.save()

        loaded = Vault.load(self.path)
        self.assertEqual(loaded.unlock("a"), b"A")
        self.assertIsNone(loaded.unlock("b"))

    def test_tampered_ciphertext_is_rejected(self):
        v = make_vault(self.path)
        v.add("good", b"untouched")
        v.add("bad", b"tamper me")
        data = bytearray(v.to_bytes())
        # flip one byte of the second slot's ciphertext
        data[-1] ^= 0x01
        tampered = Path(self.tmp.name) / "tampered.vlt"
        tampered.write_bytes(data)

        loaded = Vault.load(tampered)
        self.assertIsNone(loaded.unlock("bad"))
        self.assertEqual(loaded.unlock("good"), b"untouched")

    def test_tampered_header_is_rejected(self):
        v = make_vault(self.path)
        v.add("pw", b"value")
        data = bytearray(v.to_bytes())
        data[-2] ^= 0x01  # salt byte (AAD + KDF input)
        tampered = Path(self.tmp.name) / "tampered.vlt"
        tampered.write_bytes(data)
        self.assertIsNone(Vault.load(tampered).unlock("pw"))

    def test_malformed_container(self):
        self.path.write_bytes(b"nope")
        with self.assertRaises(ContainerFormatError):
            Vault.load(self.path)

    def test_padding_hides_exact_size_bucket(self):
        v = make_vault(self.path)
        v.add("small", b"x")
        v.add("big", b"y" * 100)
        self.assertTrue(all(len(s.ciphertext) % 4096 == 0 for s in v.slots))
        self.assertEqual(len(v.slots[0].ciphertext), len(v.slots[1].ciphertext))

    def test_fileops_integration(self):
        source = Path(self.tmp.name) / "source"
        (source / "sub").mkdir(parents=True)
        (source / "note.txt").write_text("hello", encoding="utf-8")
        (source / "sub" / "data.bin").write_bytes(bytes(range(256)))

        value = fileops.pack_folder(source)
        v = make_vault(self.path)
        v.add("folder", value)
        v.save()

        loaded_value = Vault.load(self.path).unlock("folder")
        self.assertIsNotNone(loaded_value)
        out = Path(self.tmp.name) / "out"
        fileops.unpack_folder(loaded_value, out)
        self.assertEqual((out / "note.txt").read_text(encoding="utf-8"), "hello")
        self.assertEqual((out / "sub" / "data.bin").read_bytes(), bytes(range(256)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
