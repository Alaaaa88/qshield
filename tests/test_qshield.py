import hashlib
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto_migration_passport import build_passport
from sovereign_governance import assess, scan
from sovereign_vault import aead_decrypt, aead_encrypt, decrypt_file, encrypt_file


class VaultTests(unittest.TestCase):
    def test_rfc8439_vector_and_tamper(self):
        key = bytes.fromhex(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
        )
        nonce = bytes.fromhex("070000004041424344454647")
        aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
        plaintext = (
            b"Ladies and Gentlemen of the class of '99: If I could offer you "
            b"only one tip for the future, sunscreen would be it."
        )
        ciphertext, tag = aead_encrypt(key, nonce, plaintext, aad)
        self.assertEqual(tag.hex(), "1ae10b594f09e26a7e902ecbd0600691")
        self.assertEqual(aead_decrypt(key, nonce, ciphertext, tag, aad), plaintext)
        damaged = ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])
        with self.assertRaises(ValueError):
            aead_decrypt(key, nonce, damaged, tag, aad)

    def test_file_roundtrip_and_wrong_password(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "note.txt")
            with open(path, "wb") as handle:
                handle.write("بيانات سرية للاختبار".encode("utf-8"))
            encrypted = encrypt_file(path, "correct horse battery staple")
            with self.assertRaises(ValueError):
                decrypt_file(encrypted, "wrong password entirely")
            restored = decrypt_file(encrypted, "correct horse battery staple")
            with open(restored, "rb") as handle:
                self.assertEqual(handle.read().decode("utf-8"), "بيانات سرية للاختبار")


class GovernanceTests(unittest.TestCase):
    def _sample(self, folder):
        path = os.path.join(folder, "legacy.py")
        with open(path, "w", encoding="utf-8") as handle:
            # Fixture strings are assembled so QShield does not flag its own tests.
            handle.write(
                "key = " + "R" + "SA.generate(2048)\n"
                "digest = hashlib." + "m" + "d5(data)\n"
            )
        return folder

    def test_detects_legacy_crypto_and_hndl(self):
        with tempfile.TemporaryDirectory() as folder:
            files, findings = scan(self._sample(folder))
            result = assess(files, findings)
            self.assertEqual(files, 1)
            self.assertTrue(result["hndl_exposure"])
            self.assertFalse(result["policy_pass"])
            self.assertLess(result["score"], 100)

    def test_passport_carries_hndl_owner_deadline_and_hash(self):
        with tempfile.TemporaryDirectory() as folder:
            passport = build_passport(
                self._sample(folder),
                shelf_life_years=25,
                migration_years=5,
                quantum_years=15,
            )
            self.assertTrue(passport["hndl_exposed"])
            self.assertTrue(passport["mosca"]["too_late"])
            self.assertEqual(passport["mosca"]["margin_years"], -15)
            self.assertTrue(passport["items"])
            self.assertTrue(all(item["owner"] for item in passport["items"]))
            self.assertTrue(all(item["due_date"] for item in passport["items"]))
            self.assertFalse(os.path.isabs(passport["scanned_path"]))
            unsigned = dict(passport)
            claimed = unsigned.pop("content_sha3_256")
            canonical = json.dumps(
                unsigned, ensure_ascii=False, sort_keys=True
            ).encode("utf-8")
            self.assertEqual(hashlib.sha3_256(canonical).hexdigest(), claimed)


if __name__ == "__main__":
    unittest.main()
