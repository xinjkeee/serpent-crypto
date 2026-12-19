"""Комплексные автоматические тесты для криптографического комплекса Serpent-128."""

from __future__ import annotations

import hashlib
import os
import tempfile
import unittest
import zipfile
from pathlib import Path

from serpent_crypto.avalanche import measure_key_avalanche, measure_plaintext_avalanche
from serpent_crypto.hash_dm import (
    IntegrityError,
    davies_meyer_hash,
    decrypt_bytes_etm,
    decrypt_file,
    encrypt_bytes_etm,
    encrypt_file,
    hmac_dm,
)
from serpent_crypto.modes import cbc_decrypt, cbc_encrypt, pkcs7_pad, pkcs7_unpad
from serpent_crypto.serpent import Serpent, sbox_layer, sbox_layer_table
from serpent_crypto.test_vectors import verify_test_vectors


class TestSerpentCryptoSuite(unittest.TestCase):
    KEY_128 = bytes.fromhex("000102030405060708090A0B0C0D0E0F")

    def test_bitslice_sbox_matches_table(self) -> None:
        sample = (0x12345678, 0x9ABCDEF0, 0xFEDCBA98, 0x76543210)
        for box_id in range(8):
            fwd_fast = sbox_layer(sample, box_id, inverse=False)
            fwd_ref = sbox_layer_table(sample, box_id, inverse=False)
            self.assertEqual(fwd_fast, fwd_ref)
            inv_fast = sbox_layer(fwd_fast, box_id, inverse=True)
            inv_ref = sbox_layer_table(fwd_ref, box_id, inverse=True)
            self.assertEqual(inv_fast, sample)
            self.assertEqual(inv_ref, sample)

    def test_official_test_vectors(self) -> None:
        results = verify_test_vectors()
        self.assertGreaterEqual(len(results), 8)
        for r in results:
            self.assertTrue(r["passed"], msg=f"Failed vector: {r['name']}")

    def test_pkcs7_padding_edge_cases(self) -> None:
        for length in (0, 1, 15, 16, 17, 31, 32):
            data = os.urandom(length)
            padded = pkcs7_pad(data)
            self.assertEqual(len(padded) % 16, 0)
            self.assertEqual(pkcs7_unpad(padded), data)

    def test_cbc_random_iv_and_roundtrip(self) -> None:
        msg = b"Serpent-128 CBC test message with arbitrary length!"
        iv1, ct1 = cbc_encrypt(msg, self.KEY_128)
        iv2, ct2 = cbc_encrypt(msg, self.KEY_128)
        self.assertNotEqual(iv1, iv2)
        self.assertNotEqual(ct1, ct2)
        self.assertEqual(cbc_decrypt(ct1, self.KEY_128, iv1), msg)
        self.assertEqual(cbc_decrypt(ct2, self.KEY_128, iv2), msg)

    def test_davies_meyer_hash_properties(self) -> None:
        h_empty = davies_meyer_hash(b"")
        h_a = davies_meyer_hash(b"Serpent Davies-Meyer")
        h_b = davies_meyer_hash(b"Serpent Davies-MeyeR")
        self.assertEqual(len(h_empty), 16)
        self.assertEqual(h_a, davies_meyer_hash(b"Serpent Davies-Meyer"))
        self.assertNotEqual(h_a, h_b)
        self.assertNotEqual(h_empty, h_a)

    def test_hmac_and_tamper_detection(self) -> None:
        plaintext = b"Confidential payload for Encrypt-then-MAC verification."
        blob = encrypt_bytes_etm(plaintext, self.KEY_128)
        self.assertEqual(decrypt_bytes_etm(blob, self.KEY_128), plaintext)

        # Изменяем 1 байт в шифртексте
        corrupted = bytearray(blob)
        corrupted[25] ^= 0x01
        with self.assertRaises(IntegrityError):
            decrypt_bytes_etm(bytes(corrupted), self.KEY_128)

        # Изменяем 1 байт в IV
        corrupted_iv = bytearray(blob)
        corrupted_iv[6] ^= 0x80
        with self.assertRaises(IntegrityError):
            decrypt_bytes_etm(bytes(corrupted_iv), self.KEY_128)

        # Изменяем 1 байт в HMAC-теге
        corrupted_tag = bytearray(blob)
        corrupted_tag[-1] ^= 0x04
        with self.assertRaises(IntegrityError):
            decrypt_bytes_etm(bytes(corrupted_tag), self.KEY_128)

        # Неверный ключ
        wrong_key = bytes.fromhex("000102030405060708090A0B0C0D0E0E")
        with self.assertRaises(IntegrityError):
            decrypt_bytes_etm(blob, wrong_key)

    def test_files_text_binary_archive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            # 1) Текстовый файл (UTF-8, кириллица)
            txt_in = tmp_dir / "sample.txt"
            txt_in.write_text("Тестовый текст для шифрования Serpent-128!\n" * 50, encoding="utf-8")

            # 2) Бинарный файл (имитация изображения / случайные байты)
            bin_in = tmp_dir / "image.bin"
            bin_in.write_bytes(os.urandom(8197))

            # 3) ZIP-архив
            zip_in = tmp_dir / "archive.zip"
            with zipfile.ZipFile(zip_in, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("readme.txt", "Inside zip archive for Serpent test")
                zf.writestr("data.bin", os.urandom(2048))

            for src in (txt_in, bin_in, zip_in):
                enc = src.with_suffix(src.suffix + ".enc")
                dec = src.with_suffix(src.suffix + ".dec")
                encrypt_file(src, enc, self.KEY_128)
                decrypt_file(enc, dec, self.KEY_128)

                src_bytes = src.read_bytes()
                dec_bytes = dec.read_bytes()
                self.assertEqual(src_bytes, dec_bytes)
                self.assertEqual(
                    hashlib.sha256(src_bytes).hexdigest(),
                    hashlib.sha256(dec_bytes).hexdigest(),
                )

    def test_avalanche_effect_near_50_percent(self) -> None:
        pt = bytes.fromhex("00112233445566778899AABBCCDDEEFF")
        pt_res = measure_plaintext_avalanche(self.KEY_128, pt)
        key_res = measure_key_avalanche(self.KEY_128, pt)
        self.assertGreater(pt_res["avg_percent"], 45.0)
        self.assertLess(pt_res["avg_percent"], 55.0)
        self.assertGreater(key_res["avg_percent"], 45.0)
        self.assertLess(key_res["avg_percent"], 55.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
