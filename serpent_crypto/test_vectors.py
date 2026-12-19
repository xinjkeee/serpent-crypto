"""Официальные тестовые векторы (Test Vectors) для блочного шифра Serpent.

Источники:
- NESSIE Verified Test Vectors (Serpent-128-128, Serpent-192-128, Serpent-256-128,
  http://www.cs.technion.ac.il/~biham/Reports/Serpent/)
- Официальный пакет заявки AES (ecb_vk.txt, ecb_vt.txt; с учётом обратного
  порядка байтов в печати AES KAT)
- Тестовые наборы Libgcrypt / GNU Nettle (serpent-test.c)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List

from .serpent import Serpent


@dataclass(frozen=True)
class TestVector:
    name: str
    key_hex: str
    plaintext_hex: str
    expected_ciphertext_hex: str
    reverse_bytes: bool = False  # True для векторов из AES ecb_vk/ecb_vt


OFFICIAL_TEST_VECTORS: List[TestVector] = [
    TestVector(
        name="NESSIE Serpent-128 (Set 1, Vector 0)",
        key_hex="80000000000000000000000000000000",
        plaintext_hex="00000000000000000000000000000000",
        expected_ciphertext_hex="264E5481EFF42A4606ABDA06C0BFDA3D",
    ),
    TestVector(
        name="NESSIE Serpent-128 (Set 4, Vector 0)",
        key_hex="000102030405060708090A0B0C0D0E0F",
        plaintext_hex="00112233445566778899AABBCCDDEEFF",
        expected_ciphertext_hex="563E2CF8740A27C164804560391E9B27",
    ),
    TestVector(
        name="NESSIE Serpent-128 (Set 4, Vector 1)",
        key_hex="2BD6459F82C5B300952C49104881FF48",
        plaintext_hex="EA024714AD5C4D84EA024714AD5C4D84",
        expected_ciphertext_hex="92D7F8EF2C36C53409F275902F06539F",
    ),
    TestVector(
        name="Libgcrypt Serpent-128",
        key_hex="00000000000000000000000000000000",
        plaintext_hex="D29D576FCEA3A3A7ED9099F29273D78E",
        expected_ciphertext_hex="B2288B968AE8B08648D1CE9606FD992D",
    ),
    TestVector(
        name="AES KAT ecb_vk.txt #1 (Serpent-128)",
        key_hex="80000000000000000000000000000000",
        plaintext_hex="00000000000000000000000000000000",
        expected_ciphertext_hex="49AFBFAD9D5A34052CD8FFA5986BD2DD",
        reverse_bytes=True,
    ),
    TestVector(
        name="AES KAT ecb_vt.txt #1 (Serpent-128)",
        key_hex="00000000000000000000000000000000",
        plaintext_hex="80000000000000000000000000000000",
        expected_ciphertext_hex="10B5FFB720B8CB9002A1142B0BA2E94A",
        reverse_bytes=True,
    ),
    TestVector(
        name="NESSIE Serpent-192 (Set 4, Vector 0)",
        key_hex="000102030405060708090A0B0C0D0E0F1011121314151617",
        plaintext_hex="00112233445566778899AABBCCDDEEFF",
        expected_ciphertext_hex="6AB816C82DE53B93005008AFA2246A02",
    ),
    TestVector(
        name="NESSIE Serpent-256 (Set 4, Vector 0)",
        key_hex="000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
        plaintext_hex="00112233445566778899AABBCCDDEEFF",
        expected_ciphertext_hex="2868B7A2D28ECD5E4FDEFAC3C4330074",
    ),
]


def verify_test_vectors() -> List[dict]:
    """Проверяет шифрование и расшифрование на всех официальных тестовых векторах."""
    report = []
    for tv in OFFICIAL_TEST_VECTORS:
        key = bytes.fromhex(tv.key_hex)
        pt = bytes.fromhex(tv.plaintext_hex)
        expected = bytes.fromhex(tv.expected_ciphertext_hex)

        if tv.reverse_bytes:
            cipher = Serpent(key[::-1])
            got_ct = cipher.encrypt_block(pt[::-1])[::-1]
            got_pt = cipher.decrypt_block(got_ct[::-1])[::-1]
        else:
            cipher = Serpent(key)
            got_ct = cipher.encrypt_block(pt)
            got_pt = cipher.decrypt_block(got_ct)

        ok = (got_ct == expected) and (got_pt == pt)
        report.append(
            {
                "name": tv.name,
                "key": tv.key_hex,
                "plaintext": tv.plaintext_hex,
                "expected": tv.expected_ciphertext_hex,
                "actual": got_ct.hex().upper(),
                "decrypt_ok": got_pt == pt,
                "passed": ok,
            }
        )
    return report
