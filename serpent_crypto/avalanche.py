"""Исследование лавинного эффекта (Avalanche Effect) для блочного шифра Serpent-128."""

from __future__ import annotations

from typing import Dict, List, Tuple

from .serpent import Serpent


def hamming_distance_bits(a: bytes, b: bytes) -> int:
    """Возвращает количество различающихся бит между двумя байтовыми последовательностями."""
    return sum((x ^ y).bit_count() for x, y in zip(a, b))


def flip_bit(data: bytes, bit_index: int) -> bytes:
    """Инвертирует один бит с индексом bit_index (0 — старший бит байта 0)."""
    buf = bytearray(data)
    byte_idx = bit_index // 8
    bit_in_byte = 7 - (bit_index % 8)
    buf[byte_idx] ^= 1 << bit_in_byte
    return bytes(buf)


def measure_plaintext_avalanche(
    key: bytes,
    plaintext: bytes,
    bit_positions: List[int] | None = None,
) -> Dict:
    """Измеряет лавинный эффект при инверсии 1 бита в открытом тексте."""
    if bit_positions is None:
        bit_positions = list(range(128))
    cipher = Serpent(key)
    base_ct = cipher.encrypt_block(plaintext)
    results = []
    for pos in bit_positions:
        mod_pt = flip_bit(plaintext, pos)
        mod_ct = cipher.encrypt_block(mod_pt)
        diff = hamming_distance_bits(base_ct, mod_ct)
        results.append(
            {
                "bit_pos": pos,
                "changed_bits": diff,
                "percent": (diff / 128.0) * 100.0,
                "base_ct": base_ct.hex().upper(),
                "mod_ct": mod_ct.hex().upper(),
            }
        )
    avg_bits = sum(r["changed_bits"] for r in results) / len(results)
    return {
        "base_plaintext": plaintext.hex().upper(),
        "key": key.hex().upper(),
        "base_ciphertext": base_ct.hex().upper(),
        "trials": len(results),
        "avg_changed_bits": avg_bits,
        "avg_percent": (avg_bits / 128.0) * 100.0,
        "min_changed_bits": min(r["changed_bits"] for r in results),
        "max_changed_bits": max(r["changed_bits"] for r in results),
        "details": results,
    }


def measure_key_avalanche(
    key: bytes,
    plaintext: bytes,
    bit_positions: List[int] | None = None,
) -> Dict:
    """Измеряет лавинный эффект при инверсии 1 бита в 128-битном ключе."""
    if bit_positions is None:
        bit_positions = list(range(len(key) * 8))
    base_ct = Serpent(key).encrypt_block(plaintext)
    results = []
    for pos in bit_positions:
        mod_key = flip_bit(key, pos)
        mod_ct = Serpent(mod_key).encrypt_block(plaintext)
        diff = hamming_distance_bits(base_ct, mod_ct)
        results.append(
            {
                "bit_pos": pos,
                "changed_bits": diff,
                "percent": (diff / 128.0) * 100.0,
                "base_ct": base_ct.hex().upper(),
                "mod_ct": mod_ct.hex().upper(),
            }
        )
    avg_bits = sum(r["changed_bits"] for r in results) / len(results)
    return {
        "plaintext": plaintext.hex().upper(),
        "base_key": key.hex().upper(),
        "base_ciphertext": base_ct.hex().upper(),
        "trials": len(results),
        "avg_changed_bits": avg_bits,
        "avg_percent": (avg_bits / 128.0) * 100.0,
        "min_changed_bits": min(r["changed_bits"] for r in results),
        "max_changed_bits": max(r["changed_bits"] for r in results),
        "details": results,
    }


def measure_round_by_round_avalanche(key: bytes, plaintext: bytes) -> Tuple[List[float], List[float]]:
    """Возвращает средний процент изменившихся бит по раундам 1..32
    для изменения 1 бита в открытом тексте и 1 бита в ключе (усреднение по 32 битам).
    """
    cipher = Serpent(key)
    base_rounds = cipher.encrypt_block_rounds(plaintext)

    pt_round_sums = [0.0] * 32
    key_round_sums = [0.0] * 32
    sample_bits = [i * 4 for i in range(32)]

    for pos in sample_bits:
        mod_pt_rounds = cipher.encrypt_block_rounds(flip_bit(plaintext, pos))
        mod_key_rounds = Serpent(flip_bit(key, pos)).encrypt_block_rounds(plaintext)
        for r in range(32):
            pt_round_sums[r] += hamming_distance_bits(base_rounds[r], mod_pt_rounds[r])
            key_round_sums[r] += hamming_distance_bits(base_rounds[r], mod_key_rounds[r])

    pt_pct = [(s / len(sample_bits) / 128.0) * 100.0 for s in pt_round_sums]
    key_pct = [(s / len(sample_bits) / 128.0) * 100.0 for s in key_round_sums]
    return pt_pct, key_pct
