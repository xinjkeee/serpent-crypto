"""Режим работы блочного шифра CBC с дополнением PKCS#7 и генерацией случайного IV."""

from __future__ import annotations

import os
from typing import Tuple

from .serpent import Serpent

BLOCK_SIZE = Serpent.BLOCK_SIZE  # 16 байт (128 бит)


def xor_bytes(a: bytes, b: bytes) -> bytes:
    """Побитовый XOR двух байтовых строк одинаковой длины."""
    return bytes(x ^ y for x, y in zip(a, b))


def pkcs7_pad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    """Дополнение данных по стандарту PKCS#7 до кратности block_size.

    Если длина данных уже кратна block_size, добавляется полный блок из байтов block_size.
    """
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len


def pkcs7_unpad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    """Снятие дополнения PKCS#7 с проверкой корректности всех байтов дополнения."""
    if not data or len(data) % block_size != 0:
        raise ValueError("Некорректная длина дополненных данных.")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size:
        raise ValueError(f"Некорректное значение байта дополнения PKCS#7: {pad_len}.")
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Нарушена структура дополнения PKCS#7.")
    return data[:-pad_len]


def cbc_encrypt(plaintext: bytes, key: bytes, iv: bytes | None = None) -> Tuple[bytes, bytes]:
    """Шифрование произвольных данных в режиме CBC с дополнением PKCS#7.

    Возвращает кортеж (iv, ciphertext). Если iv не передан, генерируется
    криптостойкий случайный 16-байтный вектор через os.urandom.
    """
    if iv is None:
        iv = os.urandom(BLOCK_SIZE)
    elif len(iv) != BLOCK_SIZE:
        raise ValueError(f"Длина IV должна быть {BLOCK_SIZE} байт (получено {len(iv)}).")

    cipher = Serpent(key)
    padded = pkcs7_pad(plaintext, BLOCK_SIZE)
    out = bytearray()
    prev = iv

    for offset in range(0, len(padded), BLOCK_SIZE):
        block = padded[offset : offset + BLOCK_SIZE]
        encrypted = cipher.encrypt_block(xor_bytes(block, prev))
        out.extend(encrypted)
        prev = encrypted

    return iv, bytes(out)


def cbc_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    """Расшифрование данных в режиме CBC со снятием дополнения PKCS#7."""
    if len(iv) != BLOCK_SIZE:
        raise ValueError(f"Длина IV должна быть {BLOCK_SIZE} байт (получено {len(iv)}).")
    if not ciphertext or len(ciphertext) % BLOCK_SIZE != 0:
        raise ValueError("Длина шифртекста должна быть ненулевой и кратной 16 байтам.")

    cipher = Serpent(key)
    out = bytearray()
    prev = iv

    for offset in range(0, len(ciphertext), BLOCK_SIZE):
        block = ciphertext[offset : offset + BLOCK_SIZE]
        decrypted = xor_bytes(cipher.decrypt_block(block), prev)
        out.extend(decrypted)
        prev = block

    return pkcs7_unpad(bytes(out), BLOCK_SIZE)
