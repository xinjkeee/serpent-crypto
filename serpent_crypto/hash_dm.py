"""Криптографическая хеш-функция Дэвиса — Мейера на базе Serpent-128,
конструкция HMAC и защита файлов по схеме Encrypt-then-MAC.
"""

from __future__ import annotations

import os
import struct
from pathlib import Path

from .modes import cbc_decrypt, cbc_encrypt, xor_bytes
from .serpent import Serpent

# Размер блока сообщения m_i равен размеру ключа Serpent-128 (16 байт = 128 бит)
HASH_BLOCK_SIZE = 16
HASH_DIGEST_SIZE = 16

# Фиксированный начальный вектор H_0 (128 бит) — Nothing-Up-My-Sleeve константа
# (дробные части квадратных корней первых четырёх простых чисел: sqrt(2), sqrt(3), sqrt(5), sqrt(7))
DM_IV = bytes.fromhex("6A09E667BB67AE853C6EF372A54FF53A")

# Заголовок защищённого контейнера файла (Encrypt-then-MAC)
FILE_MAGIC = b"SRPT"
FILE_VERSION = b"\x01"
HEADER_SIZE = len(FILE_MAGIC) + len(FILE_VERSION)  # 5 байт


class IntegrityError(Exception):
    """Исключение, выбрасываемое при нарушении целостности зашифрованных данных."""


def constant_time_equal(a: bytes, b: bytes) -> bool:
    """Сравнение байтовых строк за константное время (защита от timing-атак)."""
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0


def _merkle_damgard_pad(message: bytes, block_size: int = HASH_BLOCK_SIZE) -> bytes:
    """Дополнение сообщения по схеме Меркла — Дамгора (Merkle–Damgård strengthening).

    Добавляется бит '1' (байт 0x80), затем нулевые байты до остатка (block_size - 8)
    по модулю block_size, и в конце 64-битная длина исходного сообщения в битах (big-endian).
    """
    bit_len = len(message) * 8
    padded = bytearray(message)
    padded.append(0x80)
    while (len(padded) + 8) % block_size != 0:
        padded.append(0x00)
    padded.extend(struct.pack(">Q", bit_len))
    return bytes(padded)


def davies_meyer_hash(message: bytes, iv: bytes = DM_IV) -> bytes:
    """Вычисляет 128-битный криптографический хеш по схеме Дэвиса — Мейера.

    Формула сжатия на каждом 128-битном блоке m_i:
        H_i = E_{m_i}(H_{i-1}) XOR H_{i-1},
    где E_k(x) — шифрование одного блока алгоритмом Serpent-128 на ключе k = m_i.
    """
    if len(iv) != HASH_DIGEST_SIZE:
        raise ValueError(f"Длина начального вектора H_0 должна быть {HASH_DIGEST_SIZE} байт.")

    padded = _merkle_damgard_pad(message, HASH_BLOCK_SIZE)
    h = iv

    for offset in range(0, len(padded), HASH_BLOCK_SIZE):
        m_i = padded[offset : offset + HASH_BLOCK_SIZE]
        encrypted = Serpent(m_i).encrypt_block(h)
        h = xor_bytes(encrypted, h)

    return h


def hmac_dm(key: bytes, message: bytes) -> bytes:
    """Вычисляет код аутентификации сообщения HMAC (RFC 2104) на базе davies_meyer_hash.

    HMAC(K, m) = H((K' XOR opad) || H((K' XOR ipad) || m)),
    где размер блока B = 16 байт (128 бит).
    """
    block_size = HASH_BLOCK_SIZE
    if len(key) > block_size:
        key_prime = davies_meyer_hash(key)
    else:
        key_prime = key
    key_prime = key_prime + b"\x00" * (block_size - len(key_prime))

    ipad = bytes(b ^ 0x36 for b in key_prime)
    opad = bytes(b ^ 0x5C for b in key_prime)

    inner = davies_meyer_hash(ipad + message)
    return davies_meyer_hash(opad + inner)


def _derive_mac_key(enc_key: bytes) -> bytes:
    """Выводит отдельный 128-битный ключ аутентификации из ключа шифрования (key separation)."""
    return davies_meyer_hash(enc_key + b"|SERPENT-ETM-MAC-KEY|")


def encrypt_bytes_etm(plaintext: bytes, key: bytes, iv: bytes | None = None) -> bytes:
    """Шифрование и аутентификация байтов по схеме Encrypt-then-MAC.

    Формат контейнера:
        MAGIC (4 байта: b'SRPT') || VERSION (1 байт: 0x01)
        || IV (16 байт) || CIPHERTEXT (N байт) || HMAC_TAG (16 байт)
    """
    iv_used, ciphertext = cbc_encrypt(plaintext, key, iv=iv)
    payload = FILE_MAGIC + FILE_VERSION + iv_used + ciphertext
    mac_key = _derive_mac_key(key)
    tag = hmac_dm(mac_key, payload)
    return payload + tag


def decrypt_bytes_etm(blob: bytes, key: bytes) -> bytes:
    """Проверка целостности (HMAC) и расшифрование контейнера Encrypt-then-MAC.

    При любом изменении заголовка, IV, шифртекста или тега выбрасывает IntegrityError
    до начала расшифрования.
    """
    min_len = HEADER_SIZE + Serpent.BLOCK_SIZE * 2 + HASH_DIGEST_SIZE
    if len(blob) < min_len:
        raise IntegrityError("Повреждённый контейнер: размер файла меньше минимально допустимого.")

    payload = blob[:-HASH_DIGEST_SIZE]
    received_tag = blob[-HASH_DIGEST_SIZE:]

    mac_key = _derive_mac_key(key)
    expected_tag = hmac_dm(mac_key, payload)

    if not constant_time_equal(received_tag, expected_tag):
        raise IntegrityError(
            "ОШИБКА ЦЕЛОСТНОСТИ: тег HMAC не совпадает! "
            "Зашифрованный файл был повреждён или изменён (либо указан неверный ключ)."
        )

    if payload[: len(FILE_MAGIC)] != FILE_MAGIC or payload[len(FILE_MAGIC) : HEADER_SIZE] != FILE_VERSION:
        raise IntegrityError("Неизвестный формат или версия контейнера.")

    iv = payload[HEADER_SIZE : HEADER_SIZE + Serpent.BLOCK_SIZE]
    ciphertext = payload[HEADER_SIZE + Serpent.BLOCK_SIZE :]
    return cbc_decrypt(ciphertext, key, iv)


def encrypt_file(input_path: str | Path, output_path: str | Path, key: bytes) -> dict:
    """Шифрует произвольный файл (текст, изображение, архив) в защищённый контейнер."""
    in_path = Path(input_path)
    out_path = Path(output_path)
    data = in_path.read_bytes()
    encrypted = encrypt_bytes_etm(data, key)
    out_path.write_bytes(encrypted)
    return {
        "input_file": str(in_path),
        "output_file": str(out_path),
        "plain_size": len(data),
        "encrypted_size": len(encrypted),
        "plain_hash_dm": davies_meyer_hash(data).hex().upper(),
        "iv_hex": encrypted[HEADER_SIZE : HEADER_SIZE + 16].hex().upper(),
        "hmac_tag_hex": encrypted[-HASH_DIGEST_SIZE:].hex().upper(),
    }


def decrypt_file(input_path: str | Path, output_path: str | Path, key: bytes) -> dict:
    """Проверяет целостность контейнера и расшифровывает файл."""
    in_path = Path(input_path)
    out_path = Path(output_path)
    blob = in_path.read_bytes()
    plaintext = decrypt_bytes_etm(blob, key)
    out_path.write_bytes(plaintext)
    return {
        "input_file": str(in_path),
        "output_file": str(out_path),
        "decrypted_size": len(plaintext),
        "decrypted_hash_dm": davies_meyer_hash(plaintext).hex().upper(),
    }
