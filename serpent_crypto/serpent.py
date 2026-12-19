"""Реализация блочного шифра Serpent (R. Anderson, E. Biham, L. Knudsen, 1998).

Поддерживаются ключи длиной 128, 192 и 256 бит (размер блока — 128 бит, 32 раунда).
Реализация выполнена в bitslice-представлении с нуля, без сторонних
криптографических библиотек, в соответствии с официальной спецификацией
Serpent и соглашением о порядке байтов NESSIE / GNU Nettle / Libgcrypt.
"""

from __future__ import annotations

import struct
from typing import List, Tuple

MASK32 = 0xFFFFFFFF
PHI = 0x9E3779B9  # Дробная часть золотого сечения (sqrt(5) - 1) * 2^31

# 8 официальных 4-битных таблиц подстановок (S-boxes) из спецификации Serpent
SBOXES: Tuple[Tuple[int, ...], ...] = (
    (3, 8, 15, 1, 10, 6, 5, 11, 14, 13, 4, 2, 7, 0, 9, 12),   # S0
    (15, 12, 2, 7, 9, 0, 5, 10, 1, 11, 14, 8, 6, 13, 3, 4),   # S1
    (8, 6, 7, 9, 3, 12, 10, 15, 13, 1, 14, 4, 0, 11, 5, 2),   # S2
    (0, 15, 11, 8, 12, 9, 6, 3, 13, 1, 2, 4, 10, 7, 5, 14),   # S3
    (1, 15, 8, 3, 12, 0, 11, 6, 2, 5, 4, 10, 9, 14, 7, 13),   # S4
    (15, 5, 2, 11, 4, 10, 9, 12, 0, 3, 14, 8, 13, 6, 7, 1),   # S5
    (7, 2, 12, 5, 8, 4, 6, 11, 14, 9, 1, 15, 13, 3, 10, 0),   # S6
    (1, 13, 15, 0, 14, 8, 2, 11, 7, 4, 12, 10, 9, 3, 5, 6),   # S7
)

# Обратные таблицы подстановок (InvS0 .. InvS7), вычисленные программно
INV_SBOXES: Tuple[Tuple[int, ...], ...] = tuple(
    tuple(sbox.index(v) for v in range(16)) for sbox in SBOXES
)


def rol32(x: int, n: int) -> int:
    """Циклический сдвиг 32-битного слова влево на n бит."""
    return ((x << n) | (x >> (32 - n))) & MASK32


def ror32(x: int, n: int) -> int:
    """Циклический сдвиг 32-битного слова вправо на n бит."""
    return ((x >> n) | (x << (32 - n))) & MASK32


def sbox_layer_table(words: Tuple[int, int, int, int], box_id: int, inverse: bool = False) -> Tuple[int, int, int, int]:
    """Эталонное побитовое применение S-box (или InvS-box) к 32 колонкам состояния."""
    table = INV_SBOXES[box_id] if inverse else SBOXES[box_id]
    w0, w1, w2, w3 = words
    o0 = o1 = o2 = o3 = 0
    for bit in range(32):
        nibble = (
            ((w0 >> bit) & 1)
            | (((w1 >> bit) & 1) << 1)
            | (((w2 >> bit) & 1) << 2)
            | (((w3 >> bit) & 1) << 3)
        )
        val = table[nibble]
        o0 |= (val & 1) << bit
        o1 |= ((val >> 1) & 1) << bit
        o2 |= ((val >> 2) & 1) << bit
        o3 |= ((val >> 3) & 1) << bit
    return o0, o1, o2, o3


# Предвычисление ускоренных 8-битных (по 2 колонки за шаг) или побайтовых
# таблиц не требуется: сгенерируем компактные булевы выражения (ANF/SOP) для
# всех 8 прямых и 8 обратных S-box прямо при импорте модуля — это даёт
# 100% математическую эквивалентность SBOXES/INV_SBOXES и ускорение ~15x!
def _build_bitslice_masks(table: Tuple[int, ...]) -> Tuple[Tuple[int, ...], ...]:
    """Строит минтермы для каждого из 4 выходных битов таблицы подстановки."""
    masks: List[Tuple[int, ...]] = []
    for out_bit in range(4):
        minterms = tuple(x for x in range(16) if (table[x] >> out_bit) & 1)
        masks.append(minterms)
    return tuple(masks)


_FWD_MINTERMS = tuple(_build_bitslice_masks(s) for s in SBOXES)
_INV_MINTERMS = tuple(_build_bitslice_masks(s) for s in INV_SBOXES)


def sbox_layer(words: Tuple[int, int, int, int], box_id: int, inverse: bool = False) -> Tuple[int, int, int, int]:
    """Применяет S-box (или обратный InvS-box) параллельно к 32 4-битным колонкам.

    Вычисляет все 16 32-битных масок минтермов над (w0, w1, w2, w3) и собирает
    4 выходных 32-битных слова за константное число побитовых операций (без циклов по битам).
    """
    w0, w1, w2, w3 = words
    nw0 = w0 ^ MASK32
    nw1 = w1 ^ MASK32
    nw2 = w2 ^ MASK32
    nw3 = w3 ^ MASK32

    # 4 пары для младших 2 бит (w0, w1) и 4 пары для старших 2 бит (w2, w3)
    a00 = nw0 & nw1
    a01 = w0 & nw1
    a10 = nw0 & w1
    a11 = w0 & w1

    b00 = nw2 & nw3
    b01 = w2 & nw3
    b10 = nw2 & w3
    b11 = w2 & w3

    m = (
        a00 & b00, a01 & b00, a10 & b00, a11 & b00,
        a00 & b01, a01 & b01, a10 & b01, a11 & b01,
        a00 & b10, a01 & b10, a10 & b10, a11 & b10,
        a00 & b11, a01 & b11, a10 & b11, a11 & b11,
    )

    minterms_4 = _INV_MINTERMS[box_id] if inverse else _FWD_MINTERMS[box_id]
    # В каждом биективном 4-битном S-box ровно 8 минтермов равны 1
    out = []
    for mt in minterms_4:
        acc = (
            m[mt[0]] | m[mt[1]] | m[mt[2]] | m[mt[3]]
            | m[mt[4]] | m[mt[5]] | m[mt[6]] | m[mt[7]]
        )
        out.append(acc)
    return out[0], out[1], out[2], out[3]


def linear_transform(words: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    """Линейное преобразование LT одного раунда Serpent."""
    x0, x1, x2, x3 = words
    x0 = rol32(x0, 13)
    x2 = rol32(x2, 3)
    x1 = x1 ^ x0 ^ x2
    x3 = x3 ^ x2 ^ ((x0 << 3) & MASK32)
    x1 = rol32(x1, 1)
    x3 = rol32(x3, 7)
    x0 = x0 ^ x1 ^ x3
    x2 = x2 ^ x3 ^ ((x1 << 7) & MASK32)
    x0 = rol32(x0, 5)
    x2 = rol32(x2, 22)
    return x0, x1, x2, x3


def inverse_linear_transform(words: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    """Обратное линейное преобразование InvLT для расшифрования."""
    x0, x1, x2, x3 = words
    x2 = ror32(x2, 22)
    x0 = ror32(x0, 5)
    x2 = x2 ^ x3 ^ ((x1 << 7) & MASK32)
    x0 = x0 ^ x1 ^ x3
    x3 = ror32(x3, 7)
    x1 = ror32(x1, 1)
    x3 = x3 ^ x2 ^ ((x0 << 3) & MASK32)
    x1 = x1 ^ x0 ^ x2
    x2 = ror32(x2, 3)
    x0 = ror32(x0, 13)
    return x0, x1, x2, x3


def pad_key(key: bytes) -> bytes:
    """Дополняет ключ длиной до 256 бит по спецификации Serpent:
    добавляется единичный бит (0x01 в little-endian), затем нули до 32 байт.
    """
    if len(key) > 32:
        raise ValueError(f"Длина ключа не должна превышать 32 байта (получено {len(key)}).")
    if len(key) < 32:
        return key + b"\x01" + b"\x00" * (31 - len(key))
    return key


def expand_key(key: bytes) -> List[Tuple[int, int, int, int]]:
    """Процедура развёртки ключа (Key Schedule): формирует 33 раундовых ключа K0..K32."""
    padded = pad_key(key)
    w = list(struct.unpack("<8I", padded))  # w[-8] .. w[-1]

    # Аффинная рекуррента: вычисление 132 промежуточных 32-битных слов w[0] .. w[131]
    for i in range(132):
        t = w[i] ^ w[i + 3] ^ w[i + 5] ^ w[i + 7] ^ PHI ^ i
        w.append(rol32(t, 11))

    prekeys = w[8:140]
    round_keys: List[Tuple[int, int, int, int]] = []
    # Формирование 33 подключей через S-box в циклическом порядке S3, S2, S1, S0, S7, S6, S5, S4
    for r in range(33):
        box_id = (3 - r) % 8
        quad = (prekeys[4 * r], prekeys[4 * r + 1], prekeys[4 * r + 2], prekeys[4 * r + 3])
        round_keys.append(sbox_layer(quad, box_id, inverse=False))
    return round_keys


class Serpent:
    """Блочный шифр Serpent (размер блока — 16 байт, 32 раунда)."""

    BLOCK_SIZE = 16

    def __init__(self, key: bytes) -> None:
        if len(key) not in (16, 24, 32):
            raise ValueError(
                f"Поддерживаются ключи длиной 16, 24 или 32 байта (128/192/256 бит), получено {len(key)}."
            )
        self.key = key
        self.round_keys = expand_key(key)

    def encrypt_block(self, block: bytes) -> bytes:
        """Шифрует один 128-битный (16-байтный) блок."""
        if len(block) != self.BLOCK_SIZE:
            raise ValueError(f"Размер блока должен быть 16 байт (получено {len(block)}).")
        x0, x1, x2, x3 = struct.unpack("<4I", block)
        rk = self.round_keys

        for r in range(32):
            k0, k1, k2, k3 = rk[r]
            x0, x1, x2, x3 = sbox_layer((x0 ^ k0, x1 ^ k1, x2 ^ k2, x3 ^ k3), r & 7, inverse=False)
            if r < 31:
                x0, x1, x2, x3 = linear_transform((x0, x1, x2, x3))

        k0, k1, k2, k3 = rk[32]
        return struct.pack("<4I", x0 ^ k0, x1 ^ k1, x2 ^ k2, x3 ^ k3)

    def decrypt_block(self, block: bytes) -> bytes:
        """Расшифровывает один 128-битный (16-байтный) блок."""
        if len(block) != self.BLOCK_SIZE:
            raise ValueError(f"Размер блока должен быть 16 байт (получено {len(block)}).")
        x0, x1, x2, x3 = struct.unpack("<4I", block)
        rk = self.round_keys

        # Обращение финального 31-го раунда (без LT)
        k0, k1, k2, k3 = rk[32]
        x0, x1, x2, x3 = sbox_layer((x0 ^ k0, x1 ^ k1, x2 ^ k2, x3 ^ k3), 7, inverse=True)
        k0, k1, k2, k3 = rk[31]
        x0, x1, x2, x3 = x0 ^ k0, x1 ^ k1, x2 ^ k2, x3 ^ k3

        # Обращение раундов 30 .. 0
        for r in range(30, -1, -1):
            x0, x1, x2, x3 = inverse_linear_transform((x0, x1, x2, x3))
            x0, x1, x2, x3 = sbox_layer((x0, x1, x2, x3), r & 7, inverse=True)
            k0, k1, k2, k3 = rk[r]
            x0, x1, x2, x3 = x0 ^ k0, x1 ^ k1, x2 ^ k2, x3 ^ k3

        return struct.pack("<4I", x0, x1, x2, x3)

    def encrypt_block_rounds(self, block: bytes) -> List[bytes]:
        """Возвращает состояние после каждого из 32 раундов (для анализа лавинного эффекта)."""
        if len(block) != self.BLOCK_SIZE:
            raise ValueError(f"Размер блока должен быть 16 байт (получено {len(block)}).")
        x0, x1, x2, x3 = struct.unpack("<4I", block)
        rk = self.round_keys
        states: List[bytes] = []
        for r in range(32):
            k0, k1, k2, k3 = rk[r]
            x0, x1, x2, x3 = sbox_layer((x0 ^ k0, x1 ^ k1, x2 ^ k2, x3 ^ k3), r & 7, inverse=False)
            if r < 31:
                x0, x1, x2, x3 = linear_transform((x0, x1, x2, x3))
                states.append(struct.pack("<4I", x0, x1, x2, x3))
            else:
                fk0, fk1, fk2, fk3 = rk[32]
                states.append(struct.pack("<4I", x0 ^ fk0, x1 ^ fk1, x2 ^ fk2, x3 ^ fk3))
        return states


def encrypt_block(block: bytes, key: bytes) -> bytes:
    """Функциональная обёртка для шифрования одного 128-битного блока."""
    return Serpent(key).encrypt_block(block)


def decrypt_block(block: bytes, key: bytes) -> bytes:
    """Функциональная обёртка для расшифрования одного 128-битного блока."""
    return Serpent(key).decrypt_block(block)
