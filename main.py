#!/usr/bin/env python3
"""Консольный интерфейс (CLI) программного комплекса Serpent-128 + CBC + Davies–Meyer HMAC."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from serpent_crypto.avalanche import measure_key_avalanche, measure_plaintext_avalanche
from serpent_crypto.hash_dm import (
    IntegrityError,
    davies_meyer_hash,
    decrypt_file,
    encrypt_file,
    hmac_dm,
)
from serpent_crypto.test_vectors import verify_test_vectors


def _parse_key(key_hex: str) -> bytes:
    try:
        key = bytes.fromhex(key_hex)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Ключ должен быть задан в hex-формате: {exc}") from exc
    if len(key) not in (16, 24, 32):
        raise argparse.ArgumentTypeError(
            f"Длина ключа должна составлять 16, 24 или 32 байта (32/48/64 hex-символа), получено {len(key)} байт."
        )
    return key


def cmd_encrypt(args: argparse.Namespace) -> int:
    key = _parse_key(args.key)
    info = encrypt_file(args.input, args.output, key)
    print(f"[OK] Файл успешно зашифрован (Serpent-{len(key)*8}-CBC + Encrypt-then-MAC)")
    print(f"  Исходный файл   : {info['input_file']} ({info['plain_size']} байт)")
    print(f"  Выходной файл   : {info['output_file']} ({info['encrypted_size']} байт)")
    print(f"  IV (128 бит)    : {info['iv_hex']}")
    print(f"  HMAC-DM тег     : {info['hmac_tag_hex']}")
    print(f"  DM-хеш исходного: {info['plain_hash_dm']}")
    return 0


def cmd_decrypt(args: argparse.Namespace) -> int:
    key = _parse_key(args.key)
    try:
        info = decrypt_file(args.input, args.output, key)
    except IntegrityError as err:
        print(f"[ОШИБКА] {err}", file=sys.stderr)
        return 2
    print("[OK] Проверка целостности (HMAC-DM) пройдена. Файл успешно расшифрован.")
    print(f"  Зашифрованный файл : {info['input_file']}")
    print(f"  Восстановленный    : {info['output_file']} ({info['decrypted_size']} байт)")
    print(f"  DM-хеш результата  : {info['decrypted_hash_dm']}")
    return 0


def cmd_hash(args: argparse.Namespace) -> int:
    data = Path(args.input).read_bytes()
    digest = davies_meyer_hash(data).hex().upper()
    print(f"Davies-Meyer(Serpent-128) [{args.input}]: {digest}")
    if args.key:
        key = _parse_key(args.key)
        mac = hmac_dm(key, data).hex().upper()
        print(f"HMAC-DM-Serpent           [{args.input}]: {mac}")
    return 0


def cmd_test_vectors(_args: argparse.Namespace) -> int:
    results = verify_test_vectors()
    all_ok = True
    print("=== Проверка официальных тестовых векторов Serpent ===")
    for idx, r in enumerate(results, 1):
        status = "PASS" if r["passed"] else "FAIL"
        all_ok = all_ok and r["passed"]
        print(f"[{status}] #{idx}: {r['name']}")
        print(f"       Key     : {r['key']}")
        print(f"       Plain   : {r['plaintext']}")
        print(f"       Expected: {r['expected']}")
        print(f"       Actual  : {r['actual']} (decrypt_ok={r['decrypt_ok']})")
    print(f"\nИтог: {sum(1 for r in results if r['passed'])}/{len(results)} векторов пройдено.")
    return 0 if all_ok else 1


def cmd_avalanche(_args: argparse.Namespace) -> int:
    key = bytes.fromhex("000102030405060708090A0B0C0D0E0F")
    plaintext = bytes.fromhex("00112233445566778899AABBCCDDEEFF")

    pt_res = measure_plaintext_avalanche(key, plaintext)
    key_res = measure_key_avalanche(key, plaintext)

    print("=== Исследование лавинного эффекта Serpent-128 ===")
    print(f"Базовый ключ        : {pt_res['key']}")
    print(f"Базовый открытый бл.: {pt_res['base_plaintext']}")
    print(f"Базовый шифртекст   : {pt_res['base_ciphertext']}\n")

    print("1) Изменение 1 бита в открытом тексте (выборка по позициям):")
    for pos in (0, 7, 31, 63, 95, 127):
        d = pt_res["details"][pos]
        print(f"   Бит {pos:3d}: изменилось {d['changed_bits']:2d}/128 бит ({d['percent']:5.2f}%) -> {d['mod_ct']}")
    print(
        f"   Среднее по всем 128 битам: {pt_res['avg_changed_bits']:.2f}/128 бит "
        f"({pt_res['avg_percent']:.2f}%), min={pt_res['min_changed_bits']}, max={pt_res['max_changed_bits']}\n"
    )

    print("2) Изменение 1 бита в ключе (выборка по позициям):")
    for pos in (0, 7, 31, 63, 95, 127):
        d = key_res["details"][pos]
        print(f"   Бит {pos:3d}: изменилось {d['changed_bits']:2d}/128 бит ({d['percent']:5.2f}%) -> {d['mod_ct']}")
    print(
        f"   Среднее по всем 128 битам: {key_res['avg_changed_bits']:.2f}/128 бит "
        f"({key_res['avg_percent']:.2f}%), min={key_res['min_changed_bits']}, max={key_res['max_changed_bits']}"
    )
    return 0


def cmd_demo_tamper(args: argparse.Namespace) -> int:
    key = _parse_key(args.key)
    enc_path = Path(args.input)
    tampered_path = enc_path.with_suffix(enc_path.suffix + ".tampered")
    out_path = enc_path.with_suffix(".recovered")

    data = bytearray(enc_path.read_bytes())
    target_idx = min(25, len(data) - 17)
    old_byte = data[target_idx]
    data[target_idx] ^= 0x01
    tampered_path.write_bytes(bytes(data))

    print(f"=== Демонстрация контроля целостности (Encrypt-then-MAC) ===")
    print(f"Исходный контейнер : {enc_path}")
    print(f"Модифицированный   : {tampered_path}")
    print(f"Изменён 1 байт по смещению {target_idx}: 0x{old_byte:02X} -> 0x{data[target_idx]:02X}")
    print("Попытка расшифрования повреждённого файла...")
    try:
        decrypt_file(tampered_path, out_path, key)
        print("[ОШИБКА] Повреждение не обнаружено!")
        return 1
    except IntegrityError as err:
        print(f"[ОБНАРУЖЕНО] {err}")
        return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Криптографический комплекс на базе Serpent-128 (CBC + Davies–Meyer HMAC)."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_enc = sub.add_parser("encrypt", help="Зашифровать файл (CBC + Encrypt-then-MAC)")
    p_enc.add_argument("-i", "--input", required=True, help="Путь к исходному файлу")
    p_enc.add_argument("-o", "--output", required=True, help="Путь к зашифрованному файлу")
    p_enc.add_argument("-k", "--key", required=True, help="Ключ в hex (32/48/64 символа)")
    p_enc.set_defaults(func=cmd_encrypt)

    p_dec = sub.add_parser("decrypt", help="Проверить целостность и расшифровать файл")
    p_dec.add_argument("-i", "--input", required=True, help="Путь к зашифрованному файлу")
    p_dec.add_argument("-o", "--output", required=True, help="Путь к расшифрованному файлу")
    p_dec.add_argument("-k", "--key", required=True, help="Ключ в hex (32/48/64 символа)")
    p_dec.set_defaults(func=cmd_decrypt)

    p_hash = sub.add_parser("hash", help="Вычислить Davies–Meyer хеш (и опционально HMAC) файла")
    p_hash.add_argument("-i", "--input", required=True, help="Путь к файлу")
    p_hash.add_argument("-k", "--key", required=False, help="Опциональный ключ для HMAC (hex)")
    p_hash.set_defaults(func=cmd_hash)

    p_tv = sub.add_parser("test-vectors", help="Запустить проверку официальных Test Vectors")
    p_tv.set_defaults(func=cmd_test_vectors)

    p_av = sub.add_parser("avalanche", help="Провести исследование лавинного эффекта")
    p_av.set_defaults(func=cmd_avalanche)

    p_tp = sub.add_parser("demo-tamper", help="Показать обнаружение изменения 1 байта в шифртексте")
    p_tp.add_argument("-i", "--input", required=True, help="Путь к зашифрованному файлу")
    p_tp.add_argument("-k", "--key", required=True, help="Ключ в hex")
    p_tp.set_defaults(func=cmd_demo_tamper)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
