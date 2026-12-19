# Криптографический комплекс на базе блочного шифра Serpent-128

Реализация блочного шифра **Serpent** (финалист конкурса AES, авторы: R. Anderson, E. Biham, L. Knudsen, 1998) на чистом Python без использования сторонних криптографических библиотек.

## Возможности
- **Блочный шифр Serpent** (`serpent_crypto/serpent.py`): развёртка 33 раундовых ключей (`Key Schedule`), 32 раунда шифрования/расшифрования (поддержка ключей 128/192/256 бит, по умолчанию 128 бит), ускоренный bitslice-слой S-box, проверка по официальным векторам NESSIE / AES KAT / Libgcrypt.
- **Режим CBC + PKCS#7** (`serpent_crypto/modes.py`): генерация случайного 128-битного IV (`os.urandom`), шифрование и расшифрование произвольных файлов (текст, изображения, архивы).
- **Хеш-функция Дэвиса — Мейера и HMAC** (`serpent_crypto/hash_dm.py`): построение 128-битной хеш-функции по формуле $H_i = E_{m_i}(H_{i-1}) \oplus H_{i-1}$ с дополнением длины по схеме Меркла — Дамгора (Merkle–Damgård strengthening), конструкция HMAC (RFC 2104) и схема защиты файлов **Encrypt-then-MAC**.
- **Исследование лавинного эффекта** (`serpent_crypto/avalanche.py`): замер изменения бит шифртекста при инверсии 1 бита в открытом тексте и в ключе.

## Структура проекта
```text
.
├── main.py                      # Консольный интерфейс (CLI)
├── serpent_crypto/
│   ├── __init__.py
│   ├── serpent.py               # Ядро шифра Serpent (Key Schedule, S-box, LT, InvLT)
│   ├── modes.py                 # Режим CBC и дополнение PKCS#7
│   ├── hash_dm.py               # Хеш Дэвиса — Мейера, HMAC, Encrypt-then-MAC для файлов
│   ├── avalanche.py             # Исследование лавинного эффекта
│   └── test_vectors.py          # Официальные тестовые векторы (NESSIE / AES KAT)
├── tests/
│   └── test_all.py              # Автоматические модульные и интеграционные тесты
├── sample_files/                # Тестовые файлы (текст, PNG-изображение, ZIP-архив)
└── report/                      # Исходные иллюстрации и отчёт (.docx / .pdf)
```

## Требования
- Python 3.10+ (используется исключительно стандартная библиотека Python).

## Инструкция по запуску

### 1. Запуск всех тестов
```bash
python3 -m unittest discover -s tests -v
```

### 2. Проверка официальных тестовых векторов (Test Vectors)
```bash
python3 main.py test-vectors
```

### 3. Шифрование и расшифрование файла (с контролем целостности Encrypt-then-MAC)
```bash
python3 main.py encrypt -i sample_files/document.txt -o document.srpt -k 000102030405060708090A0B0C0D0E0F
python3 main.py decrypt -i document.srpt -o document_decrypted.txt -k 000102030405060708090A0B0C0D0E0F
```

### 4. Вычисление хеша Дэвиса — Мейера и HMAC
```bash
python3 main.py hash -i sample_files/document.txt -k 000102030405060708090A0B0C0D0E0F
```

### 5. Исследование лавинного эффекта
```bash
python3 main.py avalanche
```

### 6. Демонстрация обнаружения повреждения файла (изменение 1 байта)
```bash
python3 main.py demo-tamper -i document.srpt -k 000102030405060708090A0B0C0D0E0F
```
