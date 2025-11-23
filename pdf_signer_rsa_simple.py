# pdf_signer_rsa_simple.py
# Учебная подпись PDF "самодельным RSA".
# Важно: это НЕ промышленная криптография, а учебный пример.

import argparse
import hashlib
import json
import random
from math import gcd


# ---------- 1) Математика RSA ----------

def is_prime(n):
    """Очень простая проверка простоты (подходит для маленьких чисел)."""
    if n < 2:
        return False
    for x in range(2, int(n ** 0.5) + 1):
        if n % x == 0:
            return False
    return True


def generate_prime(a=1000, b=5000):
    """Берём случайное простое число в диапазоне [a, b]."""
    while True:
        p = random.randint(a, b)
        if is_prime(p):
            return p


def extended_gcd(a, b):
    """Расширенный алгоритм Евклида."""
    if b == 0:
        return a, 1, 0
    g, x1, y1 = extended_gcd(b, a % b)
    x = y1
    y = x1 - (a // b) * y1
    return g, x, y


def mod_inverse(a, m):
    """Находим a^-1 mod m."""
    g, x, _ = extended_gcd(a, m)
    if g != 1:
        return None
    return x % m


def generate_keys():
    """
    Генерим RSA-ключи:
    public: (e, n)
    private: (d, n)
    """
    p = generate_prime()
    q = generate_prime()
    while q == p:
        q = generate_prime()

    n = p * q
    phi = (p - 1) * (q - 1)

    # выбираем e взаимно простое с phi
    e = 65537
    if gcd(e, phi) != 1:
        # если вдруг не подошло (редко), ищем другое маленькое e
        e = 3
        while gcd(e, phi) != 1:
            e += 2

    d = mod_inverse(e, phi)

    return {
        "public": {"e": e, "n": n},
        "private": {"d": d, "n": n},
        "extra": {"p": p, "q": q, "phi": phi}
    }


# ---------- 2) Хеш файла ----------

def file_hash_int(path):
    """
    Считаем SHA256(pdf) и переводим в большое число.
    """
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(8192)
            if not chunk:
                break
            h.update(chunk)

    digest_bytes = h.digest()
    digest_int = int.from_bytes(digest_bytes, "big")
    return digest_int


# ---------- 3) Подпись и проверка ----------

def sign_file(pdf_path, private_key, sig_path):
    """
    Подписываем файл:
    signature = hash^d mod n
    """
    d = private_key["d"]
    n = private_key["n"]

    h_int = file_hash_int(pdf_path)
    sig_int = pow(h_int, d, n)

    data = {
        "pdf_name": pdf_path,
        "signature": sig_int,
        "public_key": {
            "e": KEYS["public"]["e"],
            "n": KEYS["public"]["n"]
        }
    }

    with open(sig_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)

    print("Файл подписан!")
    print("PDF:", pdf_path)
    print("SIG:", sig_path)


def verify_file(pdf_path, sig_path):
    """
    Проверяем:
    hash == signature^e mod n ?
    """
    with open(sig_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    sig_int = data["signature"]
    e = data["public_key"]["e"]
    n = data["public_key"]["n"]

    h_int = file_hash_int(pdf_path)
    check_int = pow(sig_int, e, n)

    if check_int == h_int % n:
        print("Подпись ВЕРНА ✅")
        print("Файл не изменяли после подписи.")
        return True
    else:
        print("Подпись НЕВЕРНА ❌")
        print("Либо файл изменён, либо подпись чужая.")
        return False


# ---------- 4) CLI ----------

def save_keys(keys, path="keys.json"):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(keys, f, indent=2, ensure_ascii=False)


def load_keys(path="keys.json"):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def main():
    parser = argparse.ArgumentParser(description="Учебная подпись PDF на самодельном RSA")
    sub = parser.add_subparsers(dest="cmd")

    sub.add_parser("genkeys", help="сгенерировать ключи")

    p_sign = sub.add_parser("sign", help="подписать PDF")
    p_sign.add_argument("pdf")
    p_sign.add_argument("--keys", default="keys.json")
    p_sign.add_argument("--out", default=None)

    p_ver = sub.add_parser("verify", help="проверить подпись PDF")
    p_ver.add_argument("pdf")
    p_ver.add_argument("sig")

    args = parser.parse_args()

    global KEYS

    if args.cmd == "genkeys":
        KEYS = generate_keys()
        save_keys(KEYS)
        print("Ключи сохранены в keys.json")
        print("Публичный ключ:", KEYS["public"])
        print("Приватный ключ:", KEYS["private"])

    elif args.cmd == "sign":
        KEYS = load_keys(args.keys)

        if args.out is None:
            args.out = args.pdf.replace(".pdf", ".sig.json")

        sign_file(args.pdf, KEYS["private"], args.out)

    elif args.cmd == "verify":
        verify_file(args.pdf, args.sig)

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
