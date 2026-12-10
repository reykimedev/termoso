#!/usr/bin/env python3
"""Make the test vectors for labterm-crypto's password module, independently of the Rust code.

Run from anywhere, with Python `cryptography` and `argon2-cffi` installed:

    python3 -m venv /tmp/vec && /tmp/vec/bin/pip install cryptography argon2-cffi
    /tmp/vec/bin/python crates/labterm-crypto/src/password/make_vectors.py \
        > crates/labterm-crypto/src/password/vectors.txt

One vector per line, space separated, all bytes in hex:
purpose password (- when empty) salt_p salt_a iterations m_cost t_cost p_cost a b key

With --opaque-ksf it prints the OPAQUE suite 2 key stretching vector instead (input and output,
48 bytes each, zero salts, fixed costs; see opaque2.rs):

    /tmp/vec/bin/python crates/labterm-crypto/src/password/make_vectors.py --opaque-ksf \
        > crates/labterm-crypto/src/opaque2/ksf_vector.txt
"""

import sys

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

CASES = [
    # purpose, password, salt_p, salt_a, iterations, m_cost KiB, t_cost, p_cost
    ("local-secrets", b"correct horse battery staple", bytes(range(32)), bytes(range(0xA0, 0xB0)), 210_000, 64 * 1024, 3, 1),
    ("web-lock", "pässwörd ☃".encode(), bytes([0x5A] * 32), bytes([0xC3] * 16), 300_000, 19 * 1024, 2, 2),
    ("backup", b"", bytes(range(0x40, 0x60)), bytes(range(0x10)), 210_000, 32 * 1024, 1, 4),
]


def main() -> None:
    for purpose, password, salt_p, salt_a, iterations, m, t, p in CASES:
        a = PBKDF2HMAC(hashes.SHA512(), 64, salt_p, iterations).derive(password)
        b = hash_secret_raw(password, salt_a, time_cost=t, memory_cost=m, parallelism=p, hash_len=32, type=Type.ID, version=19)
        info = f"labterm/v2/password/{purpose}".encode()
        key = HKDF(hashes.SHA384(), 32, salt_p, info).derive(a + b)
        print(purpose, password.hex() or "-", salt_p.hex(), salt_a.hex(), iterations, m, t, p, a.hex(), b.hex(), key.hex())


def opaque_ksf() -> None:
    oprf_output = bytes(range(48))
    a = PBKDF2HMAC(hashes.SHA512(), 64, bytes(32), 210_000).derive(oprf_output)
    b = hash_secret_raw(oprf_output, bytes(16), time_cost=3, memory_cost=64 * 1024, parallelism=1, hash_len=32, type=Type.ID, version=19)
    out = HKDF(hashes.SHA384(), 48, bytes(32), b"labterm/v2/password/opaque").derive(a + b)
    print(oprf_output.hex(), out.hex())


if __name__ == "__main__":
    opaque_ksf() if "--opaque-ksf" in sys.argv else main()
