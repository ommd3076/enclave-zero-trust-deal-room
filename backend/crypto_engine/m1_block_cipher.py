"""Module 1 (CO1): Legacy 56-bit DES-CBC cipher, Shannon entropy, and avalanche diffusion."""

from __future__ import annotations

import math
import os
from typing import Callable

from Crypto.Cipher import DES
from Crypto.Util.Padding import pad, unpad


def des_cbc_encrypt(plaintext: bytes, key: bytes | None = None, iv: bytes | None = None) -> tuple[bytes, bytes, bytes]:
    """Encrypt bytes with legacy 56-bit DES-CBC + PKCS#7 (strictly for migration benchmarking)."""
    k = key if key is not None else os.urandom(8)
    vec = iv if iv is not None else os.urandom(8)
    if len(k) != 8 or len(vec) != 8:
        raise ValueError("DES-CBC requires an 8-byte key and 8-byte IV.")
    cipher = DES.new(k, DES.MODE_CBC, iv=vec)
    ciphertext = cipher.encrypt(pad(plaintext, DES.block_size))
    return ciphertext, k, vec


def des_cbc_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    """Decrypt legacy DES-CBC ciphertext."""
    cipher = DES.new(key, DES.MODE_CBC, iv=iv)
    return unpad(cipher.decrypt(ciphertext), DES.block_size)


def compute_shannon_entropy(data: bytes) -> float:
    """Calculate byte-level Shannon entropy in bits/byte (ideal encrypted output ≈ 8.0)."""
    if not data:
        return 0.0
    freq = [0] * 256
    for byte in data:
        freq[byte] += 1
    length = len(data)
    entropy = -sum((c / length) * math.log2(c / length) for c in freq if c > 0)
    return round(entropy, 4)


def compute_avalanche_score(
    transform_fn: Callable[[bytes], bytes],
    sample: bytes,
    trials: int = 8,
) -> float:
    """Measure average % of output bits flipped when 1 input bit is toggled."""
    if not sample:
        return 0.0
    base = transform_fn(sample)
    total_bits = len(base) * 8
    if total_bits == 0:
        return 0.0

    flipped_ratios: list[float] = []
    for idx in range(min(trials, len(sample))):
        mutated = bytearray(sample)
        mutated[idx] ^= 1 << (idx % 8)
        alt = transform_fn(bytes(mutated))
        span = min(len(base), len(alt))
        diff_bits = sum((base[i] ^ alt[i]).bit_count() for i in range(span))
        flipped_ratios.append((diff_bits / (span * 8)) * 100.0)
    return round(sum(flipped_ratios) / len(flipped_ratios), 2)
