"""Module 6: Forensic .evlt byte-level hex diff, histogram, and PRNG entropy analyzer."""

from __future__ import annotations

import base64
import os
from typing import Any

from crypto_engine.m1_block_cipher import compute_shannon_entropy
from crypto_engine.m2_aes_asymmetric import rsa_prng_generate_key


def compute_byte_histogram(data: bytes, bins: int = 32) -> list[int]:
    """Bucket byte values 0..255 into equal-width bins for entropy distribution visualization."""
    if not data or bins <= 0:
        return [0] * max(bins, 1)
    width = 256 // bins
    buckets = [0] * bins
    for b in data:
        idx = min(bins - 1, b // width)
        buckets[idx] += 1
    return buckets


def format_hex_lines(raw: bytes, *, max_bytes: int = 128, compare_to: bytes | None = None) -> list[dict[str, Any]]:
    """Build structured 16-byte forensic hex dump rows highlighting mutated offsets."""
    slice_len = min(len(raw), max_bytes)
    rows: list[dict[str, Any]] = []
    for offset in range(0, slice_len, 16):
        chunk = raw[offset : offset + 16]
        cells: list[dict[str, Any]] = []
        ascii_chars: list[str] = []
        for i, byte in enumerate(chunk):
            pos = offset + i
            differs = compare_to is not None and pos < len(compare_to) and compare_to[pos] != byte
            orig = compare_to[pos] if differs and compare_to is not None else None
            cells.append(
                {
                    "offset": pos,
                    "hex": f"{byte:02X}",
                    "differs": differs,
                    "orig_hex": f"{orig:02X}" if orig is not None else None,
                    "orig_bin": f"{orig:08b}" if orig is not None else None,
                    "cur_bin": f"{byte:08b}" if differs else None,
                }
            )
            ascii_chars.append(chr(byte) if 32 <= byte <= 126 else ".")
        rows.append(
            {
                "offset_hex": f"0x{offset:04X}",
                "cells": cells,
                "ascii": "".join(ascii_chars),
            }
        )
    return rows


def diff_evlt_ciphertext(original_b64: str, current_b64: str) -> dict[str, Any]:
    """Compare original and current .evlt ciphertext bytes and pinpoint bit flips."""
    orig = base64.b64decode(original_b64)
    cur = base64.b64decode(current_b64)
    diffs: list[dict[str, Any]] = []
    for i in range(min(len(orig), len(cur))):
        if orig[i] != cur[i]:
            xor_mask = orig[i] ^ cur[i]
            diffs.append(
                {
                    "offset_hex": f"0x{i:04X}",
                    "original_hex": f"{orig[i]:02X}",
                    "current_hex": f"{cur[i]:02X}",
                    "original_bin": f"{orig[i]:08b}",
                    "current_bin": f"{cur[i]:08b}",
                    "xor_mask": f"0x{xor_mask:02X}",
                    "bits_flipped": xor_mask.bit_count(),
                }
            )
    return {
        "total_bytes": len(cur),
        "mutated_bytes": len(diffs),
        "diffs": diffs[:16],
        "hex_dump": format_hex_lines(cur, max_bytes=128, compare_to=orig),
        "histogram": compute_byte_histogram(cur, bins=32),
    }


def compare_prng_sources(sample_bytes: int = 2048) -> dict[str, Any]:
    """Contrast OS CSPRNG output against educational textbook RSA-PRNG output."""
    csprng_raw = os.urandom(sample_bytes)
    rsa_raw = rsa_prng_generate_key(sample_bytes, seed=133742)
    return {
        "sample_bytes": sample_bytes,
        "csprng": {
            "entropy": compute_shannon_entropy(csprng_raw),
            "unique_bytes": len(set(csprng_raw)),
            "histogram": compute_byte_histogram(csprng_raw, bins=16),
        },
        "rsa_prng": {
            "entropy": compute_shannon_entropy(rsa_raw),
            "unique_bytes": len(set(rsa_raw)),
            "histogram": compute_byte_histogram(rsa_raw, bins=16),
        },
    }
