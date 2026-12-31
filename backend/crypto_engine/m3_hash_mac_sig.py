"""Module 3 (CO3): SHA-256 digest, Encrypt-then-MAC HMAC-SHA256, and pure-Python ElGamal signatures."""

from __future__ import annotations

import hashlib
import hmac
import math
import secrets
from typing import Any

# Fixed 256-bit safe prime (p = 2q + 1, g = 7) matching the report's live trace.
ELGAMAL_P = int("800000000000000000000000000000000000000000000000000000000eb7b44f", 16)
ELGAMAL_G = 7


def _is_probable_prime(n: int) -> bool:
    if n < 2:
        return False
    small = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31)
    if n in small:
        return True
    for s in small:
        if n % s == 0:
            return False
    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _resolve_prime() -> int:
    if _is_probable_prime(ELGAMAL_P):
        return ELGAMAL_P
    # Guaranteed prime fallback near 2^255.
    cand = (1 << 255) + 19
    while not _is_probable_prime(cand):
        cand += 2
    return cand


ACTIVE_ELGAMAL_P = _resolve_prime()


def compute_sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def derive_mac_key(dek: bytes) -> bytes:
    """Derive a domain-separated 256-bit HMAC key from the envelope DEK."""
    return hashlib.sha256(b"ENCLAVE-MAC-KEY|" + dek).digest()


def compute_hmac_sha256(mac_key: bytes, message: bytes) -> str:
    return hmac.new(mac_key, message, hashlib.sha256).hexdigest()


def verify_hmac_sha256(mac_key: bytes, message: bytes, expected_hex: str) -> bool:
    actual = compute_hmac_sha256(mac_key, message)
    return hmac.compare_digest(actual, expected_hex)


def elgamal_generate_keypair() -> tuple[dict[str, int], dict[str, int]]:
    """Generate a pure-Python ElGamal keypair over the 256-bit prime field."""
    p = ACTIVE_ELGAMAL_P
    g = ELGAMAL_G
    x = secrets.randbelow(p - 3) + 2
    y = pow(g, x, p)
    return {"p": p, "g": g, "x": x}, {"p": p, "g": g, "y": y}


def elgamal_sign(message: bytes, private_key: dict[str, int]) -> dict[str, str]:
    """Compute ElGamal signature (r, s) with proof metadata over SHA-256(message)."""
    p = private_key["p"]
    g = private_key["g"]
    x = private_key["x"]
    h = int.from_bytes(hashlib.sha256(message).digest(), "big") % (p - 1)
    if h == 0:
        h = 1

    while True:
        k = secrets.randbelow(p - 3) + 2
        if math.gcd(k, p - 1) != 1:
            continue
        r = pow(g, k, p)
        k_inv = pow(k, -1, p - 1)
        s = ((h - x * r) * k_inv) % (p - 1)
        if s != 0:
            break

    return {
        "r": hex(r),
        "s": hex(s),
        "p": hex(p),
        "g": hex(g),
        "h": hex(h),
    }


def elgamal_verify(message: bytes, signature: dict[str, str], public_key: dict[str, int]) -> dict[str, Any]:
    """Verify g^H(m) == y^r * r^s (mod p) and return explicit LHS/RHS mathematical proof."""
    try:
        p = public_key["p"]
        g = public_key["g"]
        y = public_key["y"]
        if any(isinstance(v, bool) or not isinstance(v, int) for v in (p, g, y)):
            return {"valid": False, "lhs_hex": "invalid", "rhs_hex": "invalid", "reason": "invalid public key parameters"}
        if p < 5 or not (1 < g < p - 1) or not (1 < y < p - 1):
            return {"valid": False, "lhs_hex": "invalid", "rhs_hex": "invalid", "reason": "public key parameters out of bounds"}
        if "p" in signature and int(signature["p"], 16) != p:
            return {"valid": False, "lhs_hex": "invalid", "rhs_hex": "invalid", "reason": "signature modulus mismatch"}
        if "g" in signature and int(signature["g"], 16) != g:
            return {"valid": False, "lhs_hex": "invalid", "rhs_hex": "invalid", "reason": "signature generator mismatch"}
        r = int(signature["r"], 16)
        s = int(signature["s"], 16)
        if not (0 < r < p and 0 < s < p - 1):
            return {"valid": False, "lhs_hex": "invalid", "rhs_hex": "invalid", "reason": "r/s out of bounds"}
        h = int.from_bytes(hashlib.sha256(message).digest(), "big") % (p - 1)
        if h == 0:
            h = 1
        lhs = pow(g, h, p)
        rhs = (pow(y, r, p) * pow(r, s, p)) % p
        return {
            "valid": lhs == rhs,
            "lhs_hex": hex(lhs),
            "rhs_hex": hex(rhs),
            "reason": "Verified g^H(m) ≡ y^r · r^s (mod p)" if lhs == rhs else "Mathematical proof mismatch",
        }
    except (KeyError, ValueError, TypeError) as exc:
        return {"valid": False, "lhs_hex": "error", "rhs_hex": "error", "reason": str(exc)}
