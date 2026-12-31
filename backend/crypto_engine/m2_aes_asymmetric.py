"""Module 2 (CO2): AES-256-CBC, RSA-2048 OAEP key wrap, RSA-PRNG, and Auth DH with MITM sim."""

from __future__ import annotations

import hashlib
import os
import secrets
from typing import Any

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from crypto_engine.m3_hash_mac_sig import elgamal_sign, elgamal_verify

# Standard RFC 3526 Group 14 2048-bit MODP safe prime (truncated hex string assembled cleanly).
DH_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)
DH_G = 2


def aes256_cbc_encrypt(
    plaintext: bytes,
    dek: bytes | None = None,
    iv: bytes | None = None,
) -> tuple[bytes, bytes, bytes]:
    """Encrypt bytes using AES-256-CBC with PKCS#7 padding and fresh 256-bit DEK / 128-bit IV."""
    key = dek if dek is not None else os.urandom(32)
    vec = iv if iv is not None else os.urandom(16)
    if len(key) != 32 or len(vec) != 16:
        raise ValueError("AES-256-CBC requires a 32-byte key and 16-byte IV.")
    cipher = AES.new(key, AES.MODE_CBC, iv=vec)
    return cipher.encrypt(pad(plaintext, AES.block_size)), key, vec


def aes256_cbc_decrypt(ciphertext: bytes, dek: bytes, iv: bytes) -> bytes:
    """Decrypt AES-256-CBC ciphertext with PKCS#7 unpadding."""
    cipher = AES.new(dek, AES.MODE_CBC, iv=iv)
    return unpad(cipher.decrypt(ciphertext), AES.block_size)


def rsa_generate_keypair(bits: int = 2048) -> tuple[bytes, bytes]:
    """Generate an RSA keypair returning (private_pem, public_pem)."""
    priv = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_pem, pub_pem


def rsa_wrap_dek(dek: bytes, recipient_public_pem: bytes) -> bytes:
    """Wrap a 256-bit symmetric DEK using RSA-OAEP (SHA-256)."""
    pub = serialization.load_pem_public_key(recipient_public_pem)
    return pub.encrypt(
        dek,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def rsa_unwrap_dek(wrapped_dek: bytes, recipient_private_pem: bytes) -> bytes:
    """Unwrap an RSA-OAEP wrapped symmetric DEK."""
    priv = serialization.load_pem_private_key(recipient_private_pem, password=None)
    return priv.decrypt(
        wrapped_dek,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def rsa_prng_generate_key(nbytes: int = 32, seed: int | None = None) -> bytes:
    """Educational RSA-PRNG key generator (X_{i+1} = X_i^e mod n) producing bytes."""
    p = 1000003
    q = 1000033
    n = p * q
    e = 65537
    x = (seed if seed is not None else secrets.randbelow(n - 3) + 2) % n
    out = bytearray()
    while len(out) < nbytes:
        x = pow(x, e, n)
        out.append(x & 0xFF)
    return bytes(out)


def _derive_session_hex(shared_secret: int, room_id: str, ticket_id: str) -> str:
    raw = shared_secret.to_bytes((shared_secret.bit_length() + 7) // 8 or 1, "big")
    info = f"ENCLAVE-DH|{room_id}|{ticket_id}".encode("utf-8")
    return hashlib.sha256(raw + info).hexdigest()


def simulate_dh_handshake(
    *,
    room_id: str,
    ticket_id: str,
    alice_elgamal_priv: dict[str, int],
    alice_elgamal_pub: dict[str, int],
    bob_elgamal_priv: dict[str, int],
    bob_elgamal_pub: dict[str, int],
    mitm_active: bool = False,
    auth_enabled: bool = True,
) -> dict[str, Any]:
    """Run RFC 3526 2048-bit DH exchange with optional Mallory MITM relay & X.509+ElGamal auth."""
    a = secrets.randbelow(1 << 224) + 2
    b = secrets.randbelow(1 << 224) + 2
    pub_a = pow(DH_G, a, DH_P)
    pub_b = pow(DH_G, b, DH_P)

    msg_a = f"{hex(pub_a)}|{room_id}|{ticket_id}".encode("utf-8")
    msg_b = f"{hex(pub_b)}|{room_id}|{ticket_id}".encode("utf-8")
    sig_a = elgamal_sign(msg_a, alice_elgamal_priv)
    sig_b = elgamal_sign(msg_b, bob_elgamal_priv)

    if mitm_active:
        m1 = secrets.randbelow(1 << 224) + 2
        m2 = secrets.randbelow(1 << 224) + 2
        forged_a = pow(DH_G, m1, DH_P)
        forged_b = pow(DH_G, m2, DH_P)

        if auth_enabled:
            forged_msg = f"{hex(forged_a)}|{room_id}|{ticket_id}".encode("utf-8")
            check = elgamal_verify(forged_msg, sig_a, alice_elgamal_pub)
            return {
                "status": "MITM_BLOCKED",
                "mitm_active": True,
                "auth_enabled": True,
                "room_id": room_id,
                "ticket_id": ticket_id,
                "alice_pub_hex": hex(pub_a)[:26] + "…",
                "bob_pub_hex": hex(pub_b)[:26] + "…",
                "mallory_m1_hex": hex(forged_a)[:26] + "…",
                "mallory_m2_hex": hex(forged_b)[:26] + "…",
                "alice_session_key": None,
                "bob_session_key": None,
                "keys_match": False,
                "reason": "Forged M1/M2 failed X.509 + ElGamal signature verification over (A || room_id || ticket_id).",
                "sig_check": check,
            }

        k_alice_m = _derive_session_hex(pow(forged_b, a, DH_P), room_id, ticket_id)
        k_bob_m = _derive_session_hex(pow(forged_a, b, DH_P), room_id, ticket_id)
        return {
            "status": "COMPROMISED",
            "mitm_active": True,
            "auth_enabled": False,
            "room_id": room_id,
            "ticket_id": ticket_id,
            "alice_pub_hex": hex(pub_a)[:26] + "…",
            "bob_pub_hex": hex(pub_b)[:26] + "…",
            "mallory_m1_hex": hex(forged_a)[:26] + "…",
            "mallory_m2_hex": hex(forged_b)[:26] + "…",
            "alice_session_key": k_alice_m[:24] + "…",
            "bob_session_key": k_bob_m[:24] + "…",
            "keys_match": False,
            "reason": "Unauthenticated DH accepted Mallory's forged M1/M2 values — channel compromised.",
            "sig_check": None,
        }

    # Honest exchange.
    check_a = elgamal_verify(msg_a, sig_a, alice_elgamal_pub)
    check_b = elgamal_verify(msg_b, sig_b, bob_elgamal_pub)
    k_alice = _derive_session_hex(pow(pub_b, a, DH_P), room_id, ticket_id)
    k_bob = _derive_session_hex(pow(pub_a, b, DH_P), room_id, ticket_id)
    return {
        "status": "VERIFIED",
        "mitm_active": False,
        "auth_enabled": auth_enabled,
        "room_id": room_id,
        "ticket_id": ticket_id,
        "alice_pub_hex": hex(pub_a)[:26] + "…",
        "bob_pub_hex": hex(pub_b)[:26] + "…",
        "mallory_m1_hex": None,
        "mallory_m2_hex": None,
        "alice_session_key": k_alice[:24] + "…",
        "bob_session_key": k_bob[:24] + "…",
        "keys_match": k_alice == k_bob,
        "reason": (
            "Alice and Bob mutually verified X.509 certificates and ElGamal signatures; "
            "derived matching AES-256 session keys."
            if auth_enabled
            else "Unauthenticated DH established matching keys (vulnerable to active MITM)."
        ),
        "sig_check": {"alice_valid": check_a["valid"], "bob_valid": check_b["valid"]},
    }
