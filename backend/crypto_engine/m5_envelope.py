"""Module 5 (CO4): EVLT-1.0 S/MIME + IPSec ESP envelope packing, 7-gate unseal, and 1-bit tamper."""

from __future__ import annotations

import base64
import json
from datetime import datetime, timezone
from typing import Any

from crypto_engine.m2_aes_asymmetric import (
    aes256_cbc_decrypt,
    aes256_cbc_encrypt,
    rsa_prng_generate_key,
    rsa_unwrap_dek,
    rsa_wrap_dek,
)
from crypto_engine.m3_hash_mac_sig import (
    compute_hmac_sha256,
    compute_sha256_hex,
    derive_mac_key,
    elgamal_sign,
    elgamal_verify,
    verify_hmac_sha256,
)


def _canonical_auth_input(header: dict[str, Any], iv_hex: str, ciphertext_b64: str) -> bytes:
    header_bytes = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return header_bytes + b"|" + iv_hex.encode("ascii") + b"|" + ciphertext_b64.encode("ascii")


def pack_evlt_container(
    *,
    plaintext: bytes,
    file_id: str,
    room_id: str,
    filename: str,
    mime_type: str,
    recipient_rsa_pub_pem: bytes,
    sender_elgamal_priv: dict[str, int],
    sender_cert_serial: str,
    key_exchange: str = "RSA-2048-OAEP",
    prng_mode: str = "CSPRNG",
) -> dict[str, Any]:
    """Seal plaintext bytes in memory into an EVLT-1.0 envelope (never writes plaintext)."""
    dek = rsa_prng_generate_key(32) if prng_mode == "RSA-PRNG" else None
    ciphertext, actual_dek, iv = aes256_cbc_encrypt(plaintext, dek=dek)
    wrapped_dek = rsa_wrap_dek(actual_dek, recipient_rsa_pub_pem)

    header = {
        "version": "EVLT-1.0",
        "file_id": file_id,
        "room_id": room_id,
        "filename": filename,
        "mime_type": mime_type,
        "size_bytes": len(plaintext),
        "cipher": "AES-256-CBC",
        "key_exchange": key_exchange,
        "prng_mode": prng_mode,
        "sender_cert_serial": sender_cert_serial,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    iv_hex = iv.hex()
    ciphertext_b64 = base64.b64encode(ciphertext).decode("ascii")
    auth_input = _canonical_auth_input(header, iv_hex, ciphertext_b64)
    mac_key = derive_mac_key(actual_dek)

    return {
        "header": header,
        "esp_payload": {
            "iv_hex": iv_hex,
            "wrapped_dek_hex": wrapped_dek.hex(),
            "ciphertext_b64": ciphertext_b64,
        },
        "auth_trailer": {
            "plaintext_sha256": compute_sha256_hex(plaintext),
            "hmac_sha256": compute_hmac_sha256(mac_key, auth_input),
            "elgamal_signature": elgamal_sign(auth_input, sender_elgamal_priv),
        },
    }


def simulate_disk_tamper(container: dict[str, Any]) -> dict[str, Any]:
    """Flip exactly 1 bit in the stored .evlt ciphertext to simulate silent disk corruption."""
    tampered = json.loads(json.dumps(container))
    raw_ct = bytearray(base64.b64decode(tampered["esp_payload"]["ciphertext_b64"]))
    if not raw_ct:
        raise ValueError("Empty ciphertext cannot be tampered.")
    raw_ct[0] ^= 0x01
    tampered["esp_payload"]["ciphertext_b64"] = base64.b64encode(bytes(raw_ct)).decode("ascii")
    return tampered


def unpack_evlt_container(
    container: dict[str, Any],
    *,
    recipient_rsa_priv_pem: bytes,
    sender_elgamal_pub: dict[str, int],
    ticket_check: dict[str, Any],
    cert_check: dict[str, Any],
) -> dict[str, Any]:
    """Execute the strict 7-gate unseal verification sequence; aborts at the first failure."""
    gates: list[dict[str, Any]] = []

    # Gate 1: Kerberos ticket check.
    ok1 = bool(ticket_check.get("valid"))
    gates.append({"gate": 1, "name": "Kerberos Ticket", "passed": ok1, "detail": ticket_check.get("code", "INVALID")})
    if not ok1:
        return {"verified": False, "failed_gate": 1, "code": ticket_check.get("code", "GATE_1_FAILED"), "gates": gates, "plaintext": None}

    # Gate 2: X.509 v3 Certificate chain check.
    ok2 = bool(cert_check.get("valid"))
    gates.append({"gate": 2, "name": "X.509 v3 Certificate", "passed": ok2, "detail": "Root CA G2" if ok2 else cert_check.get("reason", "INVALID")})
    if not ok2:
        return {"verified": False, "failed_gate": 2, "code": "GATE_2_FAILED", "gates": gates, "plaintext": None}

    # Gate 3: RSA-2048 OAEP DEK unwrap.
    try:
        wrapped = bytes.fromhex(container["esp_payload"]["wrapped_dek_hex"])
        dek = rsa_unwrap_dek(wrapped, recipient_rsa_priv_pem)
        gates.append({"gate": 3, "name": "RSA-2048 DEK Unwrap", "passed": True, "detail": "32-byte DEK recovered"})
    except Exception as exc:
        gates.append({"gate": 3, "name": "RSA-2048 DEK Unwrap", "passed": False, "detail": str(exc)})
        return {"verified": False, "failed_gate": 3, "code": "GATE_3_FAILED", "gates": gates, "plaintext": None}

    header = container["header"]
    iv_hex = container["esp_payload"]["iv_hex"]
    ct_b64 = container["esp_payload"]["ciphertext_b64"]
    trailer = container["auth_trailer"]
    auth_input = _canonical_auth_input(header, iv_hex, ct_b64)

    # Gate 4: Encrypt-then-MAC HMAC-SHA256 integrity gate.
    mac_key = derive_mac_key(dek)
    ok4 = verify_hmac_sha256(mac_key, auth_input, trailer["hmac_sha256"])
    gates.append({"gate": 4, "name": "HMAC-SHA256 Integrity", "passed": ok4, "detail": "MATCH" if ok4 else "TAMPER_BLOCKED"})
    if not ok4:
        return {"verified": False, "failed_gate": 4, "code": "TAMPER_BLOCKED", "gates": gates, "plaintext": None}

    # Gate 5: Pure-Python ElGamal non-repudiation signature proof.
    sig_res = elgamal_verify(auth_input, trailer["elgamal_signature"], sender_elgamal_pub)
    ok5 = bool(sig_res.get("valid"))
    gates.append({"gate": 5, "name": "ElGamal Signature", "passed": ok5, "detail": "g^H(m) ≡ y^r·r^s" if ok5 else "SIG_INVALID"})
    if not ok5:
        return {"verified": False, "failed_gate": 5, "code": "GATE_5_FAILED", "gates": gates, "plaintext": None}

    # Gate 6: AES-256-CBC decryption.
    try:
        ciphertext = base64.b64decode(ct_b64)
        plaintext = aes256_cbc_decrypt(ciphertext, dek, bytes.fromhex(iv_hex))
        gates.append({"gate": 6, "name": "AES-256-CBC Decrypt", "passed": True, "detail": f"{len(plaintext)} bytes decrypted"})
    except Exception as exc:
        gates.append({"gate": 6, "name": "AES-256-CBC Decrypt", "passed": False, "detail": str(exc)})
        return {"verified": False, "failed_gate": 6, "code": "GATE_6_FAILED", "gates": gates, "plaintext": None}

    # Gate 7: Plaintext SHA-256 byte-for-byte digest comparison.
    recovered_hash = compute_sha256_hex(plaintext)
    ok7 = recovered_hash == trailer["plaintext_sha256"]
    gates.append({"gate": 7, "name": "SHA-256 Digest Match", "passed": ok7, "detail": recovered_hash[:16] + "…"})
    if not ok7:
        return {"verified": False, "failed_gate": 7, "code": "GATE_7_FAILED", "gates": gates, "plaintext": None}

    return {
        "verified": True,
        "failed_gate": None,
        "code": "VERIFIED",
        "gates": gates,
        "plaintext": plaintext,
        "sha256": recovered_hash,
    }
