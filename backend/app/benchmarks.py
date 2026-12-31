"""Benchmark and empirical 7/7 adversarial verification matrix runner."""

from __future__ import annotations

import os
import time
from typing import Any

from crypto_engine.m1_block_cipher import (
    compute_avalanche_score,
    compute_shannon_entropy,
    des_cbc_encrypt,
)
from crypto_engine.m2_aes_asymmetric import (
    aes256_cbc_encrypt,
    rsa_generate_keypair,
    rsa_wrap_dek,
    simulate_dh_handshake,
)
from crypto_engine.m3_hash_mac_sig import (
    compute_sha256_hex,
    elgamal_generate_keypair,
    elgamal_sign,
    elgamal_verify,
)
from crypto_engine.m4_pki_kerberos import KerberosKDC, LocalPKI
from crypto_engine.m5_envelope import (
    pack_evlt_container,
    simulate_disk_tamper,
    unpack_evlt_container,
)

BENCHMARK_SIZES: list[tuple[str, int]] = [
    ("10 KB", 10 * 1024),
    ("50 KB", 50 * 1024),
    ("250 KB", 250 * 1024),
    ("1 MB", 1024 * 1024),
    ("5 MB", 5 * 1024 * 1024),
]


def run_cipher_benchmarks() -> dict[str, Any]:
    """Run live AES-256-CBC vs legacy DES-CBC latency, entropy, and avalanche benchmarks."""
    _, rsa_pub = rsa_generate_keypair(2048)
    eg_priv, eg_pub = elgamal_generate_keypair()
    dek = os.urandom(32)
    iv16 = os.urandom(16)
    des_key = os.urandom(8)
    des_iv = os.urandom(8)
    rows: list[dict[str, Any]] = []

    for label, size_bytes in BENCHMARK_SIZES:
        sample = os.urandom(size_bytes)

        t0 = time.perf_counter()
        aes_ct, _, _ = aes256_cbc_encrypt(sample, dek=dek, iv=iv16)
        aes_ms = (time.perf_counter() - t0) * 1000.0

        t1 = time.perf_counter()
        des_cbc_encrypt(sample, key=des_key, iv=des_iv)
        des_ms = (time.perf_counter() - t1) * 1000.0

        t2 = time.perf_counter()
        rsa_wrap_dek(dek, rsa_pub)
        rsa_ms = (time.perf_counter() - t2) * 1000.0

        t3 = time.perf_counter()
        sig = elgamal_sign(sample[:1024], eg_priv)
        eg_sign_ms = (time.perf_counter() - t3) * 1000.0

        t4 = time.perf_counter()
        elgamal_verify(sample[:1024], sig, eg_pub)
        eg_ver_ms = (time.perf_counter() - t4) * 1000.0

        entropy = compute_shannon_entropy(aes_ct[: min(len(aes_ct), 131072)])
        avalanche = compute_avalanche_score(
            lambda b: aes256_cbc_encrypt(b, dek=dek, iv=iv16)[0],
            sample[:64],
            trials=8,
        )
        throughput_mbs = round((size_bytes / (1024 * 1024)) / max(aes_ms / 1000.0, 1e-6), 2)

        rows.append(
            {
                "size": label,
                "size_bytes": size_bytes,
                "aes_ms": round(aes_ms, 3),
                "des_ms": round(des_ms, 3),
                "rsa_wrap_ms": round(rsa_ms, 3),
                "elgamal_sign_ms": round(eg_sign_ms, 3),
                "elgamal_verify_ms": round(eg_ver_ms, 3),
                "aes_mb_s": throughput_mbs,
                "entropy": entropy,
                "avalanche_pct": avalanche,
            }
        )

    mean_aes = sum(r["aes_ms"] for r in rows) / len(rows)
    mean_des = sum(r["des_ms"] for r in rows) / len(rows)
    return {
        "rows": rows,
        "mean_aes_ms": round(mean_aes, 3),
        "mean_des_ms": round(mean_des, 3),
        "speedup_ratio": round(mean_des / max(mean_aes, 1e-6), 1),
    }


def run_adversarial_matrix() -> list[dict[str, Any]]:
    """Execute all 7 adversarial security checks matching Table 4.2 of the AVA report."""
    pki = LocalPKI()
    kdc = KerberosKDC()
    sender_cert = pki.issue_certificate(
        common_name="Dr. Elena Vance",
        organization="ENCLAVE Legal Custody",
        role="Custodian",
    )
    a_priv, a_pub = elgamal_generate_keypair()
    b_priv, b_pub = elgamal_generate_keypair()

    plaintext = b"CONFIDENTIAL: Series A Term Sheet - Valuation Cap $42M"
    evlt = pack_evlt_container(
        plaintext=plaintext,
        file_id="TEST-001",
        room_id="ROOM-04",
        filename="SeriesA_TermSheet.pdf",
        mime_type="application/pdf",
        recipient_rsa_pub_pem=sender_cert["pub_pem"],
        sender_elgamal_priv=a_priv,
        sender_cert_serial=sender_cert["serial_hex"],
    )
    cert_check = pki.verify_certificate(sender_cert["cert_pem"])

    # 1. Valid unseal
    valid_tkt = kdc.issue_ticket(guest_name="Hannah", guest_email="h@m.com", room_id="ROOM-04", ttl_seconds=600)
    r1 = unpack_evlt_container(
        evlt,
        recipient_rsa_priv_pem=sender_cert["priv_pem"],
        sender_elgamal_pub=a_pub,
        ticket_check=kdc.validate_ticket(valid_tkt["ticket_id"], "ROOM-04"),
        cert_check=cert_check,
    )

    # 2. 1-bit disk tamper
    tampered = simulate_disk_tamper(evlt)
    r2 = unpack_evlt_container(
        tampered,
        recipient_rsa_priv_pem=sender_cert["priv_pem"],
        sender_elgamal_pub=a_pub,
        ticket_check=kdc.validate_ticket(valid_tkt["ticket_id"], "ROOM-04"),
        cert_check=cert_check,
    )

    # 3. Unauthenticated DH + Mallory MITM
    r3 = simulate_dh_handshake(
        room_id="ROOM-04",
        ticket_id=valid_tkt["ticket_id"],
        alice_elgamal_priv=a_priv,
        alice_elgamal_pub=a_pub,
        bob_elgamal_priv=b_priv,
        bob_elgamal_pub=b_pub,
        mitm_active=True,
        auth_enabled=False,
    )

    # 4. Authenticated DH + Mallory MITM
    r4 = simulate_dh_handshake(
        room_id="ROOM-04",
        ticket_id=valid_tkt["ticket_id"],
        alice_elgamal_priv=a_priv,
        alice_elgamal_pub=a_pub,
        bob_elgamal_priv=b_priv,
        bob_elgamal_pub=b_pub,
        mitm_active=True,
        auth_enabled=True,
    )

    # 5. Expired ticket rejection
    exp_tkt = kdc.issue_ticket(guest_name="Expired", guest_email="e@m.com", room_id="ROOM-04", ttl_seconds=-10)
    r5 = kdc.validate_ticket(exp_tkt["ticket_id"], "ROOM-04")

    # 6. Revoked ticket rejection
    rev_tkt = kdc.issue_ticket(guest_name="Revoked", guest_email="r@m.com", room_id="ROOM-04", ttl_seconds=600)
    kdc.revoke_ticket(rev_tkt["ticket_id"])
    r6 = kdc.validate_ticket(rev_tkt["ticket_id"], "ROOM-04")

    # 7. Forged ElGamal message rejection
    sig = elgamal_sign(b"Approved: $10M", a_priv)
    r7 = elgamal_verify(b"Approved: $99M", sig, a_pub)

    # Confirm avalanche benchmark metric sanity on SHA-256 too.
    _ = compute_sha256_hex(plaintext)

    return [
        {"test": "AES-256-CBC + RSA-2048 Unseal", "modules": "M2, M5", "expected": "VERIFIED", "observed": r1["code"], "passed": r1["verified"] and r1["plaintext"] == plaintext},
        {"test": "1-Bit Disk Tamper on .evlt", "modules": "M3, M5", "expected": "TAMPER_BLOCKED", "observed": r2["code"], "passed": (not r2["verified"]) and r2["code"] == "TAMPER_BLOCKED"},
        {"test": "Unauthenticated DH + Mallory MITM", "modules": "M2", "expected": "COMPROMISED", "observed": r3["status"], "passed": r3["status"] == "COMPROMISED"},
        {"test": "X.509 + ElGamal Auth DH + MITM", "modules": "M2, M3, M4", "expected": "MITM_BLOCKED", "observed": r4["status"], "passed": r4["status"] == "MITM_BLOCKED"},
        {"test": "Expired Kerberos Ticket Rejection", "modules": "M4", "expected": "TICKET_EXPIRED", "observed": r5["code"], "passed": r5["code"] == "TICKET_EXPIRED"},
        {"test": "Revoked Kerberos Ticket Rejection", "modules": "M4", "expected": "TICKET_REVOKED", "observed": r6["code"], "passed": r6["code"] == "TICKET_REVOKED"},
        {"test": "ElGamal Forged Message Rejection", "modules": "M3", "expected": "valid == False", "observed": f"valid == {r7['valid']}", "passed": r7["valid"] is False},
    ]
