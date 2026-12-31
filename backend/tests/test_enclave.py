"""Pytest suite verifying all 7/7 adversarial matrix checks from Table 4.2 + FastAPI endpoints."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.benchmarks import run_adversarial_matrix
from app.main import create_app
from crypto_engine.m1_block_cipher import compute_shannon_entropy, des_cbc_decrypt, des_cbc_encrypt
from crypto_engine.m2_aes_asymmetric import aes256_cbc_decrypt, aes256_cbc_encrypt, rsa_prng_generate_key


def test_m1_des_roundtrip_and_entropy():
    sample = b"Zero-Trust Deal Room Legacy DES Block" * 32
    ct, key, iv = des_cbc_encrypt(sample)
    assert des_cbc_decrypt(ct, key, iv) == sample
    assert compute_shannon_entropy(ct) > 7.4


def test_m2_aes_and_rsa_prng_roundtrip():
    key = rsa_prng_generate_key(32, seed=424242)
    sample = b"Confidential Term Sheet Payload" * 16
    ct, used_key, iv = aes256_cbc_encrypt(sample, dek=key)
    assert used_key == key
    assert aes256_cbc_decrypt(ct, key, iv) == sample


def test_all_seven_adversarial_matrix_checks_pass():
    matrix = run_adversarial_matrix()
    assert len(matrix) == 7
    assert all(row["passed"] for row in matrix), matrix


def test_full_api_seal_tamper_unseal_dh_ticket_and_pki_flow(tmp_path: Path):
    client = TestClient(create_app(tmp_path / "vault"))
    assert client.get("/api/health").status_code == 200

    sealed = client.post(
        "/api/files/seal",
        json={
            "room_id": "ROOM-04",
            "filename": "TermSheet_v2.txt",
            "content": "Series A valuation cap $48M",
            "key_exchange": "RSA-2048-OAEP",
            "prng_mode": "CSPRNG",
        },
    )
    assert sealed.status_code == 201
    fid = sealed.json()["file_id"]

    # Plaintext never written to disk inside vault_store.
    disk_bytes = (tmp_path / "vault" / "evlt" / f"{fid}.evlt").read_text(encoding="utf-8")
    assert "valuation cap $48M" not in disk_bytes

    ok_unseal = client.post(f"/api/files/{fid}/unseal", json={})
    assert ok_unseal.status_code == 200
    assert ok_unseal.json()["verified"] is True
    assert len(ok_unseal.json()["gates"]) == 7

    # 1-bit disk tamper must abort at Gate 4 (HMAC-SHA256).
    assert client.post(f"/api/files/{fid}/tamper").status_code == 200
    bad_unseal = client.post(f"/api/files/{fid}/unseal", json={})
    assert bad_unseal.json()["verified"] is False
    assert bad_unseal.json()["failed_gate"] == 4
    assert bad_unseal.json()["code"] == "TAMPER_BLOCKED"

    # DH MITM blocked when authenticated.
    dh_res = client.post(
        "/api/dh/simulate",
        json={"room_id": "ROOM-04", "ticket_id": "KBT-9001", "mitm_active": True, "auth_enabled": True},
    )
    assert dh_res.json()["status"] == "MITM_BLOCKED"

    # Ticket issue & revoke.
    tkt = client.post(
        "/api/tickets",
        json={"guest_name": "Test Counsel", "guest_email": "tc@law.org", "room_id": "ROOM-04", "ttl_hours": 2, "max_downloads": 3},
    )
    assert tkt.status_code == 201
    assert client.post(f"/api/tickets/{tkt.json()['ticket_id']}/revoke").status_code == 200

    # PKI verify.
    pki = client.get("/api/pki").json()
    serial = pki["certificates"][0]["serial_hex"]
    assert client.post(f"/api/pki/{serial}/verify").json()["valid"] is True
