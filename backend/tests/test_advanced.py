"""Advanced integration tests for ENCLAVE v2: CRL, hash-chain audit, hex diff, key rotation, ElGamal lab, PRNG, CSV safety, headers."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.exports import render_safe_csv
from app.main import create_app
from app.security_mw import sanitize_filename


def test_security_helpers_sanitize_filenames_and_csv():
    assert sanitize_filename("../../etc/passwd") == "passwd"
    assert sanitize_filename("term sheet!.pdf") == "term_sheet_.pdf"
    csv_out = render_safe_csv(["Val"], [["=CMD|' /C calc'!A0"]])
    assert "'=CMD" in csv_out


def test_hex_diff_restore_and_key_rotation(tmp_path: Path):
    client = TestClient(create_app(tmp_path / "v2"))
    files = client.get("/api/files?room_id=ROOM-04").json()
    fid = files[0]["file_id"]

    # Tamper and inspect exact bit-flip offset.
    assert client.post(f"/api/files/{fid}/tamper").status_code == 200
    diff = client.get(f"/api/files/{fid}/hex-diff").json()
    assert diff["mutated_bytes"] == 1
    assert diff["diffs"][0]["xor_mask"] == "0x01"
    assert diff["diffs"][0]["bits_flipped"] == 1

    # Restore clean snapshot and rotate room keys.
    assert client.post(f"/api/files/{fid}/restore").status_code == 200
    rot = client.post("/api/rooms/ROOM-04/rotate").json()
    assert rot["rotated"] >= 2
    assert client.post(f"/api/files/{fid}/unseal", json={}).json()["verified"] is True

    # Download raw .evlt & verified plaintext.
    evlt_dl = client.get(f"/api/files/{fid}/download-evlt")
    assert evlt_dl.status_code == 200
    assert "EVLT-1.0" in evlt_dl.text
    assert evlt_dl.headers["x-content-type-options"] == "nosniff"
    plain_dl = client.post(f"/api/files/{fid}/download-verified", json={})
    assert plain_dl.status_code == 200


def test_crl_blocks_gate2_and_audit_chain_detects_tamper(tmp_path: Path):
    client = TestClient(create_app(tmp_path / "v3"))
    assert client.get("/api/audit/verify").json()["valid"] is True

    # Revoking custodian cert must make Gate 2 reject unsealing.
    custodian_serial = client.app.state.vault.custodian_cert["serial_hex"]
    assert client.post(f"/api/pki/{custodian_serial}/revoke").status_code == 200
    fid = client.get("/api/files").json()[0]["file_id"]
    unseal = client.post(f"/api/files/{fid}/unseal", json={}).json()
    assert unseal["verified"] is False
    assert unseal["failed_gate"] == 2

    # Tampering SQLite audit row must invalidate hash chain.
    tampered_chain = client.post("/api/audit/simulate-tamper").json()
    assert tampered_chain["valid"] is False
    assert tampered_chain["broken_at_seq"] == 1


def test_elgamal_lab_prng_compare_bulk_migration_and_exports(tmp_path: Path):
    client = TestClient(create_app(tmp_path / "v4"))
    signed = client.post("/api/lab/elgamal-sign", json={"message": "Board approved $42M"}).json()
    assert signed["check"]["valid"] is True
    forged = client.post("/api/lab/elgamal-verify", json={"message": "Board approved $99M", "signature": signed["signature"]}).json()
    assert forged["valid"] is False

    prng = client.get("/api/lab/prng-compare").json()
    assert prng["csprng"]["entropy"] > 7.5
    assert len(prng["rsa_prng"]["histogram"]) == 16

    upgraded = client.post("/api/migration/upgrade-all").json()
    assert all(item["migrated"] for item in upgraded)

    assert client.get("/api/audit/export.csv").status_code == 200
    assert client.get("/api/audit/export.json").status_code == 200
    assert len(client.get("/api/search?q=ROOM-04").json()["files"]) >= 1
