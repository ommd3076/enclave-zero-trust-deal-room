"""FastAPI backend exposing ENCLAVE Zero-Trust Deal Room workflows."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from pydantic import BaseModel, Field

from app.benchmarks import run_adversarial_matrix, run_cipher_benchmarks
from app.exports import render_safe_csv
from app.security_mw import apply_security_headers, sanitize_filename
from app.vault_state import DEAL_ROOMS, VaultState
from crypto_engine.m6_inspector import compare_prng_sources


class SealTextRequest(BaseModel):
    room_id: str = Field(default="ROOM-04")
    filename: str = Field(..., min_length=1, max_length=120)
    content: str = Field(..., min_length=1, max_length=200_000)
    key_exchange: str = Field(default="RSA-2048-OAEP")
    prng_mode: str = Field(default="CSPRNG")


class DhRequest(BaseModel):
    room_id: str = Field(default="ROOM-04")
    ticket_id: str = Field(default="KBT-9041")
    mitm_active: bool = False
    auth_enabled: bool = True


class IssueTicketRequest(BaseModel):
    guest_name: str = Field(..., min_length=2, max_length=80)
    guest_email: str = Field(..., min_length=4, max_length=120)
    room_id: str = Field(default="ROOM-04")
    ttl_hours: float = Field(default=4.0, ge=0.05, le=168.0)
    max_downloads: int = Field(default=5, ge=1, le=50)


class IssueCertRequest(BaseModel):
    common_name: str = Field(..., min_length=2, max_length=100)
    organization: str = Field(..., min_length=2, max_length=100)
    role: str = Field(default="Guest Counsel", max_length=40)


class UnsealRequest(BaseModel):
    ticket_id: str | None = None


class ElGamalSignRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=10_000)


class ElGamalVerifyRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=10_000)
    signature: dict[str, str]


def create_app(vault_dir: Path | None = None) -> FastAPI:
    base = vault_dir or Path(os.getenv("ENCLAVE_VAULT_DIR", "./vault_store"))
    state = VaultState(base)

    app = FastAPI(title="ENCLAVE Zero-Trust Deal Room API", version="2.0.0")
    app.state.vault = state

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type"],
    )
    app.middleware("http")(apply_security_headers)

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "service": "enclave-vault", "version": "2.0.0", "sealed_files": len(state.files)}

    @app.get("/api/overview")
    def overview() -> dict[str, Any]:
        now = int(time.time())
        active_tickets = sum(
            1
            for t in state.kdc.tickets.values()
            if not t["revoked"] and t["exp"] > now and t["downloads_used"] < t["max_downloads"]
        )
        revoked_tickets = sum(1 for t in state.kdc.tickets.values() if t["revoked"])
        rsa_count = sum(1 for f in state.files.values() if "RSA" in f["key_exchange"])
        dh_count = len(state.files) - rsa_count
        migrated_count = sum(1 for d in state.des_queue if d["migrated"])

        matrix_by_room = []
        for room in DEAL_ROOMS:
            rf = [f for f in state.files.values() if f["room_id"] == room["id"]]
            verified = sum(1 for f in rf if not f["tampered"])
            matrix_by_room.append(
                {
                    "room_id": room["id"],
                    "enc": f"{len(rf)}/{len(rf)}",
                    "hmac": f"{verified}/{len(rf)}",
                    "sig": f"{verified}/{len(rf)}",
                    "x509": f"{len(rf)}/{len(rf)}",
                }
            )

        return {
            "kpis": {
                "active_rooms": len(DEAL_ROOMS),
                "sealed_documents": len(state.files),
                "active_tickets": active_tickets,
                "revoked_tickets": revoked_tickets,
                "blocked_threats": state.blocked_threats,
            },
            "envelope_mix": {
                "total": len(state.files),
                "aes_rsa": rsa_count,
                "aes_dh": dh_count,
                "des_migrated": migrated_count,
            },
            "verification_matrix": matrix_by_room,
            "recent_audit": state.list_audit("ALL")[:6],
            "audit_chain": state.verify_audit_chain(),
        }

    @app.get("/api/rooms")
    def list_rooms() -> list[dict[str, Any]]:
        out = []
        for room in DEAL_ROOMS:
            count = sum(1 for f in state.files.values() if f["room_id"] == room["id"])
            out.append({**room, "file_count": count})
        return out

    @app.post("/api/rooms/{room_id}/rotate")
    def rotate_room(room_id: str) -> dict[str, Any]:
        if not any(r["id"] == room_id for r in DEAL_ROOMS):
            raise HTTPException(status_code=404, detail="Room not found.")
        return state.rotate_room_keys(room_id)

    @app.get("/api/files")
    def list_files(room_id: str = Query(default="")) -> list[dict[str, Any]]:
        items = list(state.files.values())
        if room_id:
            items = [f for f in items if f["room_id"] == room_id]
        return [{k: v for k, v in f.items() if k != "evlt_path"} for f in items]

    @app.get("/api/files/{file_id}")
    def get_file(file_id: str) -> dict[str, Any]:
        if file_id not in state.files:
            raise HTTPException(status_code=404, detail="Sealed file not found.")
        return state.get_file_detail(file_id)

    @app.get("/api/files/{file_id}/hex-diff")
    def file_hex_diff(file_id: str) -> dict[str, Any]:
        if file_id not in state.files:
            raise HTTPException(status_code=404, detail="Sealed file not found.")
        return state.get_hex_diff(file_id)

    @app.get("/api/files/{file_id}/download-evlt")
    def download_evlt(file_id: str) -> Response:
        if file_id not in state.files:
            raise HTTPException(status_code=404, detail="Sealed file not found.")
        fname, text = state.get_raw_evlt_text(file_id)
        safe = sanitize_filename(fname, "sealed.evlt")
        return Response(
            content=text,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{safe}"'},
        )

    @app.post("/api/files/{file_id}/restore")
    def restore_file(file_id: str) -> dict[str, Any]:
        if file_id not in state.files:
            raise HTTPException(status_code=404, detail="Sealed file not found.")
        return state.restore_file(file_id)

    @app.post("/api/files/seal", status_code=201)
    def seal_text(payload: SealTextRequest) -> dict[str, Any]:
        return state.seal_document(
            plaintext=payload.content.encode("utf-8"),
            room_id=payload.room_id,
            filename=sanitize_filename(payload.filename, "document.txt"),
            mime_type="text/plain",
            key_exchange=payload.key_exchange,
            prng_mode=payload.prng_mode,
        )

    @app.post("/api/files/upload", status_code=201)
    async def seal_upload(
        file: UploadFile = File(...),
        room_id: str = Form("ROOM-04"),
        key_exchange: str = Form("RSA-2048-OAEP"),
        prng_mode: str = Form("CSPRNG"),
    ) -> dict[str, Any]:
        raw = await file.read()
        if len(raw) > 10 * 1024 * 1024:
            raise HTTPException(status_code=413, detail="Maximum upload size is 10 MB.")
        return state.seal_document(
            plaintext=raw,
            room_id=room_id,
            filename=sanitize_filename(file.filename or "document.bin"),
            mime_type=file.content_type or "application/octet-stream",
            key_exchange=key_exchange,
            prng_mode=prng_mode,
        )

    @app.post("/api/files/{file_id}/tamper")
    def tamper(file_id: str) -> dict[str, Any]:
        if file_id not in state.files:
            raise HTTPException(status_code=404, detail="Sealed file not found.")
        return state.tamper_file(file_id)

    @app.post("/api/files/{file_id}/unseal")
    def unseal(file_id: str, payload: UnsealRequest | None = None) -> dict[str, Any]:
        if file_id not in state.files:
            raise HTTPException(status_code=404, detail="Sealed file not found.")
        res = state.verify_and_unseal(file_id, ticket_id=payload.ticket_id if payload else None)
        res.pop("raw_plaintext", None)
        return res

    @app.post("/api/files/{file_id}/download-verified")
    def download_verified(file_id: str, payload: UnsealRequest | None = None) -> Response:
        if file_id not in state.files:
            raise HTTPException(status_code=404, detail="Sealed file not found.")
        res = state.verify_and_unseal(file_id, ticket_id=payload.ticket_id if payload else None)
        if not res["verified"] or res["raw_plaintext"] is None:
            raise HTTPException(status_code=403, detail=f"Blocked at Gate {res['failed_gate']}: {res['code']}")
        safe = sanitize_filename(state.files[file_id]["filename"], "verified.bin")
        return Response(
            content=res["raw_plaintext"],
            media_type="application/octet-stream",
            headers={"Content-Disposition": f'attachment; filename="{safe}"'},
        )

    @app.post("/api/dh/simulate")
    def dh_simulate(payload: DhRequest) -> dict[str, Any]:
        return state.run_dh(**payload.model_dump())

    @app.get("/api/tickets")
    def list_tickets() -> list[dict[str, Any]]:
        now = int(time.time())
        rows = []
        for t in state.kdc.tickets.values():
            ttl_left = max(0, t["exp"] - now)
            status = (
                "Revoked"
                if t["revoked"]
                else "Expired"
                if ttl_left == 0
                else "Exhausted"
                if t["downloads_used"] >= t["max_downloads"]
                else "Active"
            )
            rows.append({**t, "ttl_remaining_sec": ttl_left, "status": status})
        return rows

    @app.post("/api/tickets", status_code=201)
    def issue_ticket(payload: IssueTicketRequest) -> dict[str, Any]:
        t = state.kdc.issue_ticket(
            guest_name=payload.guest_name,
            guest_email=payload.guest_email,
            room_id=payload.room_id,
            ttl_seconds=int(payload.ttl_hours * 3600),
            max_downloads=payload.max_downloads,
        )
        state.log_event(
            event_type="TICKET_ISSUED",
            category="TICKETS",
            actor="Dr. Elena Vance",
            room_id=payload.room_id,
            target=f"{t['ticket_id']} ({payload.guest_name})",
            detail=f"Issued Kerberos ticket TTL {payload.ttl_hours}h, quota {payload.max_downloads} downloads.",
            outcome="Completed",
        )
        return t

    @app.post("/api/tickets/{ticket_id}/revoke")
    def revoke_ticket(ticket_id: str) -> dict[str, Any]:
        try:
            t = state.kdc.revoke_ticket(ticket_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="Ticket not found.") from exc
        state.log_event(
            event_type="TICKET_REVOKED",
            category="TICKETS",
            actor="Dr. Elena Vance",
            room_id=t["room_id"],
            target=f"{ticket_id} ({t['guest_name']})",
            detail="Ticket immediately revoked at KDC.",
            outcome="Revoked",
        )
        return t

    @app.get("/api/migration")
    def list_migration() -> list[dict[str, Any]]:
        return state.des_queue

    @app.post("/api/migration/{item_id}/upgrade")
    def upgrade_migration(item_id: str) -> dict[str, Any]:
        try:
            return state.migrate_des_item(item_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="Legacy record not found.") from exc

    @app.post("/api/migration/upgrade-all")
    def upgrade_all_migration() -> list[dict[str, Any]]:
        return state.migrate_all_des()

    @app.get("/api/pki")
    def get_pki() -> dict[str, Any]:
        certs = [
            {k: v for k, v in rec.items() if k not in ("priv_pem", "pub_pem", "cert_pem")}
            for rec in state.pki.issued.values()
        ]
        return {"root_ca": state.pki.root_info(), "certificates": certs, "crl_count": len(state.pki.revoked_serials)}

    @app.post("/api/pki/issue", status_code=201)
    def issue_cert(payload: IssueCertRequest) -> dict[str, Any]:
        rec = state.pki.issue_certificate(
            common_name=payload.common_name,
            organization=payload.organization,
            role=payload.role,
        )
        state.log_event(
            event_type="CERT_ISSUED",
            category="PKI",
            actor="ENCLAVE Root CA G2",
            room_id="GLOBAL",
            target=payload.common_name,
            detail=f"Issued X.509 v3 cert serial {rec['serial_hex'][:12]}…",
            outcome="Completed",
        )
        return {k: v for k, v in rec.items() if k not in ("priv_pem", "pub_pem", "cert_pem")}

    @app.post("/api/pki/{serial_hex}/verify")
    def verify_cert(serial_hex: str) -> dict[str, Any]:
        rec = state.pki.issued.get(serial_hex)
        if not rec:
            raise HTTPException(status_code=404, detail="Certificate not found.")
        return state.pki.verify_certificate(rec["cert_pem"])

    @app.post("/api/pki/{serial_hex}/revoke")
    def revoke_cert(serial_hex: str) -> dict[str, Any]:
        try:
            res = state.pki.revoke_certificate(serial_hex)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="Certificate not found.") from exc
        state.log_event(
            event_type="CERT_REVOKED",
            category="THREATS",
            actor="Dr. Elena Vance",
            room_id="GLOBAL",
            target=res["common_name"],
            detail=f"Added serial {serial_hex[:12]}… to active CRL.",
            outcome="Revoked",
        )
        return res

    @app.get("/api/pki/{serial_hex}/pem")
    def get_cert_pem(serial_hex: str) -> dict[str, str]:
        rec = state.pki.issued.get(serial_hex)
        if not rec:
            raise HTTPException(status_code=404, detail="Certificate not found.")
        return {"serial_hex": serial_hex, "pem": rec["cert_pem"]}

    @app.get("/api/audit")
    def get_audit(category: str = Query(default="ALL")) -> list[dict[str, Any]]:
        return state.list_audit(category)

    @app.get("/api/audit/verify")
    def verify_audit() -> dict[str, Any]:
        return state.verify_audit_chain()

    @app.post("/api/audit/simulate-tamper")
    def simulate_audit_tamper() -> dict[str, Any]:
        return state.simulate_audit_tamper()

    @app.get("/api/audit/export.csv")
    def export_audit_csv() -> Response:
        rows = state.list_audit("ALL")
        csv_body = render_safe_csv(
            ["Seq", "Event ID", "Timestamp", "Type", "Actor", "Room", "Target", "Detail", "Hash", "Outcome"],
            [[r["seq"], r["event_id"], r["timestamp_utc"], r["event_type"], r["actor"], r["room_id"], r["target"], r["detail"], r["proof_hash"], r["outcome"]] for r in rows],
        )
        return Response(
            content=csv_body,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="enclave-audit.csv"'},
        )

    @app.get("/api/audit/export.json")
    def export_audit_json() -> Response:
        payload = {"chain": state.verify_audit_chain(), "events": state.list_audit("ALL")}
        return Response(
            content=json.dumps(payload, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="enclave-audit.json"'},
        )

    @app.post("/api/lab/elgamal-sign")
    def lab_elgamal_sign(payload: ElGamalSignRequest) -> dict[str, Any]:
        return state.elgamal_lab_sign(payload.message)

    @app.post("/api/lab/elgamal-verify")
    def lab_elgamal_verify(payload: ElGamalVerifyRequest) -> dict[str, Any]:
        return state.elgamal_lab_verify(payload.message, payload.signature)

    @app.get("/api/lab/prng-compare")
    def lab_prng_compare() -> dict[str, Any]:
        return compare_prng_sources(2048)

    @app.get("/api/search")
    def omni_search(q: str = Query(default="")) -> dict[str, Any]:
        return state.search_all(q)

    @app.get("/api/benchmarks")
    def get_benchmarks() -> dict[str, Any]:
        return run_cipher_benchmarks()

    @app.get("/api/verification-matrix")
    def get_verification_matrix() -> list[dict[str, Any]]:
        return run_adversarial_matrix()

    return app


app = create_app()
