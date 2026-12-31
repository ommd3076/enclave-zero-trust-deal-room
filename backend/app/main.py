"""FastAPI backend exposing ENCLAVE Zero-Trust Deal Room workflows."""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from app.benchmarks import run_adversarial_matrix, run_cipher_benchmarks
from app.vault_state import DEAL_ROOMS, VaultState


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


class UnsealRequest(BaseModel):
    ticket_id: str | None = None


def create_app(vault_dir: Path | None = None) -> FastAPI:
    base = vault_dir or Path(os.getenv("ENCLAVE_VAULT_DIR", "./vault_store"))
    state = VaultState(base)

    app = FastAPI(title="ENCLAVE Zero-Trust Deal Room API", version="1.0.0")
    app.state.vault = state

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type"],
    )

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "service": "enclave-vault", "sealed_files": len(state.files)}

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
        }

    @app.get("/api/rooms")
    def list_rooms() -> list[dict[str, Any]]:
        out = []
        for room in DEAL_ROOMS:
            count = sum(1 for f in state.files.values() if f["room_id"] == room["id"])
            out.append({**room, "file_count": count})
        return out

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

    @app.post("/api/files/seal", status_code=201)
    def seal_text(payload: SealTextRequest) -> dict[str, Any]:
        return state.seal_document(
            plaintext=payload.content.encode("utf-8"),
            room_id=payload.room_id,
            filename=payload.filename,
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
            filename=file.filename or "document.bin",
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
        return state.verify_and_unseal(file_id, ticket_id=payload.ticket_id if payload else None)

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

    @app.get("/api/pki")
    def get_pki() -> dict[str, Any]:
        certs = [
            {k: v for k, v in rec.items() if k not in ("priv_pem", "pub_pem", "cert_pem")}
            for rec in state.pki.issued.values()
        ]
        return {"root_ca": state.pki.root_info(), "certificates": certs}

    @app.post("/api/pki/{serial_hex}/verify")
    def verify_cert(serial_hex: str) -> dict[str, Any]:
        rec = state.pki.issued.get(serial_hex)
        if not rec:
            raise HTTPException(status_code=404, detail="Certificate not found.")
        return state.pki.verify_certificate(rec["cert_pem"])

    @app.get("/api/audit")
    def get_audit(category: str = Query(default="ALL")) -> list[dict[str, Any]]:
        return state.list_audit(category)

    @app.get("/api/benchmarks")
    def get_benchmarks() -> dict[str, Any]:
        return run_cipher_benchmarks()

    @app.get("/api/verification-matrix")
    def get_verification_matrix() -> list[dict[str, Any]]:
        return run_adversarial_matrix()

    return app


app = create_app()
