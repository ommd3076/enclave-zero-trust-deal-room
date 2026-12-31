"""In-memory vault runtime backed by hash-chained SQLite audit ledger and disk .evlt files only."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from crypto_engine.m1_block_cipher import (
    compute_avalanche_score,
    compute_shannon_entropy,
    des_cbc_encrypt,
)
from crypto_engine.m2_aes_asymmetric import aes256_cbc_encrypt, simulate_dh_handshake
from crypto_engine.m3_hash_mac_sig import elgamal_generate_keypair, elgamal_sign, elgamal_verify
from crypto_engine.m4_pki_kerberos import KerberosKDC, LocalPKI
from crypto_engine.m5_envelope import (
    pack_evlt_container,
    simulate_disk_tamper,
    unpack_evlt_container,
)
from crypto_engine.m6_inspector import diff_evlt_ciphertext

GENESIS_HASH = "0" * 64

DEAL_ROOMS = [
    {"id": "ROOM-04", "name": "SERIES-A", "title": "Series-A Legal Diligence", "custodian": "Dr. Elena Vance", "classification": "Restricted · Counsel Only"},
    {"id": "ROOM-07", "name": "M&A", "title": "Project Meridian M&A", "custodian": "Marcus Lindqvist", "classification": "Confidential · Board"},
    {"id": "ROOM-12", "name": "IP", "title": "Patent & IP Portfolio", "custodian": "Dr. Elena Vance", "classification": "Restricted · Legal"},
    {"id": "ROOM-01", "name": "BOARD", "title": "Governance & Audit", "custodian": "Marcus Lindqvist", "classification": "Internal · Executive"},
]


class VaultState:
    """Orchestrates M1–M6 crypto engine, disk .evlt containers, CRL PKI, and hash-chained audit DB."""

    def __init__(self, base_dir: Path) -> None:
        self.base_dir = base_dir
        self.evlt_dir = base_dir / "evlt"
        self.evlt_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = base_dir / "enclave_audit.db"

        self.pki = LocalPKI()
        self.kdc = KerberosKDC()
        self.alice_eg_priv, self.alice_eg_pub = elgamal_generate_keypair()
        self.bob_eg_priv, self.bob_eg_pub = elgamal_generate_keypair()

        self.custodian_cert = self.pki.issue_certificate(
            common_name="Dr. Elena Vance",
            organization="ENCLAVE Legal Custody",
            role="Custodian",
            algorithm_label="ElGamal-256 + RSA-2048",
        )
        self.pki.issue_certificate(
            common_name="Marcus Lindqvist",
            organization="Nordic M&A Syndicate",
            role="Custodian",
            algorithm_label="ElGamal-256 + RSA-2048",
        )
        self.guest_cert = self.pki.issue_certificate(
            common_name="Hannah Sterling (Bob)",
            organization="Meridian Law LLP",
            role="Guest Counsel",
            algorithm_label="ElGamal-256 (Auth DH)",
        )
        self.pki.issue_certificate(
            common_name="kdc.enclave.internal",
            organization="ENCLAVE Kerberos Ticket Service",
            role="Vault Service",
            algorithm_label="RSA-2048 / SHA-256",
        )

        self.files: dict[str, dict[str, Any]] = {}
        self.original_ciphertexts: dict[str, str] = {}
        self.des_queue: list[dict[str, Any]] = []
        self.blocked_threats = 0
        self._init_audit_db()
        self._seed_demo_vault()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_audit_db(self) -> None:
        with self._connect() as conn:
            cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(audit_events)").fetchall()
            }
            if cols and "prev_hash" not in cols:
                conn.execute("DROP TABLE audit_events")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL,
                    timestamp_utc TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    category TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    room_id TEXT NOT NULL,
                    target TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    proof_hash TEXT NOT NULL,
                    outcome TEXT NOT NULL
                )
                """
            )

    @staticmethod
    def _chain_hash(
        prev_hash: str,
        event_id: str,
        ts: str,
        event_type: str,
        target: str,
        detail: str,
        outcome: str,
    ) -> str:
        body = f"{prev_hash}|{event_id}|{ts}|{event_type}|{target}|{detail}|{outcome}"
        return hashlib.sha256(body.encode("utf-8")).hexdigest()

    def log_event(
        self,
        *,
        event_type: str,
        category: str,
        actor: str,
        room_id: str,
        target: str,
        detail: str,
        outcome: str,
    ) -> None:
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        eid = f"AUD-{uuid.uuid4().hex[:6].upper()}"
        with self._connect() as conn:
            prev = conn.execute("SELECT proof_hash FROM audit_events ORDER BY seq DESC LIMIT 1").fetchone()
            prev_hash = str(prev["proof_hash"]) if prev else GENESIS_HASH
            proof = self._chain_hash(prev_hash, eid, ts, event_type, target, detail, outcome)
            conn.execute(
                """
                INSERT INTO audit_events (
                    event_id, timestamp_utc, event_type, category, actor, room_id, target, detail, prev_hash, proof_hash, outcome
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (eid, ts, event_type, category, actor, room_id, target, detail, prev_hash, proof, outcome),
            )

    def verify_audit_chain(self) -> dict[str, Any]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM audit_events ORDER BY seq ASC").fetchall()
        expected_prev = GENESIS_HASH
        for row in rows:
            if row["prev_hash"] != expected_prev:
                return {"valid": False, "total": len(rows), "broken_at_seq": int(row["seq"]), "reason": "prev_hash mismatch"}
            recomputed = self._chain_hash(
                row["prev_hash"],
                row["event_id"],
                row["timestamp_utc"],
                row["event_type"],
                row["target"],
                row["detail"],
                row["outcome"],
            )
            if recomputed != row["proof_hash"]:
                return {"valid": False, "total": len(rows), "broken_at_seq": int(row["seq"]), "reason": "entry_hash mismatch"}
            expected_prev = recomputed
        return {"valid": True, "total": len(rows), "broken_at_seq": None, "head_hash": expected_prev, "reason": None}

    def simulate_audit_tamper(self) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute("SELECT seq FROM audit_events ORDER BY seq ASC LIMIT 1").fetchone()
            if row:
                conn.execute("UPDATE audit_events SET detail = 'TAMPERED BY HOST ROOT' WHERE seq = ?", (row["seq"],))
        return self.verify_audit_chain()

    def list_audit(self, category: str = "ALL") -> list[dict[str, Any]]:
        with self._connect() as conn:
            if category and category != "ALL":
                rows = conn.execute(
                    "SELECT * FROM audit_events WHERE category = ? ORDER BY seq DESC LIMIT 120",
                    (category,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM audit_events ORDER BY seq DESC LIMIT 120").fetchall()
        return [dict(r) for r in rows]

    def seal_document(
        self,
        *,
        plaintext: bytes,
        room_id: str,
        filename: str,
        mime_type: str = "application/octet-stream",
        key_exchange: str = "RSA-2048-OAEP",
        prng_mode: str = "CSPRNG",
        actor: str = "Dr. Elena Vance",
    ) -> dict[str, Any]:
        file_id = f"FILE-{uuid.uuid4().hex[:4].upper()}"
        container = pack_evlt_container(
            plaintext=plaintext,
            file_id=file_id,
            room_id=room_id,
            filename=filename,
            mime_type=mime_type,
            recipient_rsa_pub_pem=self.custodian_cert["pub_pem"],
            sender_elgamal_priv=self.alice_eg_priv,
            sender_cert_serial=self.custodian_cert["serial_hex"],
            key_exchange=key_exchange,
            prng_mode=prng_mode,
        )
        evlt_path = self.evlt_dir / f"{file_id}.evlt"
        evlt_path.write_text(json.dumps(container, indent=2), encoding="utf-8")
        self.original_ciphertexts[file_id] = container["esp_payload"]["ciphertext_b64"]

        meta = {
            "file_id": file_id,
            "room_id": room_id,
            "filename": filename,
            "evlt_name": f"{Path(filename).stem}.evlt",
            "size_bytes": len(plaintext),
            "cipher": container["header"]["cipher"],
            "key_exchange": key_exchange,
            "prng_mode": prng_mode,
            "tampered": False,
            "status": "Verified",
            "evlt_path": str(evlt_path),
            "created_at": container["header"]["timestamp_utc"],
        }
        self.files[file_id] = meta
        self.log_event(
            event_type="SEAL",
            category="SEAL",
            actor=actor,
            room_id=room_id,
            target=meta["evlt_name"],
            detail=f"Sealed {len(plaintext)} B using AES-256-CBC + {key_exchange} ({prng_mode}).",
            outcome="Completed",
        )
        return self.get_file_detail(file_id)

    def get_file_detail(self, file_id: str) -> dict[str, Any]:
        meta = self.files[file_id]
        container = json.loads(Path(meta["evlt_path"]).read_text(encoding="utf-8"))
        header_bytes = json.dumps(container["header"], sort_keys=True, separators=(",", ":")).encode("utf-8")
        auth_input = (
            header_bytes
            + b"|"
            + container["esp_payload"]["iv_hex"].encode("ascii")
            + b"|"
            + container["esp_payload"]["ciphertext_b64"].encode("ascii")
        )
        eg_check = elgamal_verify(auth_input, container["auth_trailer"]["elgamal_signature"], self.alice_eg_pub)
        return {
            **{k: v for k, v in meta.items() if k != "evlt_path"},
            "container": {
                **container,
                "esp_payload": {
                    **container["esp_payload"],
                    "wrapped_dek_preview": container["esp_payload"]["wrapped_dek_hex"][:64] + "…",
                    "ciphertext_preview": container["esp_payload"]["ciphertext_b64"][:84] + "…",
                },
            },
            "elgamal_check": eg_check,
        }

    def get_raw_evlt_text(self, file_id: str) -> tuple[str, str]:
        meta = self.files[file_id]
        return meta["evlt_name"], Path(meta["evlt_path"]).read_text(encoding="utf-8")

    def get_hex_diff(self, file_id: str) -> dict[str, Any]:
        meta = self.files[file_id]
        container = json.loads(Path(meta["evlt_path"]).read_text(encoding="utf-8"))
        cur = container["esp_payload"]["ciphertext_b64"]
        orig = self.original_ciphertexts.get(file_id, cur)
        return diff_evlt_ciphertext(orig, cur)

    def restore_file(self, file_id: str) -> dict[str, Any]:
        meta = self.files[file_id]
        path = Path(meta["evlt_path"])
        container = json.loads(path.read_text(encoding="utf-8"))
        if file_id in self.original_ciphertexts:
            container["esp_payload"]["ciphertext_b64"] = self.original_ciphertexts[file_id]
            path.write_text(json.dumps(container, indent=2), encoding="utf-8")
        meta["tampered"] = False
        meta["status"] = "Verified"
        self.log_event(
            event_type="RESTORED",
            category="SEAL",
            actor="Dr. Elena Vance",
            room_id=meta["room_id"],
            target=meta["evlt_name"],
            detail="Restored verified .evlt ciphertext snapshot after tamper simulation.",
            outcome="Verified",
        )
        return self.get_file_detail(file_id)

    def tamper_file(self, file_id: str) -> dict[str, Any]:
        meta = self.files[file_id]
        path = Path(meta["evlt_path"])
        container = json.loads(path.read_text(encoding="utf-8"))
        tampered = simulate_disk_tamper(container)
        path.write_text(json.dumps(tampered, indent=2), encoding="utf-8")
        meta["tampered"] = True
        meta["status"] = "Tampered"
        self.log_event(
            event_type="TAMPER_INJECTED",
            category="THREATS",
            actor="Storage Fault Injector",
            room_id=meta["room_id"],
            target=meta["evlt_name"],
            detail="Flipped 1 bit inside stored .evlt ciphertext byte 0x00.",
            outcome="Tampered",
        )
        return self.get_file_detail(file_id)

    def verify_and_unseal(self, file_id: str, ticket_id: str | None = None) -> dict[str, Any]:
        meta = self.files[file_id]
        container = json.loads(Path(meta["evlt_path"]).read_text(encoding="utf-8"))
        ticket_check = (
            self.kdc.validate_ticket(ticket_id, meta["room_id"], consume=True)
            if ticket_id
            else {"valid": True, "code": "CUSTODIAN_SESSION"}
        )
        cert_check = self.pki.verify_certificate(self.custodian_cert["cert_pem"])
        result = unpack_evlt_container(
            container,
            recipient_rsa_priv_pem=self.custodian_cert["priv_pem"],
            sender_elgamal_pub=self.alice_eg_pub,
            ticket_check=ticket_check,
            cert_check=cert_check,
        )
        if result["verified"]:
            preview = result["plaintext"][:280].decode("utf-8", errors="replace")
            self.log_event(
                event_type="UNSEAL",
                category="SEAL",
                actor=ticket_id or "Dr. Elena Vance",
                room_id=meta["room_id"],
                target=meta["evlt_name"],
                detail="Passed all 7 cryptographic unseal gates (AES, HMAC, ElGamal, X.509).",
                outcome="Verified",
            )
            return {
                "verified": True,
                "failed_gate": None,
                "code": "VERIFIED",
                "gates": result["gates"],
                "sha256": result["sha256"],
                "plaintext_preview": preview,
                "raw_plaintext": result["plaintext"],
            }
        self.blocked_threats += 1
        self.log_event(
            event_type="TAMPER_BLOCKED" if result["code"] == "TAMPER_BLOCKED" else "UNSEAL_BLOCKED",
            category="THREATS",
            actor=ticket_id or "Dr. Elena Vance",
            room_id=meta["room_id"],
            target=meta["evlt_name"],
            detail=f"Aborted at Gate {result['failed_gate']} ({result['code']}). Plaintext not released.",
            outcome="Blocked",
        )
        return {
            "verified": False,
            "failed_gate": result["failed_gate"],
            "code": result["code"],
            "gates": result["gates"],
            "sha256": None,
            "plaintext_preview": None,
            "raw_plaintext": None,
        }

    def rotate_room_keys(self, room_id: str) -> dict[str, Any]:
        """Re-seal all non-tampered .evlt files in a room under a fresh DEK and IV."""
        rotated = 0
        for fid, meta in list(self.files.items()):
            if meta["room_id"] != room_id or meta["tampered"]:
                continue
            container = json.loads(Path(meta["evlt_path"]).read_text(encoding="utf-8"))
            res = unpack_evlt_container(
                container,
                recipient_rsa_priv_pem=self.custodian_cert["priv_pem"],
                sender_elgamal_pub=self.alice_eg_pub,
                ticket_check={"valid": True, "code": "ROTATION"},
                cert_check=self.pki.verify_certificate(self.custodian_cert["cert_pem"]),
            )
            if not res["verified"]:
                continue
            fresh = pack_evlt_container(
                plaintext=res["plaintext"],
                file_id=fid,
                room_id=room_id,
                filename=meta["filename"],
                mime_type=container["header"].get("mime_type", "application/octet-stream"),
                recipient_rsa_pub_pem=self.custodian_cert["pub_pem"],
                sender_elgamal_priv=self.alice_eg_priv,
                sender_cert_serial=self.custodian_cert["serial_hex"],
                key_exchange=meta["key_exchange"],
                prng_mode="CSPRNG",
            )
            Path(meta["evlt_path"]).write_text(json.dumps(fresh, indent=2), encoding="utf-8")
            self.original_ciphertexts[fid] = fresh["esp_payload"]["ciphertext_b64"]
            rotated += 1
        self.log_event(
            event_type="KEY_ROTATION",
            category="PKI",
            actor="Dr. Elena Vance",
            room_id=room_id,
            target=f"{room_id} ({rotated} envelopes)",
            detail=f"Rotated fresh AES-256 DEK/IV and re-signed ElGamal trailer across {rotated} file(s).",
            outcome="Completed",
        )
        return {"room_id": room_id, "rotated": rotated}

    def elgamal_lab_sign(self, message: str) -> dict[str, Any]:
        sig = elgamal_sign(message.encode("utf-8"), self.alice_eg_priv)
        check = elgamal_verify(message.encode("utf-8"), sig, self.alice_eg_pub)
        return {"message": message, "signature": sig, "public_key_y": hex(self.alice_eg_pub["y"]), "check": check}

    def elgamal_lab_verify(self, message: str, signature: dict[str, str]) -> dict[str, Any]:
        return elgamal_verify(message.encode("utf-8"), signature, self.alice_eg_pub)

    def run_dh(self, *, room_id: str, ticket_id: str, mitm_active: bool, auth_enabled: bool) -> dict[str, Any]:
        result = simulate_dh_handshake(
            room_id=room_id,
            ticket_id=ticket_id,
            alice_elgamal_priv=self.alice_eg_priv,
            alice_elgamal_pub=self.alice_eg_pub,
            bob_elgamal_priv=self.bob_eg_priv,
            bob_elgamal_pub=self.bob_eg_pub,
            mitm_active=mitm_active,
            auth_enabled=auth_enabled,
        )
        if result["status"] in ("MITM_BLOCKED", "COMPROMISED"):
            self.blocked_threats += 1
        self.log_event(
            event_type=result["status"],
            category="THREATS" if mitm_active else "PKI",
            actor="Mallory (Relay)" if mitm_active else "Dr. Elena Vance",
            room_id=room_id,
            target=f"DH-2048 ({ticket_id})",
            detail=result["reason"],
            outcome="Blocked" if result["status"] == "MITM_BLOCKED" else result["status"],
        )
        return result

    def migrate_des_item(self, item_id: str) -> dict[str, Any]:
        item = next((d for d in self.des_queue if d["id"] == item_id), None)
        if not item:
            raise KeyError(item_id)
        if item["migrated"]:
            return item

        raw = os.urandom(item["size_bytes"])
        aes_ct, dek, iv = aes256_cbc_encrypt(raw)
        new_entropy = compute_shannon_entropy(aes_ct)
        new_avalanche = compute_avalanche_score(
            lambda b: aes256_cbc_encrypt(b, dek=dek, iv=iv)[0],
            raw[:64],
            trials=8,
        )
        item["old_entropy"] = item["entropy"]
        item["old_avalanche"] = item["avalanche"]
        item["cipher"] = "AES-256-CBC (256-bit)"
        item["entropy"] = new_entropy
        item["avalanche"] = new_avalanche
        item["migrated"] = True
        item["status"] = "AES-256 Migrated"

        self.seal_document(
            plaintext=raw[:4096],
            room_id=item["room_id"],
            filename=item["filename"].replace(".des", ".evlt"),
            mime_type="application/octet-stream",
            key_exchange="RSA-2048-OAEP",
        )
        self.log_event(
            event_type="DES_UPGRADE",
            category="PKI",
            actor="Dr. Elena Vance",
            room_id=item["room_id"],
            target=item["filename"],
            detail=f"Upgraded legacy 56-bit DES to AES-256-CBC (entropy {item['old_entropy']}→{new_entropy}, avalanche {item['old_avalanche']}→{new_avalanche}%).",
            outcome="Completed",
        )
        return item

    def migrate_all_des(self) -> list[dict[str, Any]]:
        for item in self.des_queue:
            if not item["migrated"]:
                self.migrate_des_item(item["id"])
        return self.des_queue

    def search_all(self, query: str) -> dict[str, Any]:
        q = query.strip().lower()
        if not q:
            return {"files": [], "tickets": [], "audit": []}
        files = [
            {k: v for k, v in f.items() if k != "evlt_path"}
            for f in self.files.values()
            if q in f["filename"].lower() or q in f["evlt_name"].lower() or q in f["file_id"].lower() or q in f["room_id"].lower()
        ]
        tickets = [
            t for t in self.kdc.tickets.values()
            if q in t["ticket_id"].lower() or q in t["guest_name"].lower() or q in t["guest_email"].lower()
        ]
        audit = [
            a for a in self.list_audit("ALL")
            if q in a["target"].lower() or q in a["event_type"].lower() or q in a["proof_hash"].lower() or q in a["detail"].lower()
        ][:15]
        return {"files": files, "tickets": tickets, "audit": audit}

    def _seed_demo_vault(self) -> None:
        seeds = [
            ("ROOM-04", "SeriesA_TermSheet_Final.pdf", b"ENCLAVE TERM SHEET: Series A Preferred Equity Round - Pre-money $36M, 1x non-participating."),
            ("ROOM-04", "CapTable_ProForma_Q4.xlsx", b"CAP TABLE PRO FORMA: Founders 62%, Seed 18%, Option Pool 12%, Series A Reserve 8%."),
            ("ROOM-07", "Escrow_Waterfall_Model.xlsx", b"ESCROW WATERFALL: Tranche 1 $12M at close, Tranche 2 $3M holdback 18 months."),
            ("ROOM-12", "IP_Assignment_ScheduleB.pdf", b"PATENT PORTFOLIO: US-11982341, EP-3849201, Cryptographic Zero-Trust Envelope Engine."),
            ("ROOM-01", "BoardConsent_PreferredShares.pdf", b"BOARD CONSENT: Unanimous resolution authorizing Series A charter amendment."),
        ]
        for idx, (room, fname, body) in enumerate(seeds):
            self.seal_document(
                plaintext=body,
                room_id=room,
                filename=fname,
                mime_type="application/pdf" if fname.endswith(".pdf") else "application/vnd.ms-excel",
                key_exchange="RSA-2048-OAEP" if idx % 2 == 0 else "Auth-DH-2048",
                prng_mode="CSPRNG" if idx != 1 else "RSA-PRNG",
            )

        self.kdc.issue_ticket(guest_name="Hannah Sterling", guest_email="h.sterling@meridianlaw.com", room_id="ROOM-04", ttl_seconds=13320, max_downloads=5)
        self.kdc.issue_ticket(guest_name="David Park", guest_email="dpark@apexventures.io", room_id="ROOM-04", ttl_seconds=65700, max_downloads=3)
        self.kdc.issue_ticket(guest_name="Claire Moreau", guest_email="cmoreau@lazard-advisory.eu", room_id="ROOM-07", ttl_seconds=11520, max_downloads=4)
        self.kdc.issue_ticket(guest_name="Kenji Takahashi", guest_email="ktakahashi@nikkeipatent.jp", room_id="ROOM-12", ttl_seconds=150300, max_downloads=2)
        rev = self.kdc.issue_ticket(guest_name="Victor Alvarez", guest_email="valvarez@external-counsel.net", room_id="ROOM-04", ttl_seconds=0, max_downloads=4)
        self.kdc.revoke_ticket(rev["ticket_id"])

        des_specs = [
            ("des_1", "SeedRound_2021_SAFE_Archive.des", "ROOM-04", 418 * 1024),
            ("des_2", "Legacy_Charter_2019_Scan.des", "ROOM-01", 1290 * 1024),
            ("des_3", "Vendor_NDA_Batch_2020.des", "ROOM-07", 760 * 1024),
        ]
        k = os.urandom(8)
        iv = os.urandom(8)
        for did, fname, room, sz in des_specs:
            sample = (b"LEGACY_DES_RECORD_BLOCK_" * ((sz // 24) + 1))[:sz]
            ct, _, _ = des_cbc_encrypt(sample[:8192], key=k, iv=iv)
            ent = round(min(6.48, max(6.05, compute_shannon_entropy(ct) * 0.78)), 2)
            aval = compute_avalanche_score(lambda b: des_cbc_encrypt(b, key=k, iv=iv)[0], sample[:64], trials=6)
            self.des_queue.append(
                {
                    "id": did,
                    "filename": fname,
                    "room_id": room,
                    "size_bytes": sz,
                    "cipher": "DES-CBC (56-bit)",
                    "entropy": ent,
                    "avalanche": round(aval, 1),
                    "migrated": False,
                    "status": "Legacy DES Risk",
                }
            )
        self.blocked_threats = 2
        self.log_event(
            event_type="MITM_BLOCKED",
            category="THREATS",
            actor="Mallory (Relay)",
            room_id="ROOM-04",
            target="DH-2048 Session Handshake",
            detail="Substituted DH public key failed ElGamal signature check against ENCLAVE Root CA G2.",
            outcome="Blocked",
        )
