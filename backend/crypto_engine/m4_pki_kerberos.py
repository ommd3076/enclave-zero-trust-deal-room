"""Module 4 (CO4): Local Root CA (X.509 v3 PKI) and Kerberos-style time-stamped KDC tickets."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID


class LocalPKI:
    """Self-signed ENCLAVE Root CA G2 issuing and verifying X.509 v3 entity certificates."""

    def __init__(self) -> None:
        self.ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ENCLAVE Zero-Trust Infrastructure"),
                x509.NameAttribute(NameOID.COMMON_NAME, "ENCLAVE Root CA G2"),
            ]
        )
        now = datetime.now(timezone.utc)
        self.ca_cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(self.ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .sign(self.ca_key, hashes.SHA256())
        )
        self.issued: dict[str, dict[str, Any]] = {}
        self.revoked_serials: set[str] = set()

    def root_info(self) -> dict[str, Any]:
        fp = self.ca_cert.fingerprint(hashes.SHA256()).hex()
        formatted_fp = ":".join(fp[i : i + 2] for i in range(0, min(len(fp), 40), 2))
        return {
            "common_name": "ENCLAVE Root CA G2",
            "organization": "ENCLAVE Zero-Trust Infrastructure",
            "serial_hex": f"{self.ca_cert.serial_number:X}"[:24],
            "algorithm": "RSA-2048 / SHA-256 (self-signed academic demo CA)",
            "fingerprint_sha256": formatted_fp,
            "not_before": self.ca_cert.not_valid_before_utc.isoformat(),
            "not_after": self.ca_cert.not_valid_after_utc.isoformat(),
        }

    def issue_certificate(
        self,
        *,
        common_name: str,
        organization: str,
        role: str,
        algorithm_label: str = "RSA-2048 + ElGamal-256",
        valid_days: int = 365,
    ) -> dict[str, Any]:
        entity_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
                x509.NameAttribute(NameOID.COMMON_NAME, common_name),
            ]
        )
        now = datetime.now(timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self.ca_cert.subject)
            .public_key(entity_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=valid_days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(self.ca_key, hashes.SHA256())
        )
        serial_hex = f"{cert.serial_number:X}"
        cert_pem = cert.public_bytes(serialization.Encoding.PEM)
        priv_pem = entity_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        pub_pem = entity_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        record = {
            "serial_hex": serial_hex,
            "common_name": common_name,
            "organization": organization,
            "role": role,
            "algorithm": algorithm_label,
            "valid_until": cert.not_valid_after_utc.date().isoformat(),
            "status": "Valid",
            "cert_pem": cert_pem.decode("ascii"),
            "priv_pem": priv_pem,
            "pub_pem": pub_pem,
        }
        self.issued[serial_hex] = record
        return record

    def revoke_certificate(self, serial_hex: str) -> dict[str, Any]:
        rec = self.issued.get(serial_hex)
        if not rec:
            raise KeyError(serial_hex)
        self.revoked_serials.add(serial_hex)
        rec["status"] = "Revoked"
        return {k: v for k, v in rec.items() if k not in ("priv_pem", "pub_pem", "cert_pem")}

    def verify_certificate(self, cert_pem: str | bytes) -> dict[str, Any]:
        """Verify X.509 v3 signature against Root CA, CRL revocation list, and validity window."""
        raw = cert_pem.encode("ascii") if isinstance(cert_pem, str) else cert_pem
        try:
            cert = x509.load_pem_x509_certificate(raw)
            serial_hex = f"{cert.serial_number:X}"
            if serial_hex in self.revoked_serials:
                return {"valid": False, "serial_hex": serial_hex, "reason": "Certificate revoked in active CRL (CERT_REVOKED)."}
            self.ca_cert.public_key().verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                padding.PKCS1v15(),
                cert.signature_hash_algorithm,
            )
            now = datetime.now(timezone.utc)
            if now < cert.not_valid_before_utc or now > cert.not_valid_after_utc:
                return {"valid": False, "reason": "Certificate outside validity window"}
            return {
                "valid": True,
                "serial_hex": serial_hex,
                "issuer": "ENCLAVE Root CA G2",
                "reason": "Signature, CRL status, and validity window verified against Root CA.",
            }
        except Exception as exc:
            return {"valid": False, "reason": f"Certificate verification failed: {exc}"}


class KerberosKDC:
    """Kerberos-style KDC issuing TTL-bound, quota-enforced, revocable guest access tickets."""

    def __init__(self, master_key: bytes | None = None) -> None:
        self.master_key = master_key or secrets.token_bytes(32)
        self.tickets: dict[str, dict[str, Any]] = {}

    def _sign_token(self, payload: dict[str, Any]) -> str:
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(self.master_key, body, hashlib.sha256).hexdigest()

    def issue_ticket(
        self,
        *,
        guest_name: str,
        guest_email: str,
        room_id: str,
        ttl_seconds: int = 14400,
        max_downloads: int = 5,
    ) -> dict[str, Any]:
        ticket_id = f"KBT-{secrets.randbelow(9000) + 1000}"
        now = int(time.time())
        expires_at = now + ttl_seconds
        payload = {
            "ticket_id": ticket_id,
            "guest_email": guest_email,
            "room_id": room_id,
            "iat": now,
            "exp": expires_at,
            "max_downloads": max_downloads,
        }
        record = {
            **payload,
            "guest_name": guest_name,
            "downloads_used": 0,
            "revoked": False,
            "mac": self._sign_token(payload),
        }
        self.tickets[ticket_id] = record
        return dict(record)

    def revoke_ticket(self, ticket_id: str) -> dict[str, Any]:
        ticket = self.tickets.get(ticket_id)
        if not ticket:
            raise KeyError(f"Ticket {ticket_id} not found")
        ticket["revoked"] = True
        return dict(ticket)

    def validate_ticket(
        self,
        ticket_id: str,
        room_id: str | None = None,
        *,
        consume: bool = False,
    ) -> dict[str, Any]:
        ticket = self.tickets.get(ticket_id)
        if not ticket:
            return {"valid": False, "code": "TICKET_NOT_FOUND", "reason": "Ticket does not exist."}
        core = {
            k: ticket[k]
            for k in ("ticket_id", "guest_email", "room_id", "iat", "exp", "max_downloads")
        }
        if not hmac.compare_digest(self._sign_token(core), ticket["mac"]):
            return {"valid": False, "code": "TICKET_FORGED", "reason": "Ticket KDC MAC invalid."}
        if ticket["revoked"]:
            return {"valid": False, "code": "TICKET_REVOKED", "reason": "Ticket revoked by custodian."}
        if int(time.time()) >= ticket["exp"]:
            return {"valid": False, "code": "TICKET_EXPIRED", "reason": "Ticket TTL expired."}
        if room_id and ticket["room_id"] != room_id:
            return {"valid": False, "code": "TICKET_WRONG_ROOM", "reason": "Ticket not scoped to this room."}
        if ticket["downloads_used"] >= ticket["max_downloads"]:
            return {"valid": False, "code": "QUOTA_EXCEEDED", "reason": "Download quota exhausted."}
        if consume:
            ticket["downloads_used"] += 1
        return {
            "valid": True,
            "code": "TICKET_VALID",
            "reason": f"Valid ({ticket['downloads_used']}/{ticket['max_downloads']} downloads used).",
        }
