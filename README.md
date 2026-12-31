# ENCLAVE — Zero-Trust Deal Room (Secure File Vault)

**BISCR504 · Cryptography and Network Security (AY 2026–27)**
End-to-end cryptographic document sealing, Authenticated Diffie-Hellman MITM defense, ElGamal non-repudiation, X.509 v3 PKI with CRL revocation, Kerberos-style time-stamped access control, forensic hex inspection, and a SHA-256 hash-chained SQLite audit ledger.

| USN | Team Member |
|---|---|
| `4VV24IS102` | Om M Doddamani |
| `4VV24IS026` | Banappanakatti Ganesh |
| `4VV24IS005` | Abhiram Bhat |
| `4VV24IS176` | Vasudev S |

*Submitted to Prof. Kotreshi SN, Sr. Assistant Professor.*

---

## 6-Module Cryptographic Engine (`backend/crypto_engine/`)

| Module | File | Capabilities |
|---|---|---|
| **M1 (CO1)** | `m1_block_cipher.py` | Legacy 56-bit DES-CBC, Shannon entropy (`bits/byte`), 1-bit flip avalanche % |
| **M2 (CO2)** | `m2_aes_asymmetric.py` | AES-256-CBC, RSA-2048 OAEP wrap/unwrap, RSA-PRNG, RFC 3526 2048-bit DH + Mallory MITM simulator |
| **M3 (CO3)** | `m3_hash_mac_sig.py` | SHA-256, Encrypt-then-MAC HMAC-SHA256, pure-Python 256-bit ElGamal signatures ($g^{H(m)} \equiv y^r r^s \pmod p$) |
| **M4 (CO4)** | `m4_pki_kerberos.py` | Local Root CA (`ENCLAVE Root CA G2`), X.509 v3 issuance/verification, **CRL revocation enforcement**, Kerberos KDC (TTL, quota, revoke) |
| **M5 (CO4)** | `m5_envelope.py` | `EVLT-1.0` container packing, strict **7-gate unseal pipeline**, 1-bit disk tamper simulation, room key rotation |
| **M6 (Forensics)** | `m6_inspector.py` | Byte-level **hex diff**, 0–255 byte frequency histogram, CSPRNG vs RSA-PRNG uniformity & entropy analyzer |

## Strict 7-Gate Unseal Sequence

1. **Kerberos Ticket** (room scope, TTL expiry, download quota, revocation status)
2. **X.509 v3 Certificate** (chain verification against `ENCLAVE Root CA G2` + **CRL check**)
3. **RSA-2048 OAEP DEK Unwrap**
4. **Encrypt-then-MAC `HMAC-SHA256` Integrity** (`TAMPER_BLOCKED` on 1-bit disk mutation)
5. **ElGamal Signature Proof** ($g^{H(m)} \equiv y^r r^s \pmod p$)
6. **AES-256-CBC Decryption**
7. **Plaintext `SHA-256` Digest Match**

Plaintext documents are sealed in memory and **never written to disk** — only `.evlt` containers persist inside `vault_store/evlt/`.

## v2 API & Security Hardening (`backend/app/`)

- **Security middleware (`security_mw.py`)**: Strict HTTP security headers and upload `sanitize_filename()` defense (10 MB upload cap).
- **Formula-safe exports (`exports.py`)**: `GET /api/audit/export.csv` and `.json` protected against spreadsheet formula injection.
- **Hash-chained SQLite ledger (`vault_state.py`)**: Sequential `prev_hash` → `proof_hash` chain with auto-migration, `verify_audit_chain()`, and tamper simulation endpoint.
- **Operations & Lab routes**: `POST /api/rooms/{id}/rotate`, `POST /api/migration/upgrade-all`, `POST /api/pki/issue`, `POST /api/pki/{serial}/revoke`, `GET /api/pki/{serial}/pem`, `POST /api/lab/elgamal-sign`, `POST /api/lab/elgamal-verify`, `GET /api/lab/prng-compare`, `GET /api/search?q=`, hex diff snapshot/restore, and verified downloads.

## Sharp Monochrome UI (`frontend/`)

Built with React 18, TypeScript (strict), and Vite — strict monochrome palette (`#F7F8FA` / `#FFFFFF` / `#111315`) with semantic colors reserved solely for cryptographic verdicts, custom SVG charts, and 8 interactive views:

- **Dashboard**: KPI cards, SVG Protection Mix donut & benchmark charts, Room Verification Matrix, live 10 KB–5 MB AES vs DES benchmark runner, and 7/7 adversarial check runner.
- **Deal Rooms & `.evlt` Inspector**: Inspect Header / ESP Payload / Auth Trailer, forensic hex viewer & 1-bit diff, room key rotation, verified downloads, tamper simulation, restore, and `Verify & Unseal (7 Gates)`.
- **DH Handshake & Kerberos KDC**: Interactive Alice → Mallory → Bob RFC 3526 packet diagram (`MITM_BLOCKED` vs `COMPROMISED`) + ticket minting and instant revocation.
- **Guest Portal**: Dedicated Gate 1 ticket testbench for attempting downloads with active, expired, wrong-room, revoked, or forged tickets.
- **X.509 v3 PKI**: `ENCLAVE Root CA G2` fingerprint, live certificate issuance, PEM viewer, CRL revocation, and Gate 2 chain re-verification.
- **Audit Ledger**: Hash-chained event stream with live chain integrity check, simulated tamper detector, filter tabs, and CSV/JSON export.
- **DES Migration**: Legacy 56-bit DES queue with single-file and bulk `Upgrade All` AES-256 migrations plus entropy/avalanche deltas.
- **Crypto Lab**: Live ElGamal signature tamper explorer and 2048-byte CSPRNG vs RSA-PRNG byte histogram comparison.
- **Global Omni-Search & File Upload**: Top-bar live search across envelopes, tickets, and audit hashes, plus inline text or binary file upload (≤ 10 MB) in the `Seal File` modal.

## Quick Start

### Option A — Docker Compose
```bash
docker compose up --build -d
```
Open `http://localhost:5176` (Nginx proxies `/api/` to FastAPI on port `8020`).

### Option B — Local Dev (`Makefile` or manual)
```bash
make install
make test        # runs backend pytest suite (8/8)
make build       # type-checks and builds frontend
make dev-backend # http://127.0.0.1:8020
make dev-frontend # http://localhost:5176
```

## Documentation, SDG Mapping & Deployment Limits

- **SDG 9 (Industry, Innovation, and Infrastructure)**: Replaces legacy 56-bit DES with resilient open-standard `.evlt` envelopes (AES-256, RSA-OAEP, X.509, HMAC-SHA256).
- **SDG 16 (Peace, Justice, and Strong Institutions)**: Enforces non-repudiation and tamper-evident auditability for sensitive legal and financial records.
- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — STRIDE matrix, 7-gate unseal reference, and asset trust boundaries.
- [`docs/SECURITY_LIMITS.md`](docs/SECURITY_LIMITS.md) — prototype boundaries and production HSM/mTLS roadmap.
