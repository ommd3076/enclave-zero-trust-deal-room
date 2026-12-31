# ENCLAVE — Zero-Trust Deal Room (Secure File Vault)

**BISCR504 · Cryptography and Network Security (AY 2026–27)**
End-to-end cryptographic document sealing, Authenticated Diffie-Hellman MITM defense, ElGamal non-repudiation, X.509 v3 PKI, and Kerberos-style time-stamped access control.

| USN | Team Member |
|---|---|
| `4VV24IS102` | Om M Doddamani |
| `4VV24IS026` | Banappanakatti Ganesh |
| `4VV24IS005` | Abhiram Bhat |
| `4VV24IS176` | Vasudev S |

*Submitted to Prof. Kotreshi SN, Sr. Assistant Professor.*

---

## 5-Module Cryptographic Engine (`backend/crypto_engine/`)

| Module | File | Capabilities |
|---|---|---|
| **M1 (CO1)** | `m1_block_cipher.py` | Legacy 56-bit DES-CBC, Shannon entropy (`bits/byte`), 1-bit flip avalanche % |
| **M2 (CO2)** | `m2_aes_asymmetric.py` | AES-256-CBC, RSA-2048 OAEP wrap/unwrap, RSA-PRNG, RFC 3526 2048-bit DH + Mallory MITM simulator |
| **M3 (CO3)** | `m3_hash_mac_sig.py` | SHA-256, Encrypt-then-MAC HMAC-SHA256, pure-Python 256-bit ElGamal signatures ($g^{H(m)} \equiv y^r r^s \pmod p$) |
| **M4 (CO4)** | `m4_pki_kerberos.py` | Local Root CA (`ENCLAVE Root CA G2`), X.509 v3 issuance/verification, Kerberos KDC (TTL, quota, revoke) |
| **M5 (CO4)** | `m5_envelope.py` | `EVLT-1.0` container packing, strict **7-gate unseal pipeline**, 1-bit disk tamper simulation |

## Strict 7-Gate Unseal Sequence

1. **Kerberos Ticket** (TTL expiry, download quota, revocation status)
2. **X.509 v3 Certificate** (chain verification against `ENCLAVE Root CA G2`)
3. **RSA-2048 OAEP DEK Unwrap**
4. **Encrypt-then-MAC `HMAC-SHA256` Integrity** (`TAMPER_BLOCKED` on 1-bit disk mutation)
5. **ElGamal Signature Proof** ($g^{H(m)} \equiv y^r r^s \pmod p$)
6. **AES-256-CBC Decryption**
7. **Plaintext `SHA-256` Digest Match**

Plaintext documents are sealed in memory and **never written to disk** — only `.evlt` containers persist inside `vault_store/evlt/`.

## Sharp Monochrome UI (`frontend/`)

Built with React 18, TypeScript (strict), and Vite matching all 6 report views:
- **Dashboard**: KPI cards, Envelope Protection Mix donut, Room Verification Matrix, live 10 KB–5 MB AES vs DES benchmark runner, live 7/7 adversarial check runner.
- **Deal Rooms & `.evlt` Inspector**: Inspect Header / ESP Payload / Auth Trailer, trigger `Simulate 1-Bit Disk Tamper`, and run `Verify & Unseal (7 Gates)`.
- **DH Handshake & Kerberos KDC**: Interactive Alice → Mallory → Bob RFC 3526 simulator (`MITM_BLOCKED` vs `COMPROMISED`) + ticket minting and instant revocation.
- **DES Migration**: Legacy 56-bit DES queue with live AES-256 upgrade and entropy/avalanche deltas.
- **X.509 v3 PKI**: `ENCLAVE Root CA G2` fingerprint + live certificate chain verification.
- **Audit Ledger**: Chronological filterable event stream with SHA-256 proof hashes.

## Quick Start

### Backend API
```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt pytest httpx
pytest -v
uvicorn app.main:app --reload --port 8020
```

### Frontend UI
```bash
cd frontend
npm install
npm run build
npm run dev
```

Open `http://localhost:5176`.

## SDG Mapping & Deployment Limits

- **SDG 9 (Industry, Innovation, and Infrastructure)**: Replaces legacy 56-bit DES with resilient open-standard `.evlt` envelopes (AES-256, RSA-OAEP, X.509, HMAC-SHA256).
- **SDG 16 (Peace, Justice, and Strong Institutions)**: Enforces non-repudiation and tamper-evident auditability for sensitive legal and financial records.

See [`docs/SECURITY_LIMITS.md`](docs/SECURITY_LIMITS.md) for honest prototype boundaries and production HSM/mTLS roadmap.
