# ENCLAVE Threat Model & Security Architecture

## 1. Assets & Trust Boundaries

| Asset | Storage | Protection |
|---|---|---|
| Plaintext deal-room documents | Memory only during seal/unseal | Never written unencrypted to disk; wrapped inside `EVLT-1.0` |
| Data Encryption Keys (DEKs) | Inside `.evlt` header | 256-bit random DEK wrapped with RSA-2048-OAEP |
| ElGamal signing keypair | Process memory / CA store | 256-bit modular exponentiation signature over SHA-256 digest |
| X.509 v3 certificates & CRL | Local `ENCLAVE Root CA G2` | Chain verification + live Certificate Revocation List lookup |
| Audit event ledger | SQLite `vault_store/enclave_audit.db` | SHA-256 hash chain (`prev_hash` → `proof_hash`) with tamper check |

## 2. STRIDE Threat Matrix

| Threat | Vector | ENCLAVE Defense | Verification |
|---|---|---|---|
| **Spoofing** | Forged identity or untrusted guest certificate | X.509 v3 chain validation against `ENCLAVE Root CA G2` + CRL revocation | Gate 2 rejection (`CERT_REVOKED` / invalid chain) |
| **Tampering** | 1-bit modification of `.evlt` ciphertext on disk | Encrypt-then-MAC `HMAC-SHA256` over header + IV + ciphertext | Gate 4 `TAMPER_BLOCKED` + M6 forensic hex diff |
| **Tampering (Logs)** | Direct SQLite mutation of historical audit rows | Sequential SHA-256 chain linking `prev_hash` to `proof_hash` | `verify_audit_chain()` & `simulate_audit_tamper()` |
| **Repudiation** | Signer denies authoring sealed document | Pure-Python ElGamal signature $g^{H(m)} \equiv y^r r^s \pmod p$ | Gate 5 + interactive Crypto Lab verifier |
| **Information Disclosure** | Passive or active DH eavesdropper (Mallory) | Authenticated RFC 3526 2048-bit Diffie-Hellman (RSA-signed ephemeral params) | `MITM_BLOCKED` vs unauthenticated `COMPROMISED` |
| **Information Disclosure** | Legacy 56-bit DES brute force | DES Migration queue upgrading to AES-256-CBC with entropy/avalanche checks | Bulk `POST /api/migration/upgrade-all` |
| **Denial / Abuse** | Expired, exhausted, or wrong-room download link | Kerberos-style KDC tickets enforcing room scope, TTL, max quota, and revoke | Gate 1 rejection in Guest Portal |
| **Injection / Traversal** | Malicious upload filename or CSV formula injection | `sanitize_filename()`, 10 MB upload cap, HTTP security headers, formula-safe CSV export | `security_mw.py` + `exports.py` |

## 3. Strict 7-Gate Unseal Pipeline

Every unseal request executes sequentially and halts on the first failed gate:

1. **Kerberos Ticket** — valid ID, matching `room_id`, active status, TTL > 0, `downloads_used < max_downloads`.
2. **X.509 v3 Certificate** — signature chain under `ENCLAVE Root CA G2` and serial not in CRL.
3. **RSA-2048-OAEP DEK Unwrap** — recovers per-envelope 256-bit AES key.
4. **Encrypt-then-MAC `HMAC-SHA256`** — detects any 1-bit disk mutation before decryption.
5. **ElGamal Signature Proof** — verifies signer non-repudiation modulo safe prime `p`.
6. **AES-256-CBC Decryption** — decrypts ESP payload with PKCS#7 unpadding.
7. **Plaintext `SHA-256` Digest** — confirms end-to-end bit equality with sealed digest.

## 4. SDG Alignment & Prototype Limits

- **SDG 9 (Industry, Innovation, and Infrastructure)**: Modernizes legacy 56-bit DES workflows into resilient open-standard `.evlt` containers.
- **SDG 16 (Peace, Justice, and Strong Institutions)**: Provides tamper-evident, non-repudiable provenance for legal and M&A disclosures.
- **Known Prototype Boundaries**: Keys reside in local process memory rather than a FIPS 140-3 HSM, and the CA is self-signed for academic evaluation (`BISCR504`). See [`SECURITY_LIMITS.md`](SECURITY_LIMITS.md) for the production hardening roadmap.
