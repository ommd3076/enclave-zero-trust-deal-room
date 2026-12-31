# Deployment Limitations & Roadmap

Per Section 4.3 of the BISCR504 Activity Based Assessment report:

1. **Garbage-Collected Memory**: Python and browser JavaScript runtimes use garbage collection, so plaintext DEKs and documents cannot be guaranteed zeroized from RAM immediately after use.
2. **Local Self-Signed Root CA**: `ENCLAVE Root CA G2` is generated locally for academic demonstration rather than anchored to an external WebTrust CA or FIPS 140-3 Level 3 HSM / TPM.
3. **Single-Node SQLite Audit Ledger**: While events include SHA-256 proof hashes, a host administrator with root disk access could alter the single-node SQLite file without external WORM replication.
4. **Production Hardening Path**: Offload signing keys and KDC master secrets to an HSM/KMS, enforce mutual TLS (mTLS) on transport links, and ship audit events to immutable append-only WORM storage.
