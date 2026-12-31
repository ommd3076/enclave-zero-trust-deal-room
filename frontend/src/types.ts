export interface OverviewData {
  kpis: {
    active_rooms: number;
    sealed_documents: number;
    active_tickets: number;
    revoked_tickets: number;
    blocked_threats: number;
  };
  envelope_mix: {
    total: number;
    aes_rsa: number;
    aes_dh: number;
    des_migrated: number;
  };
  verification_matrix: {
    room_id: string;
    enc: string;
    hmac: string;
    sig: string;
    x509: string;
  }[];
  recent_audit: AuditEvent[];
}

export interface RoomInfo {
  id: string;
  name: string;
  title: string;
  custodian: string;
  classification: string;
  file_count: number;
}

export interface SealedFileSummary {
  file_id: string;
  room_id: string;
  filename: string;
  evlt_name: string;
  size_bytes: number;
  cipher: string;
  key_exchange: string;
  prng_mode: string;
  tampered: boolean;
  status: string;
  created_at: string;
}

export interface SealedFileDetail extends SealedFileSummary {
  container: {
    header: Record<string, string | number>;
    esp_payload: {
      iv_hex: string;
      wrapped_dek_preview: string;
      ciphertext_preview: string;
    };
    auth_trailer: {
      plaintext_sha256: string;
      hmac_sha256: string;
      elgamal_signature: { r: string; s: string; p: string; g: string; h: string };
    };
  };
  elgamal_check: {
    valid: boolean;
    lhs_hex: string;
    rhs_hex: string;
    reason: string;
  };
}

export interface UnsealResult {
  verified: boolean;
  failed_gate: number | null;
  code: string;
  gates: { gate: number; name: string; passed: boolean; detail: string }[];
  sha256: string | null;
  plaintext_preview: string | null;
}

export interface DhResult {
  status: "VERIFIED" | "MITM_BLOCKED" | "COMPROMISED";
  mitm_active: boolean;
  auth_enabled: boolean;
  room_id: string;
  ticket_id: string;
  alice_pub_hex: string;
  bob_pub_hex: string;
  mallory_m1_hex: string | null;
  mallory_m2_hex: string | null;
  alice_session_key: string | null;
  bob_session_key: string | null;
  keys_match: boolean;
  reason: string;
}

export interface KerberosTicket {
  ticket_id: string;
  guest_name: string;
  guest_email: string;
  room_id: string;
  ttl_remaining_sec: number;
  downloads_used: number;
  max_downloads: number;
  revoked: boolean;
  status: string;
}

export interface DesMigrationItem {
  id: string;
  filename: string;
  room_id: string;
  size_bytes: number;
  cipher: string;
  entropy: number;
  avalanche: number;
  old_entropy?: number;
  old_avalanche?: number;
  migrated: boolean;
  status: string;
}

export interface PkiData {
  root_ca: {
    common_name: string;
    organization: string;
    serial_hex: string;
    algorithm: string;
    fingerprint_sha256: string;
    not_before: string;
    not_after: string;
  };
  certificates: {
    serial_hex: string;
    common_name: string;
    organization: string;
    role: string;
    algorithm: string;
    valid_until: string;
    status: string;
  }[];
}

export interface AuditEvent {
  seq: number;
  event_id: string;
  timestamp_utc: string;
  event_type: string;
  category: string;
  actor: string;
  room_id: string;
  target: string;
  detail: string;
  proof_hash: string;
  outcome: string;
}

export interface BenchmarkMatrix {
  rows: {
    size: string;
    aes_ms: number;
    des_ms: number;
    rsa_wrap_ms: number;
    elgamal_sign_ms: number;
    elgamal_verify_ms: number;
    aes_mb_s: number;
    entropy: number;
    avalanche_pct: number;
  }[];
  mean_aes_ms: number;
  mean_des_ms: number;
  speedup_ratio: number;
}

export interface AdversarialCheck {
  test: string;
  modules: string;
  expected: string;
  observed: string;
  passed: boolean;
}
