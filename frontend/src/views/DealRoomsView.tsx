import { useCallback, useEffect, useState } from "react";
import { AlertTriangle, LockOpen, ShieldAlert } from "lucide-react";
import { api, formatBytes } from "../api";
import type { RoomInfo, SealedFileDetail, SealedFileSummary, UnsealResult } from "../types";

interface DealRoomsViewProps {
  onMutated: () => void;
  refreshKey: number;
}

export function DealRoomsView({ onMutated, refreshKey }: DealRoomsViewProps) {
  const [rooms, setRooms] = useState<RoomInfo[]>([]);
  const [activeRoom, setActiveRoom] = useState("ROOM-04");
  const [files, setFiles] = useState<SealedFileSummary[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<SealedFileDetail | null>(null);
  const [unsealResult, setUnsealResult] = useState<UnsealResult | null>(null);

  const loadFiles = useCallback(
    (roomId: string) => {
      api<SealedFileSummary[]>(`/api/files?room_id=${encodeURIComponent(roomId)}`).then((list) => {
        setFiles(list);
        if (list.length > 0 && !list.some((f) => f.file_id === selectedId)) {
          setSelectedId(list[0].file_id);
        } else if (list.length === 0) {
          setSelectedId(null);
          setDetail(null);
        }
      });
    },
    [selectedId]
  );

  useEffect(() => {
    api<RoomInfo[]>("/api/rooms").then(setRooms);
  }, [refreshKey]);

  useEffect(() => {
    loadFiles(activeRoom);
  }, [activeRoom, refreshKey, loadFiles]);

  useEffect(() => {
    setUnsealResult(null);
    if (!selectedId) return;
    api<SealedFileDetail>(`/api/files/${selectedId}`).then(setDetail).catch(() => setDetail(null));
  }, [selectedId, refreshKey]);

  async function handleTamper() {
    if (!selectedId) return;
    const updated = await api<SealedFileDetail>(`/api/files/${selectedId}/tamper`, { method: "POST" });
    setDetail(updated);
    setUnsealResult(null);
    loadFiles(activeRoom);
    onMutated();
  }

  async function handleUnseal() {
    if (!selectedId) return;
    const res = await api<UnsealResult>(`/api/files/${selectedId}/unseal`, {
      method: "POST",
      body: JSON.stringify({}),
    });
    setUnsealResult(res);
    onMutated();
  }

  const roomMeta = rooms.find((r) => r.id === activeRoom);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <section className="card">
        <div className="card-head" style={{ marginBottom: 8 }}>
          <div>
            <h2>{roomMeta ? `${roomMeta.title} (${roomMeta.id})` : activeRoom}</h2>
            <p className="muted" style={{ fontSize: "0.8rem" }}>
              {roomMeta?.custodian} · AES-256-CBC · HMAC-SHA256 · ElGamal · {roomMeta?.classification}
            </p>
          </div>
        </div>
        <div className="tabs" role="tablist" aria-label="Deal rooms">
          {rooms.map((r) => (
            <button
              key={r.id}
              type="button"
              className="tab"
              aria-pressed={activeRoom === r.id}
              onClick={() => {
                setActiveRoom(r.id);
                setSelectedId(null);
              }}
            >
              {r.id} {r.name} ({r.file_count})
            </button>
          ))}
        </div>
      </section>

      <div className="split-inspector">
        <section className="card">
          <div className="card-head">
            <h3>Sealed .evlt Files ({files.length})</h3>
            <span className="muted" style={{ fontSize: "0.75rem" }}>Select row to inspect envelope</span>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>Document</th><th>Cipher</th><th>Status</th></tr>
              </thead>
              <tbody>
                {files.map((f) => (
                  <tr
                    key={f.file_id}
                    className={`selectable ${f.file_id === selectedId ? "selected" : ""}`}
                    onClick={() => setSelectedId(f.file_id)}
                  >
                    <td>
                      <strong>{f.evlt_name}</strong>
                      <div className="mono muted" style={{ fontSize: "0.7rem" }}>
                        {formatBytes(f.size_bytes)} · {f.prng_mode}
                      </div>
                    </td>
                    <td className="mono" style={{ fontSize: "0.75rem" }}>{f.key_exchange}</td>
                    <td>
                      <span className={`pill ${f.tampered ? "bad" : "ok"}`}>
                        {f.tampered ? "Tampered" : "Verified"}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          <div className="card-head" style={{ marginBottom: 0 }}>
            <div>
              <h3>Envelope Inspector</h3>
              <span className="mono muted" style={{ fontSize: "0.75rem" }}>
                {detail?.evlt_name ?? "No file selected"}
              </span>
            </div>
            {detail && (
              <span className={`pill ${detail.tampered ? "bad" : "ok"}`}>
                {detail.tampered ? "Integrity Broken" : "Envelope Intact"}
              </span>
            )}
          </div>

          {detail && (
            <>
              <div className="kv-block">
                <div className="eyebrow">Section 1 · Header</div>
                <div className="kv-row"><span>Format</span><span className="mono">{detail.container.header.version}</span></div>
                <div className="kv-row"><span>Cipher</span><span className="mono">{detail.container.header.cipher}</span></div>
                <div className="kv-row"><span>Key Exchange</span><span className="mono">{detail.container.header.key_exchange}</span></div>
                <div className="kv-row"><span>Entropy Source</span><span className="mono">{detail.container.header.prng_mode}</span></div>
              </div>

              <div className="kv-block">
                <div className="eyebrow">Section 2 · ESP Payload</div>
                <div className="kv-row"><span>IV (128-bit)</span><span className="mono">{detail.container.esp_payload.iv_hex}</span></div>
                <div className="mono muted" style={{ fontSize: "0.7rem", wordBreak: "break-all" }}>
                  DEK (RSA-2048 OAEP): {detail.container.esp_payload.wrapped_dek_preview}
                </div>
              </div>

              <div className="kv-block">
                <div className="eyebrow">Section 3 · Auth Trailer</div>
                <div className="mono" style={{ fontSize: "0.7rem", wordBreak: "break-all" }}>
                  HMAC-SHA256: {detail.container.auth_trailer.hmac_sha256.slice(0, 44)}…
                </div>
                <div className="mono" style={{ fontSize: "0.7rem", wordBreak: "break-all" }}>
                  ElGamal Proof: {detail.elgamal_check.valid ? "VERIFIED" : "INVALID"} · {detail.elgamal_check.reason}
                </div>
              </div>

              <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                <button type="button" className="btn btn-danger" onClick={handleTamper}>
                  <AlertTriangle size={14} aria-hidden="true" /> Simulate 1-Bit Disk Tamper
                </button>
                <button type="button" className="btn btn-dark" onClick={handleUnseal}>
                  <LockOpen size={14} aria-hidden="true" /> Verify &amp; Unseal (7 Gates)
                </button>
              </div>

              {unsealResult && (
                <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                  <div className="gate-list">
                    {unsealResult.gates.map((g) => (
                      <div key={g.gate} className={`gate-item ${g.passed ? "pass" : "fail"}`}>
                        <span>
                          <strong>Gate {g.gate}:</strong> {g.name}
                        </span>
                        <span className="mono" style={{ fontSize: "0.72rem" }}>{g.detail}</span>
                      </div>
                    ))}
                  </div>
                  {unsealResult.verified ? (
                    <div className="kv-block" style={{ borderColor: "var(--ok-line)", background: "var(--ok-bg)" }}>
                      <div className="eyebrow" style={{ color: "var(--ok)" }}>Released Plaintext Preview (In-Memory)</div>
                      <pre className="mono" style={{ margin: 0, fontSize: "0.74rem", whiteSpace: "pre-wrap" }}>
                        {unsealResult.plaintext_preview}
                      </pre>
                    </div>
                  ) : (
                    <div className="kv-block" style={{ borderColor: "var(--bad-line)", background: "var(--bad-bg)", color: "var(--bad)" }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 6, fontWeight: 600 }}>
                        <ShieldAlert size={15} aria-hidden="true" />
                        Release aborted at Gate {unsealResult.failed_gate} — {unsealResult.code}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </>
          )}
        </section>
      </div>
    </div>
  );
}
