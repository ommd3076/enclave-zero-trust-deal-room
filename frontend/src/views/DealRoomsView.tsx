import { useCallback, useEffect, useState } from "react";
import { AlertTriangle, Download, KeyRound, LockOpen, RotateCcw, ShieldAlert } from "lucide-react";
import { api, formatBytes } from "../api";
import { HexViewer, type HexDiffPayload } from "../components/HexViewer";
import type { RoomInfo, SealedFileDetail, SealedFileSummary, UnsealResult } from "../types";

export function DealRoomsView({ onMutated, refreshKey }: { onMutated: () => void; refreshKey: number }) {
  const [rooms, setRooms] = useState<RoomInfo[]>([]);
  const [activeRoom, setActiveRoom] = useState("ROOM-04");
  const [files, setFiles] = useState<SealedFileSummary[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<SealedFileDetail | null>(null);
  const [hexDiff, setHexDiff] = useState<HexDiffPayload | null>(null);
  const [unsealResult, setUnsealResult] = useState<UnsealResult | null>(null);
  const [showHex, setShowHex] = useState(false);

  const loadFiles = useCallback(
    (roomId: string) => {
      api<SealedFileSummary[]>(`/api/files?room_id=${encodeURIComponent(roomId)}`).then((list) => {
        setFiles(list);
        if (list.length > 0 && !list.some((f) => f.file_id === selectedId)) setSelectedId(list[0].file_id);
        else if (list.length === 0) {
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
    setHexDiff(null);
    if (!selectedId) return;
    api<SealedFileDetail>(`/api/files/${selectedId}`).then(setDetail).catch(() => setDetail(null));
    api<HexDiffPayload>(`/api/files/${selectedId}/hex-diff`).then(setHexDiff).catch(() => setHexDiff(null));
  }, [selectedId, refreshKey]);

  async function handleTamper() {
    if (!selectedId) return;
    const updated = await api<SealedFileDetail>(`/api/files/${selectedId}/tamper`, { method: "POST" });
    setDetail(updated);
    setHexDiff(await api<HexDiffPayload>(`/api/files/${selectedId}/hex-diff`));
    setShowHex(true);
    setUnsealResult(null);
    loadFiles(activeRoom);
    onMutated();
  }

  async function handleRestore() {
    if (!selectedId) return;
    const updated = await api<SealedFileDetail>(`/api/files/${selectedId}/restore`, { method: "POST" });
    setDetail(updated);
    setHexDiff(await api<HexDiffPayload>(`/api/files/${selectedId}/hex-diff`));
    setUnsealResult(null);
    loadFiles(activeRoom);
    onMutated();
  }

  async function handleRotate() {
    await api(`/api/rooms/${activeRoom}/rotate`, { method: "POST" });
    loadFiles(activeRoom);
    onMutated();
  }

  async function handleUnseal() {
    if (!selectedId) return;
    setUnsealResult(await api<UnsealResult>(`/api/files/${selectedId}/unseal`, { method: "POST", body: JSON.stringify({}) }));
    onMutated();
  }

  async function downloadVerified() {
    if (!selectedId || !detail) return;
    const res = await fetch(`/api/files/${selectedId}/download-verified`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    if (!res.ok) return;
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = detail.filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  const roomMeta = rooms.find((r) => r.id === activeRoom);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <section className="card">
        <div className="card-head" style={{ marginBottom: 8, flexWrap: "wrap" }}>
          <div>
            <h2>{roomMeta ? `${roomMeta.title} (${roomMeta.id})` : activeRoom}</h2>
            <p className="muted" style={{ fontSize: "0.8rem" }}>
              {roomMeta?.custodian} · AES-256-CBC · HMAC-SHA256 · ElGamal · {roomMeta?.classification}
            </p>
          </div>
          <button type="button" className="btn btn-sm" onClick={handleRotate}>
            <KeyRound size={13} aria-hidden="true" /> Rotate Room Keys
          </button>
        </div>
        <div className="tabs" role="tablist" aria-label="Deal rooms">
          {rooms.map((r) => (
            <button key={r.id} type="button" className="tab" aria-pressed={activeRoom === r.id} onClick={() => { setActiveRoom(r.id); setSelectedId(null); }}>
              {r.id} {r.name} ({r.file_count})
            </button>
          ))}
        </div>
      </section>

      <div className="split-inspector">
        <section className="card">
          <div className="card-head">
            <h3>Sealed .evlt Files ({files.length})</h3>
            <span className="muted" style={{ fontSize: "0.75rem" }}>Zero plaintext on disk</span>
          </div>
          <div className="table-wrap">
            <table>
              <thead><tr><th>Document</th><th>Key Exchange</th><th>Status</th></tr></thead>
              <tbody>
                {files.map((f) => (
                  <tr key={f.file_id} className={`selectable ${f.file_id === selectedId ? "selected" : ""}`} onClick={() => setSelectedId(f.file_id)}>
                    <td>
                      <strong>{f.evlt_name}</strong>
                      <div className="mono muted" style={{ fontSize: "0.7rem" }}>{formatBytes(f.size_bytes)} · {f.prng_mode}</div>
                    </td>
                    <td className="mono" style={{ fontSize: "0.74rem" }}>{f.key_exchange}</td>
                    <td><span className={`pill ${f.tampered ? "bad" : "ok"}`}>{f.tampered ? "Tampered" : "Verified"}</span></td>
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
              <span className="mono muted" style={{ fontSize: "0.75rem" }}>{detail?.evlt_name ?? "No file selected"}</span>
            </div>
            {detail && (
              <div style={{ display: "flex", gap: 6 }}>
                <button type="button" className="btn btn-sm" onClick={() => setShowHex((v) => !v)}>
                  {showHex ? "Hide Hex" : "Hex Dump"}
                </button>
                <span className={`pill ${detail.tampered ? "bad" : "ok"}`}>{detail.tampered ? "Broken" : "Intact"}</span>
              </div>
            )}
          </div>

          {detail && (
            <>
              <div className="kv-block">
                <div className="eyebrow">Section 1 · Header</div>
                <div className="kv-row"><span>Format</span><span className="mono">{detail.container.header.version}</span></div>
                <div className="kv-row"><span>Cipher</span><span className="mono">{detail.container.header.cipher}</span></div>
                <div className="kv-row"><span>Key Exchange</span><span className="mono">{detail.container.header.key_exchange}</span></div>
              </div>

              <div className="kv-block">
                <div className="eyebrow">Section 2 &amp; 3 · ESP + Auth Trailer</div>
                <div className="mono" style={{ fontSize: "0.7rem", wordBreak: "break-all" }}>IV: {detail.container.esp_payload.iv_hex}</div>
                <div className="mono" style={{ fontSize: "0.7rem", wordBreak: "break-all" }}>HMAC: {detail.container.auth_trailer.hmac_sha256.slice(0, 44)}…</div>
                <div className="mono" style={{ fontSize: "0.7rem" }}>ElGamal: {detail.elgamal_check.valid ? "VERIFIED" : "INVALID"}</div>
              </div>

              <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                {detail.tampered ? (
                  <button type="button" className="btn btn-sm" onClick={handleRestore}>
                    <RotateCcw size={13} /> Restore Snapshot
                  </button>
                ) : (
                  <button type="button" className="btn btn-danger btn-sm" onClick={handleTamper}>
                    <AlertTriangle size={13} /> Simulate 1-Bit Tamper
                  </button>
                )}
                <button type="button" className="btn btn-dark btn-sm" onClick={handleUnseal}>
                  <LockOpen size={13} /> Verify &amp; Unseal
                </button>
                <a className="btn btn-sm" href={`/api/files/${detail.file_id}/download-evlt`}>
                  <Download size={13} /> .evlt
                </a>
                {!detail.tampered && (
                  <button type="button" className="btn btn-sm" onClick={downloadVerified}>
                    <Download size={13} /> Plaintext
                  </button>
                )}
              </div>

              {showHex && hexDiff && <HexViewer data={hexDiff} />}

              {unsealResult && (
                <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                  <div className="gate-list">
                    {unsealResult.gates.map((g) => (
                      <div key={g.gate} className={`gate-item ${g.passed ? "pass" : "fail"}`}>
                        <span><strong>Gate {g.gate}:</strong> {g.name}</span>
                        <span className="mono" style={{ fontSize: "0.72rem" }}>{g.detail}</span>
                      </div>
                    ))}
                  </div>
                  {unsealResult.verified ? (
                    <div className="kv-block" style={{ borderColor: "var(--ok-line)", background: "var(--ok-bg)" }}>
                      <div className="eyebrow" style={{ color: "var(--ok)" }}>Released Plaintext Preview</div>
                      <pre className="mono" style={{ margin: 0, fontSize: "0.74rem", whiteSpace: "pre-wrap" }}>{unsealResult.plaintext_preview}</pre>
                    </div>
                  ) : (
                    <div className="kv-block" style={{ borderColor: "var(--bad-line)", background: "var(--bad-bg)", color: "var(--bad)" }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 6, fontWeight: 600 }}>
                        <ShieldAlert size={15} /> Release aborted at Gate {unsealResult.failed_gate} — {unsealResult.code}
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
