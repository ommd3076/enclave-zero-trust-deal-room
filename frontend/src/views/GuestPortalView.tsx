import { useEffect, useState } from "react";
import { LockOpen, ShieldAlert } from "lucide-react";
import { api } from "../api";
import type { KerberosTicket, SealedFileSummary, UnsealResult } from "../types";

export function GuestPortalView({ onMutated }: { onMutated: () => void }) {
  const [files, setFiles] = useState<SealedFileSummary[]>([]);
  const [tickets, setTickets] = useState<KerberosTicket[]>([]);
  const [fileId, setFileId] = useState("");
  const [ticketId, setTicketId] = useState("");
  const [result, setResult] = useState<UnsealResult | null>(null);

  useEffect(() => {
    Promise.all([
      api<SealedFileSummary[]>("/api/files"),
      api<KerberosTicket[]>("/api/tickets"),
    ]).then(([f, t]) => {
      setFiles(f);
      setTickets(t);
      if (f[0]) setFileId(f[0].file_id);
      if (t[0]) setTicketId(t[0].ticket_id);
    });
  }, []);

  async function attemptGuestUnseal() {
    if (!fileId) return;
    const res = await api<UnsealResult>(`/api/files/${fileId}/unseal`, {
      method: "POST",
      body: JSON.stringify({ ticket_id: ticketId || "KBT-MISSING" }),
    });
    setResult(res);
    setTickets(await api<KerberosTicket[]>("/api/tickets"));
    onMutated();
  }

  return (
    <section className="card" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
      <div>
        <h2>Guest Counsel Ticket Portal (Gate 1 Testbench)</h2>
        <p className="muted" style={{ fontSize: "0.8rem" }}>
          Attempt a controlled download using any active, revoked, expired, or wrong-room Kerberos ticket. Valid downloads consume 1 quota unit.
        </p>
      </div>

      <div className="grid-2">
        <div className="field">
          <label htmlFor="gp-file">Sealed Document</label>
          <select id="gp-file" className="select" value={fileId} onChange={(e) => setFileId(e.target.value)}>
            {files.map((f) => (
              <option key={f.file_id} value={f.file_id}>{f.room_id} · {f.evlt_name}</option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="gp-ticket">Kerberos Ticket ID</label>
          <select id="gp-ticket" className="select mono" value={ticketId} onChange={(e) => setTicketId(e.target.value)}>
            {tickets.map((t) => (
              <option key={t.ticket_id} value={t.ticket_id}>
                {t.ticket_id} · {t.room_id} · {t.status} ({t.downloads_used}/{t.max_downloads})
              </option>
            ))}
            <option value="KBT-FAKE">KBT-FAKE · Unknown / Forged</option>
          </select>
        </div>
      </div>

      <button type="button" className="btn btn-dark" style={{ width: "fit-content" }} onClick={attemptGuestUnseal}>
        <LockOpen size={14} aria-hidden="true" /> Request Ticket-Gated Download
      </button>

      {result && (
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          <div className="gate-list">
            {result.gates.map((g) => (
              <div key={g.gate} className={`gate-item ${g.passed ? "pass" : "fail"}`}>
                <span><strong>Gate {g.gate}:</strong> {g.name}</span>
                <span className="mono" style={{ fontSize: "0.72rem" }}>{g.detail}</span>
              </div>
            ))}
          </div>
          {!result.verified && (
            <div className="kv-block" style={{ borderColor: "var(--bad-line)", background: "var(--bad-bg)", color: "var(--bad)" }}>
              <span style={{ display: "flex", alignItems: "center", gap: 6, fontWeight: 600 }}>
                <ShieldAlert size={15} /> Access Denied at Gate {result.failed_gate}: {result.code}
              </span>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
