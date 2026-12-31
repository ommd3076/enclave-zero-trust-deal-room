import { useEffect, useState } from "react";
import { AlertTriangle, Download, ShieldCheck } from "lucide-react";
import { api } from "../api";
import type { AuditEvent } from "../types";

const CATEGORIES = [
  { key: "ALL", label: "All Events" },
  { key: "THREATS", label: "Blocked Threats" },
  { key: "SEAL", label: "Seal / Unseal" },
  { key: "TICKETS", label: "Tickets" },
  { key: "PKI", label: "PKI & Migration" },
];

interface ChainStatus {
  valid: boolean;
  total: number;
  broken_at_seq: number | null;
  head_hash?: string;
  reason?: string | null;
}

export function AuditView({ refreshKey }: { refreshKey: number }) {
  const [category, setCategory] = useState("ALL");
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [chain, setChain] = useState<ChainStatus | null>(null);

  useEffect(() => {
    api<AuditEvent[]>(`/api/audit?category=${encodeURIComponent(category)}`).then(setEvents);
  }, [category, refreshKey]);

  async function verifyChain() {
    setChain(await api<ChainStatus>("/api/audit/verify"));
  }

  async function simulateTamper() {
    setChain(await api<ChainStatus>("/api/audit/simulate-tamper", { method: "POST" }));
  }

  return (
    <section className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      <div className="card-head" style={{ flexWrap: "wrap", marginBottom: 0 }}>
        <h3>Hash-Chained Audit Ledger ({events.length})</h3>
        <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
          <button type="button" className="btn btn-dark btn-sm" onClick={verifyChain}><ShieldCheck size={13} /> Verify Chain</button>
          <button type="button" className="btn btn-danger btn-sm" onClick={simulateTamper}><AlertTriangle size={13} /> Simulate Root Tamper</button>
          <a className="btn btn-sm" href="/api/audit/export.csv"><Download size={13} /> CSV</a>
          <a className="btn btn-sm" href="/api/audit/export.json"><Download size={13} /> JSON</a>
        </div>
      </div>

      {chain && (
        <div className="kv-block" style={{
          borderColor: chain.valid ? "var(--ok-line)" : "var(--bad-line)",
          background: chain.valid ? "var(--ok-bg)" : "var(--bad-bg)",
          color: chain.valid ? "var(--ok)" : "var(--bad)",
        }}>
          <strong>
            {chain.valid
              ? `HASH CHAIN INTACT — ${chain.total} linked SHA-256 entries verified`
              : `TAMPER DETECTED AT SEQ #${chain.broken_at_seq}: ${chain.reason}`}
          </strong>
          {chain.head_hash && <span className="mono" style={{ fontSize: "0.7rem", wordBreak: "break-all" }}>Head: {chain.head_hash}</span>}
        </div>
      )}

      <div className="tabs">
        {CATEGORIES.map((c) => (
          <button key={c.key} type="button" className="tab" aria-pressed={category === c.key} onClick={() => setCategory(c.key)}>
            {c.label}
          </button>
        ))}
      </div>

      <div className="table-wrap">
        <table>
          <thead><tr><th>Timestamp</th><th>Event</th><th>Actor</th><th>Room</th><th>Target &amp; Detail</th><th>Chain Hash</th><th>Outcome</th></tr></thead>
          <tbody>
            {events.map((ev) => (
              <tr key={ev.event_id}>
                <td className="mono tabular" style={{ fontSize: "0.74rem", whiteSpace: "nowrap" }}>{ev.timestamp_utc}<div className="muted">{ev.event_id}</div></td>
                <td className="mono" style={{ fontSize: "0.74rem", fontWeight: 600 }}>{ev.event_type}</td>
                <td>{ev.actor}</td>
                <td className="mono">{ev.room_id}</td>
                <td><strong>{ev.target}</strong><div className="muted" style={{ fontSize: "0.74rem" }}>{ev.detail}</div></td>
                <td className="mono muted" style={{ fontSize: "0.7rem" }} title={ev.proof_hash}>{ev.proof_hash.slice(0, 14)}…</td>
                <td><span className={`pill ${ev.outcome === "Verified" || ev.outcome === "Completed" ? "ok" : ev.outcome === "Blocked" || ev.outcome === "Tampered" || ev.outcome === "Revoked" ? "bad" : ""}`}>{ev.outcome}</span></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
