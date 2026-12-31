import { useEffect, useState } from "react";
import { api } from "../api";
import type { AuditEvent } from "../types";

const CATEGORIES = [
  { key: "ALL", label: "All Events" },
  { key: "THREATS", label: "Blocked Threats" },
  { key: "SEAL", label: "Seal / Unseal" },
  { key: "TICKETS", label: "Tickets" },
  { key: "PKI", label: "PKI & Migration" },
];

export function AuditView({ refreshKey }: { refreshKey: number }) {
  const [category, setCategory] = useState("ALL");
  const [events, setEvents] = useState<AuditEvent[]>([]);

  useEffect(() => {
    api<AuditEvent[]>(`/api/audit?category=${encodeURIComponent(category)}`).then(setEvents);
  }, [category, refreshKey]);

  return (
    <section className="card">
      <div className="card-head" style={{ flexWrap: "wrap" }}>
        <h3>Immutable Audit Ledger ({events.length})</h3>
        <div className="tabs">
          {CATEGORIES.map((c) => (
            <button
              key={c.key}
              type="button"
              className="tab"
              aria-pressed={category === c.key}
              onClick={() => setCategory(c.key)}
            >
              {c.label}
            </button>
          ))}
        </div>
      </div>

      <div className="table-wrap">
        <table>
          <thead>
            <tr><th>Timestamp</th><th>Event</th><th>Actor</th><th>Room</th><th>Target &amp; Detail</th><th>Proof Hash</th><th>Outcome</th></tr>
          </thead>
          <tbody>
            {events.map((ev) => (
              <tr key={ev.event_id}>
                <td className="mono tabular" style={{ fontSize: "0.74rem", whiteSpace: "nowrap" }}>
                  {ev.timestamp_utc}
                  <div className="muted">{ev.event_id}</div>
                </td>
                <td className="mono" style={{ fontSize: "0.74rem", fontWeight: 600 }}>{ev.event_type}</td>
                <td>{ev.actor}</td>
                <td className="mono">{ev.room_id}</td>
                <td><strong>{ev.target}</strong><div className="muted" style={{ fontSize: "0.74rem" }}>{ev.detail}</div></td>
                <td className="mono muted" style={{ fontSize: "0.72rem" }}>{ev.proof_hash}…</td>
                <td>
                  <span className={`pill ${ev.outcome === "Verified" || ev.outcome === "Completed" ? "ok" : ev.outcome === "Blocked" || ev.outcome === "Tampered" || ev.outcome === "Revoked" ? "bad" : ""}`}>
                    {ev.outcome}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
