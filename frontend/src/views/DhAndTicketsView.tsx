import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Plus, RefreshCw } from "lucide-react";
import { api, formatTtl } from "../api";
import type { DhResult, KerberosTicket } from "../types";

export function DhAndTicketsView({ onMutated }: { onMutated: () => void }) {
  const [mitm, setMitm] = useState(true);
  const [auth, setAuth] = useState(true);
  const [dh, setDh] = useState<DhResult | null>(null);
  const [tickets, setTickets] = useState<KerberosTicket[]>([]);
  const [guestName, setGuestName] = useState("");
  const [guestEmail, setGuestEmail] = useState("");
  const [roomId, setRoomId] = useState("ROOM-04");
  const [ttlHours, setTtlHours] = useState(4);
  const [quota, setQuota] = useState(5);
  const [showForm, setShowForm] = useState(false);

  const loadTickets = useCallback(() => {
    api<KerberosTicket[]>("/api/tickets").then(setTickets);
  }, []);

  useEffect(() => {
    loadTickets();
  }, [loadTickets]);

  async function runHandshake() {
    const res = await api<DhResult>("/api/dh/simulate", {
      method: "POST",
      body: JSON.stringify({
        room_id: roomId,
        ticket_id: tickets[0]?.ticket_id ?? "KBT-9041",
        mitm_active: mitm,
        auth_enabled: auth,
      }),
    });
    setDh(res);
    onMutated();
  }

  async function handleIssue(e: FormEvent) {
    e.preventDefault();
    await api("/api/tickets", {
      method: "POST",
      body: JSON.stringify({
        guest_name: guestName,
        guest_email: guestEmail,
        room_id: roomId,
        ttl_hours: Number(ttlHours),
        max_downloads: Number(quota),
      }),
    });
    setGuestName("");
    setGuestEmail("");
    setShowForm(false);
    loadTickets();
    onMutated();
  }

  async function handleRevoke(ticketId: string) {
    await api(`/api/tickets/${ticketId}/revoke`, { method: "POST" });
    loadTickets();
    onMutated();
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <section className="card" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
        <div className="card-head" style={{ marginBottom: 0, flexWrap: "wrap" }}>
          <div>
            <h2>Interactive Diffie-Hellman Handshake (RFC 3526 · 2048-bit)</h2>
            <p className="muted" style={{ fontSize: "0.8rem" }}>
              Toggle active Mallory MITM relay and X.509 + ElGamal authentication.
            </p>
          </div>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <button type="button" className={`btn btn-sm ${mitm ? "btn-danger" : ""}`} onClick={() => setMitm((v) => !v)}>
              MITM Relay: {mitm ? "ON" : "OFF"}
            </button>
            <button type="button" className={`btn btn-sm ${auth ? "btn-dark" : ""}`} onClick={() => setAuth((v) => !v)}>
              X.509 + ElGamal Auth: {auth ? "ON" : "OFF"}
            </button>
            <button type="button" className="btn btn-dark btn-sm" onClick={runHandshake}>
              <RefreshCw size={13} aria-hidden="true" /> Run Handshake
            </button>
          </div>
        </div>

        <div className="grid-3">
          <div className="dh-node">
            <strong>Alice (Custodian)</strong>
            <span className="muted" style={{ fontSize: "0.78rem" }}>Dr. Elena Vance · X.509 Signed</span>
            <span className="mono" style={{ fontSize: "0.72rem" }}>Pub g^a mod p: {dh?.alice_pub_hex ?? "—"}</span>
            <span className="mono" style={{ fontSize: "0.72rem" }}>Session Key: {dh?.alice_session_key ?? "—"}</span>
          </div>
          <div className={`dh-node ${dh?.status === "COMPROMISED" || dh?.status === "MITM_BLOCKED" ? "alert" : ""}`}>
            <strong>Mallory (MITM Relay)</strong>
            <span className="muted" style={{ fontSize: "0.78rem" }}>{mitm ? "Injecting forged M1/M2" : "Bypassed"}</span>
            <span className="mono" style={{ fontSize: "0.72rem" }}>M1: {dh?.mallory_m1_hex ?? "None"}</span>
            <span className="mono" style={{ fontSize: "0.72rem" }}>Verdict: {dh?.status ?? "IDLE"}</span>
          </div>
          <div className="dh-node">
            <strong>Bob (Guest Counsel)</strong>
            <span className="muted" style={{ fontSize: "0.78rem" }}>Hannah Sterling · X.509 Signed</span>
            <span className="mono" style={{ fontSize: "0.72rem" }}>Pub g^b mod p: {dh?.bob_pub_hex ?? "—"}</span>
            <span className="mono" style={{ fontSize: "0.72rem" }}>Session Key: {dh?.bob_session_key ?? "—"}</span>
          </div>
        </div>

        {dh && (
          <div className={`kv-block`} style={{
            borderColor: dh.status === "VERIFIED" ? "var(--ok-line)" : "var(--bad-line)",
            background: dh.status === "VERIFIED" ? "var(--ok-bg)" : "var(--bad-bg)",
          }}>
            <strong>{dh.status}</strong>
            <span style={{ fontSize: "0.82rem" }}>{dh.reason}</span>
          </div>
        )}
      </section>

      <section className="card">
        <div className="card-head">
          <h3>Kerberos Access Tickets ({tickets.length})</h3>
          <button type="button" className="btn btn-dark btn-sm" onClick={() => setShowForm((v) => !v)}>
            <Plus size={13} aria-hidden="true" /> Issue Ticket
          </button>
        </div>

        {showForm && (
          <form onSubmit={handleIssue} className="kv-block" style={{ marginBottom: 14, gap: 10 }}>
            <div className="grid-4">
              <div className="field"><label htmlFor="t-name">Guest name</label><input id="t-name" className="input" value={guestName} onChange={(e) => setGuestName(e.target.value)} required /></div>
              <div className="field"><label htmlFor="t-email">Email</label><input id="t-email" type="email" className="input" value={guestEmail} onChange={(e) => setGuestEmail(e.target.value)} required /></div>
              <div className="field"><label htmlFor="t-room">Room</label><select id="t-room" className="select" value={roomId} onChange={(e) => setRoomId(e.target.value)}><option value="ROOM-04">ROOM-04</option><option value="ROOM-07">ROOM-07</option><option value="ROOM-12">ROOM-12</option><option value="ROOM-01">ROOM-01</option></select></div>
              <div className="field"><label htmlFor="t-ttl">TTL (hrs) / Quota</label><div style={{ display: "flex", gap: 6 }}><input id="t-ttl" type="number" step="0.5" min="0.5" className="input" style={{ width: 70 }} value={ttlHours} onChange={(e) => setTtlHours(Number(e.target.value))} /><input type="number" min="1" max="50" className="input" style={{ width: 70 }} value={quota} onChange={(e) => setQuota(Number(e.target.value))} aria-label="Max downloads" /></div></div>
            </div>
            <button type="submit" className="btn btn-dark btn-sm" style={{ width: "fit-content" }}>Mint KDC Ticket</button>
          </form>
        )}

        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>Ticket ID</th><th>Guest</th><th>Room</th><th>TTL</th><th>Downloads</th><th>Status</th><th>Action</th></tr>
            </thead>
            <tbody>
              {tickets.map((t) => (
                <tr key={t.ticket_id}>
                  <td className="mono" style={{ fontWeight: 600 }}>{t.ticket_id}</td>
                  <td><strong>{t.guest_name}</strong><div className="muted" style={{ fontSize: "0.74rem" }}>{t.guest_email}</div></td>
                  <td className="mono">{t.room_id}</td>
                  <td className="mono tabular">{formatTtl(t.ttl_remaining_sec)}</td>
                  <td className="mono tabular">{t.downloads_used} / {t.max_downloads}</td>
                  <td><span className={`pill ${t.status === "Active" ? "ok" : "bad"}`}>{t.status}</span></td>
                  <td>
                    {t.status === "Active" && (
                      <button type="button" className="btn btn-danger btn-sm" onClick={() => handleRevoke(t.ticket_id)}>
                        Revoke
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
