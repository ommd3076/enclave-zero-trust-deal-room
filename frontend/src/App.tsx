import { useState, type FormEvent } from "react";
import {
  Activity,
  ArrowLeftRight,
  FolderLock,
  KeyRound,
  LayoutDashboard,
  Lock,
  Plus,
  RefreshCcw,
  Search,
  ShieldCheck,
} from "lucide-react";
import { api } from "./api";
import { AuditView } from "./views/AuditView";
import { DashboardView } from "./views/DashboardView";
import { DealRoomsView } from "./views/DealRoomsView";
import { DesMigrationView } from "./views/DesMigrationView";
import { DhAndTicketsView } from "./views/DhAndTicketsView";
import { PkiView } from "./views/PkiView";

type ViewKey = "dashboard" | "rooms" | "dh" | "pki" | "audit" | "migration";

export function App() {
  const [view, setView] = useState<ViewKey>("dashboard");
  const [refreshKey, setRefreshKey] = useState(0);
  const [sealOpen, setSealOpen] = useState(false);

  const [sealRoom, setSealRoom] = useState("ROOM-04");
  const [sealName, setSealName] = useState("Merger_Disclosure.txt");
  const [sealBody, setSealBody] = useState("CONFIDENTIAL: Escrow release schedule approved by Board.");
  const [sealKex, setSealKex] = useState("RSA-2048-OAEP");
  const [sealPrng, setSealPrng] = useState("CSPRNG");

  const bump = () => setRefreshKey((k) => k + 1);

  async function handleSeal(e: FormEvent) {
    e.preventDefault();
    await api("/api/files/seal", {
      method: "POST",
      body: JSON.stringify({
        room_id: sealRoom,
        filename: sealName,
        content: sealBody,
        key_exchange: sealKex,
        prng_mode: sealPrng,
      }),
    });
    setSealOpen(false);
    setView("rooms");
    bump();
  }

  return (
    <div className="shell">
      <aside className="sidebar" aria-label="ENCLAVE navigation">
        <div className="brand">
          <div className="brand-mark" aria-hidden="true">
            <Lock size={15} />
          </div>
          <div>
            <div className="brand-title">ENCLAVE</div>
            <div className="brand-sub">Zero-Trust Deal Room</div>
          </div>
        </div>

        <div className="nav-section">
          <div className="nav-label">Main</div>
          <button type="button" className="nav-btn" aria-current={view === "dashboard" ? "page" : undefined} onClick={() => setView("dashboard")}>
            <span className="nav-btn-left"><LayoutDashboard size={15} aria-hidden="true" /> Dashboard</span>
          </button>
          <button type="button" className="nav-btn" aria-current={view === "rooms" ? "page" : undefined} onClick={() => setView("rooms")}>
            <span className="nav-btn-left"><FolderLock size={15} aria-hidden="true" /> Deal Rooms</span>
          </button>
          <button type="button" className="nav-btn" aria-current={view === "dh" ? "page" : undefined} onClick={() => setView("dh")}>
            <span className="nav-btn-left"><ArrowLeftRight size={15} aria-hidden="true" /> DH &amp; KDC Tickets</span>
          </button>
        </div>

        <div className="nav-section">
          <div className="nav-label">Security</div>
          <button type="button" className="nav-btn" aria-current={view === "pki" ? "page" : undefined} onClick={() => setView("pki")}>
            <span className="nav-btn-left"><ShieldCheck size={15} aria-hidden="true" /> X.509 PKI</span>
          </button>
          <button type="button" className="nav-btn" aria-current={view === "audit" ? "page" : undefined} onClick={() => setView("audit")}>
            <span className="nav-btn-left"><Activity size={15} aria-hidden="true" /> Audit Ledger</span>
          </button>
          <button type="button" className="nav-btn" aria-current={view === "migration" ? "page" : undefined} onClick={() => setView("migration")}>
            <span className="nav-btn-left"><KeyRound size={15} aria-hidden="true" /> DES Migration</span>
          </button>
        </div>

        <div className="custodian-footer">
          <div className="avatar" aria-hidden="true">EV</div>
          <div>
            <div style={{ fontSize: "0.82rem", fontWeight: 600 }}>Dr. Elena Vance</div>
            <div className="muted" style={{ fontSize: "0.7rem" }}>counsel@enclave.vault</div>
          </div>
        </div>
      </aside>

      <div className="main-col">
        <header className="topbar">
          <div className="search-box">
            <Search size={14} aria-hidden="true" className="muted" />
            <input type="search" aria-label="Search files, SHA-256, tickets" placeholder="Search files, SHA-256, tickets…" />
          </div>
          <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
            <button type="button" className="btn btn-sm" aria-label="Refresh vault state" onClick={bump}>
              <RefreshCcw size={13} aria-hidden="true" />
            </button>
            <button type="button" className="btn btn-dark btn-sm" onClick={() => setSealOpen(true)}>
              <Plus size={14} aria-hidden="true" /> Seal File
            </button>
          </div>
        </header>

        <main className="content">
          {view === "dashboard" && <DashboardView onRefreshKey={refreshKey} />}
          {view === "rooms" && <DealRoomsView onMutated={bump} refreshKey={refreshKey} />}
          {view === "dh" && <DhAndTicketsView onMutated={bump} />}
          {view === "pki" && <PkiView />}
          {view === "audit" && <AuditView refreshKey={refreshKey} />}
          {view === "migration" && <DesMigrationView onMutated={bump} />}
        </main>
      </div>

      {sealOpen && (
        <div className="modal-backdrop" role="presentation" onMouseDown={(e) => { if (e.target === e.currentTarget) setSealOpen(false); }}>
          <form className="modal-panel" role="dialog" aria-modal="true" aria-label="Seal confidential document" onSubmit={handleSeal}>
            <h2>Seal New .evlt Envelope</h2>
            <p className="muted" style={{ fontSize: "0.8rem" }}>
              Plaintext is encrypted in memory with a fresh 256-bit DEK and never written to disk.
            </p>
            <div className="grid-2">
              <div className="field">
                <label htmlFor="s-room">Deal room</label>
                <select id="s-room" className="select" value={sealRoom} onChange={(e) => setSealRoom(e.target.value)}>
                  <option value="ROOM-04">ROOM-04 (Series A)</option>
                  <option value="ROOM-07">ROOM-07 (M&amp;A)</option>
                  <option value="ROOM-12">ROOM-12 (IP)</option>
                  <option value="ROOM-01">ROOM-01 (Board)</option>
                </select>
              </div>
              <div className="field">
                <label htmlFor="s-name">Filename</label>
                <input id="s-name" className="input" value={sealName} onChange={(e) => setSealName(e.target.value)} required />
              </div>
            </div>
            <div className="grid-2">
              <div className="field">
                <label htmlFor="s-kex">Key exchange</label>
                <select id="s-kex" className="select" value={sealKex} onChange={(e) => setSealKex(e.target.value)}>
                  <option value="RSA-2048-OAEP">RSA-2048-OAEP</option>
                  <option value="Auth-DH-2048">Auth-DH-2048</option>
                </select>
              </div>
              <div className="field">
                <label htmlFor="s-prng">Entropy source</label>
                <select id="s-prng" className="select" value={sealPrng} onChange={(e) => setSealPrng(e.target.value)}>
                  <option value="CSPRNG">CSPRNG</option>
                  <option value="RSA-PRNG">RSA-PRNG</option>
                </select>
              </div>
            </div>
            <div className="field">
              <label htmlFor="s-body">Confidential content</label>
              <textarea id="s-body" className="textarea" value={sealBody} onChange={(e) => setSealBody(e.target.value)} required />
            </div>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
              <button type="button" className="btn" onClick={() => setSealOpen(false)}>Cancel</button>
              <button type="submit" className="btn btn-dark">Seal Envelope</button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
