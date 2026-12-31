import { useEffect, useRef, useState, type ChangeEvent, type FormEvent } from "react";
import {
  Activity,
  ArrowLeftRight,
  FlaskConical,
  FolderLock,
  KeyRound,
  LayoutDashboard,
  Lock,
  Plus,
  RefreshCcw,
  Search,
  ShieldCheck,
  Ticket,
  Upload,
  X,
} from "lucide-react";
import { api } from "./api";
import type { AuditEvent, KerberosTicket, SealedFileSummary } from "./types";
import { AuditView } from "./views/AuditView";
import { CryptoLabView } from "./views/CryptoLabView";
import { DashboardView } from "./views/DashboardView";
import { DealRoomsView } from "./views/DealRoomsView";
import { DesMigrationView } from "./views/DesMigrationView";
import { DhAndTicketsView } from "./views/DhAndTicketsView";
import { GuestPortalView } from "./views/GuestPortalView";
import { PkiView } from "./views/PkiView";

type ViewKey = "dashboard" | "rooms" | "dh" | "guest" | "pki" | "audit" | "migration" | "lab";

interface SearchResults {
  files: SealedFileSummary[];
  tickets: KerberosTicket[];
  audit: AuditEvent[];
}

export function App() {
  const [view, setView] = useState<ViewKey>("dashboard");
  const [refreshKey, setRefreshKey] = useState(0);
  const [sealOpen, setSealOpen] = useState(false);

  const [sealMode, setSealMode] = useState<"text" | "file">("text");
  const [sealRoom, setSealRoom] = useState("ROOM-04");
  const [sealName, setSealName] = useState("Merger_Disclosure.txt");
  const [sealBody, setSealBody] = useState("CONFIDENTIAL: Escrow release schedule approved by Board.");
  const [sealFile, setSealFile] = useState<File | null>(null);
  const [sealKex, setSealKex] = useState("RSA-2048-OAEP");
  const [sealPrng, setSealPrng] = useState("CSPRNG");
  const [sealError, setSealError] = useState<string | null>(null);
  const [sealing, setSealing] = useState(false);

  const [query, setQuery] = useState("");
  const [searchOpen, setSearchOpen] = useState(false);
  const [results, setResults] = useState<SearchResults>({ files: [], tickets: [], audit: [] });
  const searchWrapRef = useRef<HTMLDivElement>(null);

  const bump = () => setRefreshKey((k) => k + 1);

  useEffect(() => {
    const trimmed = query.trim();
    if (!trimmed) {
      setResults({ files: [], tickets: [], audit: [] });
      return;
    }
    const timer = window.setTimeout(() => {
      api<SearchResults>(`/api/search?q=${encodeURIComponent(trimmed)}`)
        .then(setResults)
        .catch(() => setResults({ files: [], tickets: [], audit: [] }));
    }, 160);
    return () => window.clearTimeout(timer);
  }, [query]);

  useEffect(() => {
    function onDocDown(e: MouseEvent) {
      if (searchWrapRef.current && !searchWrapRef.current.contains(e.target as Node)) {
        setSearchOpen(false);
      }
    }
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape") {
        setSearchOpen(false);
        setSealOpen(false);
      }
    }
    document.addEventListener("mousedown", onDocDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDocDown);
      document.removeEventListener("keydown", onKey);
    };
  }, []);

  async function handleSeal(e: FormEvent) {
    e.preventDefault();
    setSealError(null);
    setSealing(true);
    try {
      if (sealMode === "file") {
        if (!sealFile) {
          setSealError("Select a file to seal into an .evlt envelope.");
          return;
        }
        const form = new FormData();
        form.append("file", sealFile);
        form.append("room_id", sealRoom);
        form.append("key_exchange", sealKex);
        form.append("prng_mode", sealPrng);
        await api("/api/files/upload", { method: "POST", body: form });
      } else {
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
      }
      setSealOpen(false);
      setSealFile(null);
      setView("rooms");
      bump();
    } catch (err) {
      setSealError(err instanceof Error ? err.message : "Failed to seal envelope.");
    } finally {
      setSealing(false);
    }
  }

  function handleFilePick(e: ChangeEvent<HTMLInputElement>) {
    const picked = e.target.files?.[0] ?? null;
    setSealFile(picked);
    if (picked) setSealName(picked.name);
    setSealError(null);
  }

  function jumpTo(target: ViewKey) {
    setView(target);
    setSearchOpen(false);
    setQuery("");
  }

  const totalHits = results.files.length + results.tickets.length + results.audit.length;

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
          <button type="button" className="nav-btn" aria-current={view === "guest" ? "page" : undefined} onClick={() => setView("guest")}>
            <span className="nav-btn-left"><Ticket size={15} aria-hidden="true" /> Guest Portal</span>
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
          <button type="button" className="nav-btn" aria-current={view === "lab" ? "page" : undefined} onClick={() => setView("lab")}>
            <span className="nav-btn-left"><FlaskConical size={15} aria-hidden="true" /> Crypto Lab</span>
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
          <div ref={searchWrapRef} style={{ position: "relative", flex: 1, maxWidth: 440 }}>
            <div className="search-box" style={{ width: "100%" }}>
              <Search size={14} aria-hidden="true" className="muted" />
              <input
                type="search"
                aria-label="Search files, SHA-256, tickets"
                placeholder="Search files, SHA-256, tickets…"
                value={query}
                onFocus={() => setSearchOpen(true)}
                onChange={(e) => {
                  setQuery(e.target.value);
                  setSearchOpen(true);
                }}
              />
              {query && (
                <button
                  type="button"
                  aria-label="Clear search"
                  onClick={() => setQuery("")}
                  style={{ border: 0, background: "transparent", cursor: "pointer", padding: 2, display: "grid", placeItems: "center" }}
                >
                  <X size={13} aria-hidden="true" className="muted" />
                </button>
              )}
            </div>

            {searchOpen && query.trim() && (
              <div
                role="listbox"
                aria-label="Search results"
                style={{
                  position: "absolute",
                  top: "calc(100% + 6px)",
                  left: 0,
                  right: 0,
                  background: "var(--bg-surface)",
                  border: "1px solid var(--line-strong)",
                  borderRadius: "var(--radius-sm)",
                  boxShadow: "var(--shadow-md)",
                  maxHeight: 340,
                  overflowY: "auto",
                  zIndex: 50,
                  padding: 8,
                  display: "flex",
                  flexDirection: "column",
                  gap: 8,
                }}
              >
                {totalHits === 0 && (
                  <div className="muted" style={{ fontSize: "0.78rem", padding: "8px 10px" }}>
                    No matching files, tickets, or audit events.
                  </div>
                )}

                {results.files.length > 0 && (
                  <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
                    <div className="nav-label">Sealed Envelopes ({results.files.length})</div>
                    {results.files.map((f) => (
                      <button
                        key={f.file_id}
                        type="button"
                        className="nav-btn"
                        style={{ padding: "6px 10px", fontSize: "0.8rem" }}
                        onClick={() => jumpTo("rooms")}
                      >
                        <span style={{ fontWeight: 500 }}>{f.evlt_name}</span>
                        <span className="mono muted" style={{ fontSize: "0.7rem" }}>{f.room_id}</span>
                      </button>
                    ))}
                  </div>
                )}

                {results.tickets.length > 0 && (
                  <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
                    <div className="nav-label">Kerberos Tickets ({results.tickets.length})</div>
                    {results.tickets.map((t) => (
                      <button
                        key={t.ticket_id}
                        type="button"
                        className="nav-btn"
                        style={{ padding: "6px 10px", fontSize: "0.8rem" }}
                        onClick={() => jumpTo("dh")}
                      >
                        <span className="mono">{t.ticket_id} · {t.guest_name}</span>
                        <span className="mono muted" style={{ fontSize: "0.7rem" }}>{t.status}</span>
                      </button>
                    ))}
                  </div>
                )}

                {results.audit.length > 0 && (
                  <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
                    <div className="nav-label">Audit Ledger ({results.audit.length})</div>
                    {results.audit.slice(0, 6).map((a) => (
                      <button
                        key={a.event_id}
                        type="button"
                        className="nav-btn"
                        style={{ padding: "6px 10px", fontSize: "0.78rem" }}
                        onClick={() => jumpTo("audit")}
                      >
                        <span>{a.event_type} · {a.target}</span>
                        <span className="mono muted" style={{ fontSize: "0.68rem" }}>{a.proof_hash.slice(0, 10)}…</span>
                      </button>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>

          <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
            <button type="button" className="btn btn-sm" aria-label="Refresh vault state" onClick={bump}>
              <RefreshCcw size={13} aria-hidden="true" />
            </button>
            <button type="button" className="btn btn-dark btn-sm" onClick={() => { setSealError(null); setSealOpen(true); }}>
              <Plus size={14} aria-hidden="true" /> Seal File
            </button>
          </div>
        </header>

        <main className="content">
          {view === "dashboard" && <DashboardView onRefreshKey={refreshKey} />}
          {view === "rooms" && <DealRoomsView onMutated={bump} refreshKey={refreshKey} />}
          {view === "dh" && <DhAndTicketsView onMutated={bump} />}
          {view === "guest" && <GuestPortalView onMutated={bump} />}
          {view === "pki" && <PkiView onMutated={bump} />}
          {view === "audit" && <AuditView refreshKey={refreshKey} />}
          {view === "migration" && <DesMigrationView onMutated={bump} />}
          {view === "lab" && <CryptoLabView />}
        </main>
      </div>

      {sealOpen && (
        <div className="modal-backdrop" role="presentation" onMouseDown={(e) => { if (e.target === e.currentTarget) setSealOpen(false); }}>
          <form className="modal-panel" role="dialog" aria-modal="true" aria-label="Seal confidential document" onSubmit={handleSeal}>
            <h2>Seal New .evlt Envelope</h2>
            <p className="muted" style={{ fontSize: "0.8rem" }}>
              Plaintext is encrypted in memory with a fresh 256-bit DEK and never written to disk.
            </p>

            <div style={{ display: "flex", gap: 6 }} role="tablist" aria-label="Seal input mode">
              <button
                type="button"
                role="tab"
                aria-selected={sealMode === "text"}
                className={`btn btn-sm ${sealMode === "text" ? "btn-dark" : ""}`}
                onClick={() => { setSealMode("text"); setSealError(null); }}
              >
                Inline Text
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={sealMode === "file"}
                className={`btn btn-sm ${sealMode === "file" ? "btn-dark" : ""}`}
                onClick={() => { setSealMode("file"); setSealError(null); }}
              >
                <Upload size={13} aria-hidden="true" /> Upload File (≤ 10 MB)
              </button>
            </div>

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
              {sealMode === "text" ? (
                <div className="field">
                  <label htmlFor="s-name">Filename</label>
                  <input id="s-name" className="input" value={sealName} onChange={(e) => setSealName(e.target.value)} required />
                </div>
              ) : (
                <div className="field">
                  <label htmlFor="s-file">Document file</label>
                  <input id="s-file" type="file" className="input" onChange={handleFilePick} />
                </div>
              )}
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

            {sealMode === "text" ? (
              <div className="field">
                <label htmlFor="s-body">Confidential content</label>
                <textarea id="s-body" className="textarea" value={sealBody} onChange={(e) => setSealBody(e.target.value)} required />
              </div>
            ) : (
              <div
                style={{
                  border: "1px dashed var(--line-strong)",
                  borderRadius: "var(--radius-sm)",
                  background: "var(--bg-page)",
                  padding: "14px 16px",
                  fontSize: "0.8rem",
                }}
              >
                {sealFile ? (
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <span className="mono">{sealFile.name}</span>
                    <span className="muted tabular">{(sealFile.size / 1024).toFixed(1)} KB</span>
                  </div>
                ) : (
                  <span className="muted">
                    Choose a PDF, XLSX, TXT, or binary document above. Bytes are read in memory and sealed directly into an <code className="mono">EVLT-1.0</code> container.
                  </span>
                )}
              </div>
            )}

            {sealError && (
              <div role="alert" style={{ color: "var(--bad)", background: "var(--bad-bg)", border: "1px solid var(--bad-line)", borderRadius: "var(--radius-sm)", padding: "8px 10px", fontSize: "0.78rem" }}>
                {sealError}
              </div>
            )}

            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
              <button type="button" className="btn" onClick={() => setSealOpen(false)}>Cancel</button>
              <button type="submit" className="btn btn-dark" disabled={sealing}>
                {sealing ? "Sealing…" : "Seal Envelope"}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
