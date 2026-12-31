import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Plus, ShieldCheck } from "lucide-react";
import { api } from "../api";
import type { PkiData } from "../types";

export function PkiView({ onMutated }: { onMutated: () => void }) {
  const [pki, setPki] = useState<(PkiData & { crl_count?: number }) | null>(null);
  const [verdict, setVerdict] = useState<Record<string, { valid: boolean; reason: string }>>({});
  const [pemView, setPemView] = useState<{ serial: string; pem: string } | null>(null);
  const [showIssue, setShowIssue] = useState(false);
  const [cn, setCn] = useState("");
  const [org, setOrg] = useState("");
  const [role, setRole] = useState("Guest Counsel");

  const load = useCallback(() => {
    api<PkiData & { crl_count?: number }>("/api/pki").then(setPki);
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function verify(serial: string) {
    const res = await api<{ valid: boolean; reason: string }>(`/api/pki/${serial}/verify`, { method: "POST" });
    setVerdict((prev) => ({ ...prev, [serial]: res }));
  }

  async function revoke(serial: string) {
    await api(`/api/pki/${serial}/revoke`, { method: "POST" });
    load();
    verify(serial);
    onMutated();
  }

  async function viewPem(serial: string) {
    const data = await api<{ serial_hex: string; pem: string }>(`/api/pki/${serial}/pem`);
    setPemView({ serial: data.serial_hex, pem: data.pem });
  }

  async function issue(e: FormEvent) {
    e.preventDefault();
    await api("/api/pki/issue", { method: "POST", body: JSON.stringify({ common_name: cn, organization: org, role }) });
    setCn("");
    setOrg("");
    setShowIssue(false);
    load();
    onMutated();
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      {pki && (
        <section className="card">
          <div className="card-head">
            <div>
              <div className="eyebrow">Root Certificate Authority (Trust Anchor)</div>
              <h2 style={{ marginTop: 4 }}>{pki.root_ca.common_name}</h2>
              <p className="muted" style={{ fontSize: "0.8rem" }}>{pki.root_ca.organization} · CRL entries: {pki.crl_count ?? 0}</p>
            </div>
            <span className="pill ok"><ShieldCheck size={13} /> Root CA Active</span>
          </div>
          <div className="grid-3">
            <div className="kv-block">
              <span className="eyebrow">Serial &amp; Algorithm</span>
              <span className="mono" style={{ fontSize: "0.75rem" }}>{pki.root_ca.serial_hex}</span>
              <span className="muted" style={{ fontSize: "0.72rem" }}>{pki.root_ca.algorithm}</span>
            </div>
            <div className="kv-block" style={{ gridColumn: "span 2" }}>
              <span className="eyebrow">SHA-256 Fingerprint</span>
              <span className="mono" style={{ fontSize: "0.78rem", wordBreak: "break-all" }}>{pki.root_ca.fingerprint_sha256}</span>
            </div>
          </div>
        </section>
      )}

      <section className="card">
        <div className="card-head">
          <h3>Issued X.509 v3 Certificates ({pki?.certificates.length ?? 0})</h3>
          <button type="button" className="btn btn-dark btn-sm" onClick={() => setShowIssue((v) => !v)}>
            <Plus size={13} /> Issue Certificate
          </button>
        </div>

        {showIssue && (
          <form onSubmit={issue} className="kv-block" style={{ marginBottom: 12, gap: 10 }}>
            <div className="grid-3">
              <div className="field"><label htmlFor="c-cn">Common Name</label><input id="c-cn" className="input" value={cn} onChange={(e) => setCn(e.target.value)} required /></div>
              <div className="field"><label htmlFor="c-org">Organization</label><input id="c-org" className="input" value={org} onChange={(e) => setOrg(e.target.value)} required /></div>
              <div className="field"><label htmlFor="c-role">Role</label><input id="c-role" className="input" value={role} onChange={(e) => setRole(e.target.value)} /></div>
            </div>
            <button type="submit" className="btn btn-dark btn-sm" style={{ width: "fit-content" }}>Sign with Root CA G2</button>
          </form>
        )}

        <div className="table-wrap">
          <table>
            <thead><tr><th>Subject CN</th><th>Role</th><th>Algorithm</th><th>Valid Until</th><th>Status</th><th>Action</th></tr></thead>
            <tbody>
              {pki?.certificates.map((cert) => {
                const v = verdict[cert.serial_hex];
                const isRevoked = cert.status === "Revoked" || (v && !v.valid);
                return (
                  <tr key={cert.serial_hex}>
                    <td><strong>{cert.common_name}</strong><div className="muted" style={{ fontSize: "0.74rem" }}>{cert.organization}</div></td>
                    <td>{cert.role}</td>
                    <td className="mono" style={{ fontSize: "0.74rem" }}>{cert.algorithm}</td>
                    <td className="mono tabular">{cert.valid_until}</td>
                    <td><span className={`pill ${isRevoked ? "bad" : "ok"}`}>{v ? (v.valid ? "Chain Valid" : "CRL Revoked") : cert.status}</span></td>
                    <td>
                      <div style={{ display: "flex", gap: 6 }}>
                        <button type="button" className="btn btn-sm" onClick={() => verify(cert.serial_hex)}>Verify</button>
                        <button type="button" className="btn btn-sm" onClick={() => viewPem(cert.serial_hex)}>PEM</button>
                        {!isRevoked && <button type="button" className="btn btn-danger btn-sm" onClick={() => revoke(cert.serial_hex)}>Revoke</button>}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        {pemView && (
          <div className="kv-block" style={{ marginTop: 12 }}>
            <div className="card-head" style={{ marginBottom: 4 }}>
              <span className="eyebrow">X.509 v3 PEM ({pemView.serial.slice(0, 16)}…)</span>
              <button type="button" className="btn btn-sm" onClick={() => setPemView(null)}>Close</button>
            </div>
            <pre className="mono" style={{ margin: 0, fontSize: "0.68rem", overflowX: "auto" }}>{pemView.pem}</pre>
          </div>
        )}
      </section>
    </div>
  );
}
