import { useEffect, useState } from "react";
import { ShieldCheck } from "lucide-react";
import { api } from "../api";
import type { PkiData } from "../types";

export function PkiView() {
  const [pki, setPki] = useState<PkiData | null>(null);
  const [verdict, setVerdict] = useState<Record<string, { valid: boolean; reason: string }>>({});

  useEffect(() => {
    api<PkiData>("/api/pki").then(setPki);
  }, []);

  async function verify(serial: string) {
    const res = await api<{ valid: boolean; reason: string }>(`/api/pki/${serial}/verify`, { method: "POST" });
    setVerdict((prev) => ({ ...prev, [serial]: res }));
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      {pki && (
        <section className="card">
          <div className="card-head">
            <div>
              <div className="eyebrow">Root Certificate Authority (Trust Anchor)</div>
              <h2 style={{ marginTop: 4 }}>{pki.root_ca.common_name}</h2>
              <p className="muted" style={{ fontSize: "0.8rem" }}>{pki.root_ca.organization}</p>
            </div>
            <span className="pill ok">
              <ShieldCheck size={13} aria-hidden="true" /> Root CA Active
            </span>
          </div>
          <div className="grid-3">
            <div className="kv-block">
              <span className="eyebrow">Serial &amp; Algorithm</span>
              <span className="mono" style={{ fontSize: "0.75rem" }}>{pki.root_ca.serial_hex}</span>
              <span className="muted" style={{ fontSize: "0.72rem" }}>{pki.root_ca.algorithm}</span>
            </div>
            <div className="kv-block" style={{ gridColumn: "span 2" }}>
              <span className="eyebrow">SHA-256 Fingerprint</span>
              <span className="mono" style={{ fontSize: "0.78rem", wordBreak: "break-all" }}>
                {pki.root_ca.fingerprint_sha256}
              </span>
            </div>
          </div>
        </section>
      )}

      <section className="card">
        <div className="card-head">
          <h3>Issued User &amp; Service Certificates ({pki?.certificates.length ?? 0})</h3>
          <span className="muted" style={{ fontSize: "0.76rem" }}>Signed by ENCLAVE Root CA G2</span>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>Subject CN</th><th>Role</th><th>Algorithm</th><th>Valid Until</th><th>Status</th><th>Action</th></tr>
            </thead>
            <tbody>
              {pki?.certificates.map((cert) => {
                const v = verdict[cert.serial_hex];
                return (
                  <tr key={cert.serial_hex}>
                    <td><strong>{cert.common_name}</strong><div className="muted" style={{ fontSize: "0.74rem" }}>{cert.organization}</div></td>
                    <td>{cert.role}</td>
                    <td className="mono" style={{ fontSize: "0.74rem" }}>{cert.algorithm}</td>
                    <td className="mono tabular">{cert.valid_until}</td>
                    <td>
                      <span className={`pill ${v ? (v.valid ? "ok" : "bad") : "ok"}`}>
                        {v ? (v.valid ? "Chain Valid" : "Invalid") : cert.status}
                      </span>
                    </td>
                    <td>
                      <button type="button" className="btn btn-sm" onClick={() => verify(cert.serial_hex)}>
                        Verify
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
