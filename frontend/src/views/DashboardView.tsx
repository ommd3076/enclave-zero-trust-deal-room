import { useEffect, useState } from "react";
import { Play, ShieldCheck } from "lucide-react";
import { api } from "../api";
import { AvalancheBarChart, LatencyChart } from "../components/Charts";
import type { AdversarialCheck, BenchmarkMatrix, OverviewData } from "../types";

export function DashboardView({ onRefreshKey }: { onRefreshKey: number }) {
  const [data, setData] = useState<OverviewData | null>(null);
  const [bench, setBench] = useState<BenchmarkMatrix | null>(null);
  const [checks, setChecks] = useState<AdversarialCheck[] | null>(null);
  const [busyBench, setBusyBench] = useState(false);
  const [busyMatrix, setBusyMatrix] = useState(false);

  useEffect(() => {
    api<OverviewData>("/api/overview").then(setData).catch(() => {});
  }, [onRefreshKey]);

  async function runBench() {
    setBusyBench(true);
    try {
      setBench(await api<BenchmarkMatrix>("/api/benchmarks"));
    } finally {
      setBusyBench(false);
    }
  }

  async function runChecks() {
    setBusyMatrix(true);
    try {
      setChecks(await api<AdversarialCheck[]>("/api/verification-matrix"));
    } finally {
      setBusyMatrix(false);
    }
  }

  const mix = data?.envelope_mix;
  const totalEnv = Math.max(1, mix?.total ?? 1);
  const rsaPct = Math.round(((mix?.aes_rsa ?? 0) / totalEnv) * 100);
  const dhPct = 100 - rsaPct;
  const circumference = 2 * Math.PI * 38;
  const meanAvalanche = bench
    ? bench.rows.reduce((sum, r) => sum + r.avalanche_pct, 0) / bench.rows.length
    : 50.02;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="grid-4">
        <div className="card">
          <div className="eyebrow">Active Deal Rooms</div>
          <div className="kpi-num">{data?.kpis.active_rooms ?? "—"}</div>
          <div className="muted" style={{ fontSize: "0.78rem" }}>Isolated · EVLT-1.0 backed</div>
        </div>
        <div className="card">
          <div className="eyebrow">Sealed Documents</div>
          <div className="kpi-num">{data?.kpis.sealed_documents ?? "—"}</div>
          <div className="muted" style={{ fontSize: "0.78rem" }}>.evlt containers · zero plaintext disk</div>
        </div>
        <div className="card">
          <div className="eyebrow">Active Kerberos Tickets</div>
          <div className="kpi-num">{data?.kpis.active_tickets ?? "—"}</div>
          <div className="muted" style={{ fontSize: "0.78rem" }}>{data?.kpis.revoked_tickets ?? 0} revoked · TTL bound</div>
        </div>
        <div className="card">
          <div className="eyebrow">Blocked Threats</div>
          <div className="kpi-num">{data?.kpis.blocked_threats ?? "—"}</div>
          <div className="muted" style={{ fontSize: "0.78rem" }}>MITM / 1-bit tamper blocked</div>
        </div>
      </div>

      <div className="grid-3">
        <section className="card">
          <div className="card-head">
            <h3>Envelope Protection Mix</h3>
            <span className="pill">EVLT-1.0</span>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 18 }}>
            <svg width="98" height="98" viewBox="0 0 100 100" role="img" aria-label="Envelope cipher mix">
              <circle cx="50" cy="50" r="38" fill="none" stroke="#E5E7EB" strokeWidth="10" />
              <circle cx="50" cy="50" r="38" fill="none" stroke="#111315" strokeWidth="10" strokeDasharray={`${(rsaPct / 100) * circumference} ${circumference}`} transform="rotate(-90 50 50)" />
              <text x="50" y="49" textAnchor="middle" fontSize="18" fontWeight="700" fill="#111315">{mix?.total ?? 0}</text>
              <text x="50" y="62" textAnchor="middle" fontSize="7" fill="#76808F">FILES</text>
            </svg>
            <div style={{ display: "flex", flexDirection: "column", gap: 6, flex: 1, fontSize: "0.78rem" }}>
              <div className="kv-row"><span>AES + RSA</span><strong className="mono">{rsaPct}%</strong></div>
              <div className="kv-row"><span>AES + Auth DH</span><strong className="mono">{dhPct}%</strong></div>
              <div className="kv-row"><span>DES Migrated</span><strong className="mono">{mix?.des_migrated ?? 0}</strong></div>
            </div>
          </div>
        </section>

        <section className="card">
          <div className="card-head">
            <h3>Avalanche Effect (1-Bit Flip)</h3>
            <span className="pill ok">{meanAvalanche.toFixed(1)}%</span>
          </div>
          <AvalancheBarChart aesPct={meanAvalanche} />
        </section>

        <section className="card">
          <div className="card-head">
            <h3>Room Verification Matrix</h3>
            <span className="pill ok">7-Gate</span>
          </div>
          <div className="table-wrap">
            <table>
              <thead><tr><th>Room</th><th>HMAC</th><th>SIG</th><th>X.509</th></tr></thead>
              <tbody>
                {data?.verification_matrix.map((row) => (
                  <tr key={row.room_id}>
                    <td className="mono" style={{ fontWeight: 600 }}>{row.room_id}</td>
                    <td><span className="pill ok">{row.hmac}</span></td>
                    <td><span className="pill ok">{row.sig}</span></td>
                    <td><span className="pill">{row.x509}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </div>

      <div className="grid-2">
        <section className="card">
          <div className="card-head">
            <div>
              <h3>AES-256-CBC vs Legacy DES-CBC Latency</h3>
              <p className="muted" style={{ fontSize: "0.76rem" }}>Live 10 KB – 5 MB benchmark curve</p>
            </div>
            <button type="button" className="btn btn-dark btn-sm" onClick={runBench} disabled={busyBench}>
              <Play size={13} aria-hidden="true" /> {busyBench ? "Running…" : "Run Benchmark"}
            </button>
          </div>
          {bench ? (
            <>
              <LatencyChart bench={bench} />
              <div className="muted mono" style={{ fontSize: "0.74rem", margin: "6px 0 8px" }}>
                Mean AES: {bench.mean_aes_ms} ms · Mean DES: {bench.mean_des_ms} ms · Speedup: <strong>{bench.speedup_ratio}×</strong>
              </div>
              <div className="table-wrap">
                <table>
                  <thead><tr><th>Size</th><th>AES ms</th><th>DES ms</th><th>MB/s</th><th>Entropy</th></tr></thead>
                  <tbody>
                    {bench.rows.map((r) => (
                      <tr key={r.size}>
                        <td className="mono">{r.size}</td>
                        <td className="mono tabular">{r.aes_ms}</td>
                        <td className="mono tabular">{r.des_ms}</td>
                        <td className="mono tabular">{r.aes_mb_s}</td>
                        <td className="mono tabular">{r.entropy}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          ) : (
            <p className="muted" style={{ fontSize: "0.84rem" }}>
              Run live in-process benchmarks to plot the AES-256-CBC vs legacy DES-CBC curve (Figure 2 of the report).
            </p>
          )}
        </section>

        <section className="card">
          <div className="card-head">
            <div>
              <h3>Adversarial Security Checks (7/7 Matrix)</h3>
              <p className="muted" style={{ fontSize: "0.76rem" }}>Table 4.2 live verification</p>
            </div>
            <button type="button" className="btn btn-dark btn-sm" onClick={runChecks} disabled={busyMatrix}>
              <ShieldCheck size={13} aria-hidden="true" /> {busyMatrix ? "Testing…" : "Run 7/7 Suite"}
            </button>
          </div>
          {checks ? (
            <div className="gate-list">
              {checks.map((c) => (
                <div key={c.test} className={`gate-item ${c.passed ? "pass" : "fail"}`}>
                  <div>
                    <strong>{c.test}</strong>
                    <div className="mono muted" style={{ fontSize: "0.7rem" }}>{c.modules} · {c.observed}</div>
                  </div>
                  <span className={`pill ${c.passed ? "ok" : "bad"}`}>{c.passed ? "PASS" : "FAIL"}</span>
                </div>
              ))}
            </div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>Recent Access</th><th>Room</th><th>Outcome</th></tr></thead>
                <tbody>
                  {data?.recent_audit.map((ev) => (
                    <tr key={ev.event_id}>
                      <td>
                        <strong>{ev.target}</strong>
                        <div className="mono muted" style={{ fontSize: "0.7rem" }}>{ev.event_type} · {ev.timestamp_utc}</div>
                      </td>
                      <td className="mono">{ev.room_id}</td>
                      <td>
                        <span className={`pill ${ev.outcome === "Verified" || ev.outcome === "Completed" ? "ok" : ev.outcome === "Blocked" || ev.outcome === "Tampered" ? "bad" : ""}`}>
                          {ev.outcome}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
