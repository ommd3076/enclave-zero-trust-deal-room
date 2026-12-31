import { useCallback, useEffect, useState } from "react";
import { ArrowUpRight } from "lucide-react";
import { api, formatBytes } from "../api";
import type { DesMigrationItem } from "../types";

export function DesMigrationView({ onMutated }: { onMutated: () => void }) {
  const [items, setItems] = useState<DesMigrationItem[]>([]);

  const load = useCallback(() => {
    api<DesMigrationItem[]>("/api/migration").then(setItems);
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function upgrade(id: string) {
    await api(`/api/migration/${id}/upgrade`, { method: "POST" });
    load();
    onMutated();
  }

  async function upgradeAll() {
    setItems(await api<DesMigrationItem[]>("/api/migration/upgrade-all", { method: "POST" }));
    onMutated();
  }

  const remaining = items.filter((i) => !i.migrated).length;
  const migrated = items.length - remaining;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="grid-3">
        <div className="card">
          <div className="eyebrow">Legacy 56-Bit DES Remaining</div>
          <div className="kpi-num">{remaining}</div>
          <div className="muted" style={{ fontSize: "0.78rem" }}>files pending · {migrated} upgraded</div>
        </div>
        <div className="card">
          <div className="eyebrow">Shannon Entropy Gain</div>
          <div className="kpi-num" style={{ fontSize: "1.45rem" }}>6.14 → 7.99</div>
          <div className="muted" style={{ fontSize: "0.78rem" }}>bits/byte (ideal 8.0)</div>
        </div>
        <div className="card">
          <div className="eyebrow">Avalanche Diffusion Gain</div>
          <div className="kpi-num" style={{ fontSize: "1.45rem" }}>31.4% → 50.2%</div>
          <div className="muted" style={{ fontSize: "0.78rem" }}>1-bit flip diffusion (ideal 50%)</div>
        </div>
      </div>

      <section className="card">
        <div className="card-head">
          <h3>DES → AES-256 Migration Queue ({items.length})</h3>
          {remaining > 0 && (
            <button type="button" className="btn btn-dark btn-sm" onClick={upgradeAll}>
              <ArrowUpRight size={13} /> Upgrade All Legacy DES
            </button>
          )}
        </div>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Document</th><th>Room</th><th>Cipher</th><th>Entropy</th><th>Avalanche</th><th>Status</th><th>Action</th></tr></thead>
            <tbody>
              {items.map((item) => (
                <tr key={item.id}>
                  <td><strong>{item.filename}</strong><div className="mono muted" style={{ fontSize: "0.72rem" }}>{formatBytes(item.size_bytes)}</div></td>
                  <td className="mono">{item.room_id}</td>
                  <td className="mono" style={{ fontSize: "0.76rem" }}>{item.cipher}</td>
                  <td className="mono tabular">{item.entropy} b/B</td>
                  <td className="mono tabular">{item.avalanche}%</td>
                  <td><span className={`pill ${item.migrated ? "ok" : "warn"}`}>{item.status}</span></td>
                  <td>
                    {item.migrated ? (
                      <span className="muted" style={{ fontSize: "0.78rem" }}>Completed</span>
                    ) : (
                      <button type="button" className="btn btn-dark btn-sm" onClick={() => upgrade(item.id)}>
                        <ArrowUpRight size={13} /> Upgrade to AES-256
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
