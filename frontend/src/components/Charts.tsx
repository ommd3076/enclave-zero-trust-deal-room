import type { BenchmarkMatrix } from "../types";

export function LatencyChart({ bench }: { bench: BenchmarkMatrix }) {
  const w = 440;
  const h = 156;
  const padL = 38;
  const padR = 14;
  const padT = 14;
  const padB = 26;
  const maxMs = Math.max(1, ...bench.rows.map((r) => Math.max(r.aes_ms, r.des_ms)));
  const xFor = (i: number) =>
    padL + (i / Math.max(1, bench.rows.length - 1)) * (w - padL - padR);
  const yFor = (ms: number) => h - padB - (ms / maxMs) * (h - padT - padB);

  const aesPts = bench.rows.map((r, i) => `${xFor(i).toFixed(1)},${yFor(r.aes_ms).toFixed(1)}`).join(" ");
  const desPts = bench.rows.map((r, i) => `${xFor(i).toFixed(1)},${yFor(r.des_ms).toFixed(1)}`).join(" ");

  return (
    <svg viewBox={`0 0 ${w} ${h}`} width="100%" height={h} role="img" aria-label="AES-256 versus legacy DES encryption latency chart">
      {[0, 0.5, 1].map((f) => {
        const y = h - padB - f * (h - padT - padB);
        return (
          <g key={f}>
            <line x1={padL} y1={y} x2={w - padR} y2={y} stroke="#E5E7EB" strokeDasharray="3 3" />
            <text x={padL - 6} y={y + 3} textAnchor="end" fontSize="9" fill="#76808F">
              {(maxMs * f).toFixed(0)}ms
            </text>
          </g>
        );
      })}
      <polyline fill="none" stroke="#B45309" strokeWidth="2" strokeDasharray="5 4" points={desPts} />
      <polyline fill="none" stroke="#111315" strokeWidth="2.4" points={aesPts} />
      {bench.rows.map((r, i) => (
        <g key={r.size}>
          <circle cx={xFor(i)} cy={yFor(r.des_ms)} r="3" fill="#B45309">
            <title>{`${r.size} DES: ${r.des_ms} ms`}</title>
          </circle>
          <circle cx={xFor(i)} cy={yFor(r.aes_ms)} r="3.4" fill="#111315">
            <title>{`${r.size} AES: ${r.aes_ms} ms`}</title>
          </circle>
          <text x={xFor(i)} y={h - 8} textAnchor="middle" fontSize="9" fill="#4B5563">
            {r.size}
          </text>
        </g>
      ))}
    </svg>
  );
}

export function AvalancheBarChart({ aesPct }: { aesPct: number }) {
  const bars = [
    { label: "AES-256", val: aesPct, fill: "#111315" },
    { label: "SHA-256", val: 50.4, fill: "#4B5563" },
    { label: "DES-CBC", val: 49.8, fill: "#B45309" },
  ];
  return (
    <svg viewBox="0 0 260 112" width="100%" height={112} role="img" aria-label="1-bit flip avalanche effect comparison">
      <line x1="28" y1="36" x2="250" y2="36" stroke="#047857" strokeDasharray="4 3" />
      <text x="24" y="39" textAnchor="end" fontSize="8" fill="#047857">50%</text>
      {bars.map((b, i) => {
        const bh = Math.max(4, (b.val / 75) * 76);
        const x = 44 + i * 70;
        const y = 88 - bh;
        return (
          <g key={b.label}>
            <rect x={x} y={y} width="38" height={bh} rx="4" fill={b.fill} />
            <text x={x + 19} y={y - 4} textAnchor="middle" fontSize="9" fontWeight="600" fill="#111315">{b.val.toFixed(1)}%</text>
            <text x={x + 19} y="102" textAnchor="middle" fontSize="9" fill="#4B5563">{b.label}</text>
          </g>
        );
      })}
    </svg>
  );
}

export function HistogramChart({ values, label, fill = "#111315" }: { values: number[]; label: string; fill?: string }) {
  const max = Math.max(1, ...values);
  const barW = 240 / Math.max(1, values.length);
  return (
    <svg viewBox="0 0 248 76" width="100%" height={76} role="img" aria-label={label}>
      {values.map((v, i) => {
        const h = Math.max(2, (v / max) * 58);
        return (
          <rect
            key={i}
            x={4 + i * barW}
            y={64 - h}
            width={Math.max(2, barW - 2)}
            height={h}
            rx="1.5"
            fill={fill}
            opacity="0.86"
          >
            <title>{`Bin ${i}: ${v} bytes`}</title>
          </rect>
        );
      })}
      <text x="124" y="74" textAnchor="middle" fontSize="8" fill="#76808F">{label}</text>
    </svg>
  );
}
