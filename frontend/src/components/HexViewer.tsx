import { HistogramChart } from "./Charts";

export interface HexDiffPayload {
  total_bytes: number;
  mutated_bytes: number;
  diffs: {
    offset_hex: string;
    original_hex: string;
    current_hex: string;
    original_bin: string;
    current_bin: string;
    xor_mask: string;
    bits_flipped: number;
  }[];
  hex_dump: {
    offset_hex: string;
    cells: {
      offset: number;
      hex: string;
      differs: boolean;
      orig_hex: string | null;
      orig_bin: string | null;
      cur_bin: string | null;
    }[];
    ascii: string;
  }[];
  histogram: number[];
}

export function HexViewer({ data }: { data: HexDiffPayload }) {
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
      {data.mutated_bytes > 0 && (
        <div className="kv-block" style={{ borderColor: "var(--bad-line)", background: "var(--bad-bg)" }}>
          <div className="eyebrow" style={{ color: "var(--bad)" }}>
            Forensic Bit-Flip Detected ({data.mutated_bytes} mutated byte{data.mutated_bytes > 1 ? "s" : ""})
          </div>
          {data.diffs.slice(0, 4).map((d) => (
            <div key={d.offset_hex} className="mono" style={{ fontSize: "0.72rem", color: "var(--bad)" }}>
              Offset {d.offset_hex}: 0x{d.original_hex} ({d.original_bin}) → 0x{d.current_hex} ({d.current_bin}) · XOR {d.xor_mask} ({d.bits_flipped} bit)
            </div>
          ))}
        </div>
      )}

      <div className="kv-block" style={{ overflowX: "auto" }}>
        <div className="eyebrow" style={{ marginBottom: 4 }}>
          Ciphertext Hex Dump ({data.total_bytes} bytes total)
        </div>
        <div style={{ fontFamily: "var(--font-mono)", fontSize: "0.69rem", display: "flex", flexDirection: "column", gap: 2 }}>
          {data.hex_dump.map((row) => (
            <div key={row.offset_hex} style={{ display: "flex", gap: 10, whiteSpace: "nowrap" }}>
              <span className="muted">{row.offset_hex}</span>
              <span style={{ display: "flex", gap: 4 }}>
                {row.cells.map((cell) => (
                  <span
                    key={cell.offset}
                    title={cell.differs ? `Original: 0x${cell.orig_hex} (${cell.orig_bin})` : undefined}
                    style={{
                      padding: "0 2px",
                      borderRadius: 3,
                      background: cell.differs ? "#FEE2E2" : "transparent",
                      color: cell.differs ? "#B91C1C" : "inherit",
                      fontWeight: cell.differs ? 700 : 400,
                    }}
                  >
                    {cell.hex}
                  </span>
                ))}
              </span>
              <span className="muted">{row.ascii}</span>
            </div>
          ))}
        </div>
      </div>

      <div className="kv-block">
        <HistogramChart values={data.histogram} label="Ciphertext Byte Frequency (0x00–0xFF uniformity)" />
      </div>
    </div>
  );
}
