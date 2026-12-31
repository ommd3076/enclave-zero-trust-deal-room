import { useEffect, useState } from "react";
import { CheckCircle2, ShieldAlert } from "lucide-react";
import { api } from "../api";
import { HistogramChart } from "../components/Charts";

interface SignedState {
  message: string;
  public_key_y: string;
  signature: { r: string; s: string; p: string; g: string; h: string };
  check: { valid: boolean; lhs_hex: string; rhs_hex: string; reason: string };
}

interface PrngReport {
  sample_bytes: number;
  csprng: { entropy: number; unique_bytes: number; histogram: number[] };
  rsa_prng: { entropy: number; unique_bytes: number; histogram: number[] };
}

export function CryptoLabView() {
  const [message, setMessage] = useState("Approved: Series A Term Sheet — Cap $42,000,000");
  const [signed, setSigned] = useState<SignedState | null>(null);
  const [verifyMsg, setVerifyMsg] = useState("");
  const [verifyOut, setVerifyOut] = useState<{ valid: boolean; lhs_hex: string; rhs_hex: string; reason: string } | null>(null);
  const [prng, setPrng] = useState<PrngReport | null>(null);

  useEffect(() => {
    api<PrngReport>("/api/lab/prng-compare").then(setPrng);
  }, []);

  async function signMessage() {
    const res = await api<SignedState>("/api/lab/elgamal-sign", {
      method: "POST",
      body: JSON.stringify({ message }),
    });
    setSigned(res);
    setVerifyMsg(message);
    setVerifyOut(res.check);
  }

  async function reverify(candidate: string) {
    setVerifyMsg(candidate);
    if (!signed) return;
    const out = await api<{ valid: boolean; lhs_hex: string; rhs_hex: string; reason: string }>("/api/lab/elgamal-verify", {
      method: "POST",
      body: JSON.stringify({ message: candidate, signature: signed.signature }),
    });
    setVerifyOut(out);
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <section className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        <div className="card-head" style={{ marginBottom: 0 }}>
          <div>
            <h2>Interactive ElGamal Proof Explorer (M3 SLT)</h2>
            <p className="muted" style={{ fontSize: "0.8rem" }}>
              Sign any message and edit a single character below to watch{" "}
              <code className="mono">g^H(m) ≡ y^r · r^s (mod p)</code> fail live.
            </p>
          </div>
          <button type="button" className="btn btn-dark btn-sm" onClick={signMessage}>
            Sign with ElGamal-256
          </button>
        </div>

        <div className="field">
          <label htmlFor="eg-msg">Message to sign</label>
          <input id="eg-msg" className="input mono" value={message} onChange={(e) => setMessage(e.target.value)} />
        </div>

        {signed && (
          <div className="grid-2">
            <div className="kv-block">
              <div className="eyebrow">Signature Tuple (r, s, p, g)</div>
              <div className="mono" style={{ fontSize: "0.7rem", wordBreak: "break-all" }}>g = {signed.signature.g}</div>
              <div className="mono" style={{ fontSize: "0.7rem", wordBreak: "break-all" }}>r = {signed.signature.r.slice(0, 44)}…</div>
              <div className="mono" style={{ fontSize: "0.7rem", wordBreak: "break-all" }}>s = {signed.signature.s.slice(0, 44)}…</div>
              <div className="mono muted" style={{ fontSize: "0.7rem", wordBreak: "break-all" }}>p = {signed.signature.p.slice(0, 44)}…</div>
            </div>

            <div className="kv-block" style={{ gap: 8 }}>
              <label htmlFor="eg-verify" className="eyebrow">Tamper Test Input</label>
              <input id="eg-verify" className="input mono" value={verifyMsg} onChange={(e) => reverify(e.target.value)} />
              {verifyOut && (
                <div style={{ display: "flex", flexDirection: "column", gap: 4, color: verifyOut.valid ? "var(--ok)" : "var(--bad)" }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 6, fontWeight: 600, fontSize: "0.82rem" }}>
                    {verifyOut.valid ? <CheckCircle2 size={15} /> : <ShieldAlert size={15} />}
                    {verifyOut.valid ? "VALID PROOF (Non-Repudiation Confirmed)" : "FORGERY REJECTED (valid == False)"}
                  </div>
                  <div className="mono" style={{ fontSize: "0.69rem", wordBreak: "break-all" }}>LHS: {verifyOut.lhs_hex.slice(0, 38)}…</div>
                  <div className="mono" style={{ fontSize: "0.69rem", wordBreak: "break-all" }}>RHS: {verifyOut.rhs_hex.slice(0, 38)}…</div>
                </div>
              )}
            </div>
          </div>
        )}
      </section>

      <section className="card">
        <div className="card-head">
          <div>
            <h3>CSPRNG vs Textbook RSA-PRNG Entropy Lab (M2 SLT)</h3>
            <p className="muted" style={{ fontSize: "0.78rem" }}>
              2,048-byte sample comparing OS CSPRNG uniformity against <code className="mono">X_(i+1) = X_i^e mod n</code>
            </p>
          </div>
        </div>
        {prng && (
          <div className="grid-2">
            <div className="kv-block">
              <div className="kv-row"><strong>OS CSPRNG</strong><span className="pill ok">{prng.csprng.entropy} b/B · {prng.csprng.unique_bytes}/256 unique</span></div>
              <HistogramChart values={prng.csprng.histogram} label="OS CSPRNG (16 buckets)" fill="#111315" />
            </div>
            <div className="kv-block">
              <div className="kv-row"><strong>Textbook RSA-PRNG</strong><span className="pill warn">{prng.rsa_prng.entropy} b/B · {prng.rsa_prng.unique_bytes}/256 unique</span></div>
              <HistogramChart values={prng.rsa_prng.histogram} label="RSA-PRNG (16 buckets)" fill="#B45309" />
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
