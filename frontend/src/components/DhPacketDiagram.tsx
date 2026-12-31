import type { DhResult } from "../types";

export function DhPacketDiagram({ result, mitm }: { result: DhResult | null; mitm: boolean }) {
  const blocked = result?.status === "MITM_BLOCKED";
  const compromised = result?.status === "COMPROMISED";
  const strokeMain = blocked ? "#047857" : compromised ? "#B91C1C" : "#111315";

  return (
    <svg viewBox="0 0 640 120" width="100%" height={120} role="img" aria-label="Diffie-Hellman packet exchange sequence diagram">
      <line x1="72" y1="36" x2="568" y2="36" stroke="#E5E7EB" strokeWidth="2" />
      <line x1="72" y1="84" x2="568" y2="84" stroke="#E5E7EB" strokeWidth="2" />

      <circle cx="52" cy="60" r="24" fill="#111315" />
      <text x="52" y="64" textAnchor="middle" fill="#FFFFFF" fontSize="10" fontWeight="700">ALICE</text>

      <rect x="274" y="34" width="92" height="52" rx="10" fill={mitm ? "#FEF2F2" : "#F1F2F5"} stroke={mitm ? "#FCA5A5" : "#D1D5DB"} />
      <text x="320" y="57" textAnchor="middle" fontSize="10" fontWeight="700" fill={mitm ? "#B91C1C" : "#4B5563"}>MALLORY</text>
      <text x="320" y="71" textAnchor="middle" fontSize="8" fill={mitm ? "#B91C1C" : "#76808F"}>
        {blocked ? "BLOCKED" : compromised ? "FORGED M1/M2" : mitm ? "ACTIVE RELAY" : "BYPASSED"}
      </text>

      <circle cx="588" cy="60" r="24" fill="#111315" />
      <text x="588" y="64" textAnchor="middle" fill="#FFFFFF" fontSize="10" fontWeight="700">BOB</text>

      <line x1="80" y1="36" x2="270" y2="36" stroke={strokeMain} strokeWidth="2" />
      <line x1="370" y1="36" x2="558" y2="36" stroke={strokeMain} strokeWidth="2" strokeDasharray={blocked ? "4 4" : undefined} />
      <text x="175" y="26" textAnchor="middle" fontSize="9" fill="#4B5563">g^a mod p + ElGamal_Sign(A)</text>
      <text x="464" y="26" textAnchor="middle" fontSize="9" fill={blocked ? "#047857" : compromised ? "#B91C1C" : "#4B5563"}>
        {blocked ? "Sig Check Failed" : compromised ? "Injected M1" : "X.509 Verified"}
      </text>

      <line x1="558" y1="84" x2="370" y2="84" stroke={strokeMain} strokeWidth="2" />
      <line x1="270" y1="84" x2="80" y2="84" stroke={strokeMain} strokeWidth="2" strokeDasharray={blocked ? "4 4" : undefined} />
      <text x="464" y="102" textAnchor="middle" fontSize="9" fill="#4B5563">g^b mod p + ElGamal_Sign(B)</text>
      <text x="175" y="102" textAnchor="middle" fontSize="9" fill={blocked ? "#047857" : compromised ? "#B91C1C" : "#4B5563"}>
        {blocked ? "Connection Aborted" : compromised ? "Injected M2" : "HKDF-SHA256 Ready"}
      </text>
    </svg>
  );
}
