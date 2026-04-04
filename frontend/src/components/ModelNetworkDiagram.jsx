// frontend/src/components/ModelNetworkDiagram.jsx
/**
 * Lightweight SVG “neural stack” — four modalities feed an ensemble fusion node.
 */

const MODALITIES = [
  { id: "t", label: "DeBERTa", sub: "Text", x: 108, y: 36, color: "#06b6d4" },
  { id: "v", label: "CLIP", sub: "Vision", x: 108, y: 96, color: "#8b5cf6" },
  { id: "u", label: "URLTran", sub: "URL", x: 108, y: 156, color: "#f43f5e" },
  { id: "d", label: "DOM-GNN", sub: "HTML", x: 108, y: 216, color: "#14b8a6" },
];

export default function ModelNetworkDiagram() {
  const input = { x: 28, y: 126 };
  const fusion = { x: 292, y: 126 };

  return (
    <div
      className="model-network"
      role="img"
      aria-label="Neural diagram: email input connects to DeBERTa, CLIP, URLTran, and DOM-GNN, then to an ensemble fusion node."
    >
      <svg
        className="model-network__svg"
        viewBox="0 0 340 252"
        xmlns="http://www.w3.org/2000/svg"
      >
        <defs>
          <filter id="ngNodeGlow" x="-40%" y="-40%" width="180%" height="180%">
            <feGaussianBlur stdDeviation="2" result="b" />
            <feMerge>
              <feMergeNode in="b" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
          <linearGradient id="ngEdgeGrad" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stopColor="rgba(6, 182, 212, 0.15)" />
            <stop offset="50%" stopColor="rgba(139, 92, 246, 0.35)" />
            <stop offset="100%" stopColor="rgba(6, 182, 212, 0.15)" />
          </linearGradient>
        </defs>

        {/* Input → each modality */}
        {MODALITIES.map((m) => (
          <line
            key={`in-${m.id}`}
            x1={input.x + 22}
            y1={input.y}
            x2={m.x - 26}
            y2={m.y}
            stroke="url(#ngEdgeGrad)"
            strokeWidth="1.5"
            strokeLinecap="round"
            opacity="0.85"
          />
        ))}

        {/* Modality → fusion */}
        {MODALITIES.map((m) => (
          <line
            key={`out-${m.id}`}
            x1={m.x + 26}
            y1={m.y}
            x2={fusion.x - 28}
            y2={fusion.y}
            stroke="url(#ngEdgeGrad)"
            strokeWidth="1.5"
            strokeLinecap="round"
            opacity="0.85"
          />
        ))}

        {/* Input node */}
        <g filter="url(#ngNodeGlow)">
          <circle cx={input.x} cy={input.y} r="22" fill="rgba(15, 23, 42, 0.85)" stroke="rgba(148, 163, 184, 0.4)" strokeWidth="1.5" />
          <text x={input.x} y={input.y - 4} textAnchor="middle" fill="#e7e5e4" fontSize="10" fontWeight="700" fontFamily="JetBrains Mono, ui-monospace, monospace">IN</text>
          <text x={input.x} y={input.y + 10} textAnchor="middle" fill="#a8a29e" fontSize="7" fontFamily="inherit">Email</text>
        </g>

        {/* Modality nodes */}
        {MODALITIES.map((m) => (
          <g key={m.id} filter="url(#ngNodeGlow)">
            <circle cx={m.x} cy={m.y} r="26" fill="rgba(15, 23, 42, 0.75)" stroke={m.color} strokeWidth="1.75" opacity="0.98" />
            <circle cx={m.x} cy={m.y} r="26" fill="none" stroke={m.color} strokeWidth="0.5" opacity="0.35" />
            <text x={m.x} y={m.y - 5} textAnchor="middle" fill="#f5f5f4" fontSize="9" fontWeight="700">{m.label}</text>
            <text x={m.x} y={m.y + 8} textAnchor="middle" fill="#a8a29e" fontSize="7">{m.sub}</text>
          </g>
        ))}

        {/* Fusion */}
        <g filter="url(#ngNodeGlow)">
          <circle cx={fusion.x} cy={fusion.y} r="28" fill="rgba(139, 92, 246, 0.18)" stroke="#8b5cf6" strokeWidth="2" />
          <text x={fusion.x} y={fusion.y - 5} textAnchor="middle" fill="#e7e5e4" fontSize="10" fontWeight="800" fontFamily="JetBrains Mono, ui-monospace, monospace">FUSE</text>
          <text x={fusion.x} y={fusion.y + 10} textAnchor="middle" fill="#c4b5fd" fontSize="7">Ensemble</text>
        </g>
      </svg>
      <p className="model-network__caption">Multimodal features converge before the final phishing score.</p>
    </div>
  );
}
