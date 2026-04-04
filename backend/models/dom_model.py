# backend/models/dom_model.py
"""
DOM-GNN — Graph Neural Network for HTML DOM Structure Analysis.

Converts the HTML DOM tree into a graph:
  - Nodes = HTML elements (div, form, input, a, img, ...)
  - Edges = parent → child relationships
  - Node features = element type, attributes, text content

Phishing pages have characteristic DOM patterns:
  - Login forms with non-standard action URLs
  - Hidden input fields harvesting credentials
  - Minimal nav/footer (fake landing pages)
  - Inline CSS hiding elements
  - Iframe-heavy structure for page spoofing

Uses PyTorch Geometric (torch_geometric) for GNN layers.
Install: pip install torch-geometric
"""

import torch
import torch.nn as nn
import torch.nn.functional as F
from bs4 import BeautifulSoup, Tag
from dataclasses import dataclass
from typing import Optional
import re
import logging

logger = logging.getLogger(__name__)

# Element type vocabulary
ELEMENT_VOCAB = {
    "a": 1, "form": 2, "input": 3, "button": 4, "img": 5,
    "iframe": 6, "script": 7, "div": 8, "span": 9, "p": 10,
    "table": 11, "td": 12, "tr": 13, "head": 14, "body": 15,
    "meta": 16, "link": 17, "style": 18, "h1": 19, "h2": 20,
    "h3": 21, "ul": 22, "li": 23, "select": 24, "textarea": 25,
}
VOCAB_SIZE   = len(ELEMENT_VOCAB) + 1
NODE_FEAT_DIM = 16   # per-node feature vector size


@dataclass
class DOMResult:
    score: float
    confidence: float
    latency_ms: float
    suspicious_elements: list[str]


def extract_node_features(element: Tag) -> list[float]:
    """
    16-dimensional feature vector for a single HTML element.
    All values normalised to [0, 1].
    """
    tag = element.name.lower() if element.name else "unknown"
    attrs = element.attrs if hasattr(element, "attrs") else {}

    has_action      = "action" in attrs
    action_is_ext   = bool(re.search(r"https?://", str(attrs.get("action", ""))))
    has_type_pass   = str(attrs.get("type", "")).lower() == "password"
    has_type_hidden = str(attrs.get("type", "")).lower() == "hidden"
    is_hidden_css   = "display:none" in str(attrs.get("style", "")).replace(" ", "").lower()
    has_src         = "src" in attrs
    src_is_ext      = bool(re.search(r"https?://", str(attrs.get("src", ""))))
    has_href        = "href" in attrs
    href_is_ext     = bool(re.search(r"https?://", str(attrs.get("href", ""))))
    text_len        = min(len(element.get_text(strip=True)), 500) / 500
    n_children      = min(len(list(element.children)), 50) / 50
    n_attrs         = min(len(attrs), 20) / 20

    return [
        ELEMENT_VOCAB.get(tag, 0) / VOCAB_SIZE,   # element type (normalised)
        float(has_action),
        float(action_is_ext),
        float(has_type_pass),
        float(has_type_hidden),
        float(is_hidden_css),
        float(has_src),
        float(src_is_ext),
        float(has_href),
        float(href_is_ext),
        text_len,
        n_children,
        n_attrs,
        float("paypal" in str(element).lower()),
        float("microsoft" in str(element).lower()),
        float("verify" in str(element).lower() or "login" in str(element).lower()),
    ]


def html_to_graph(html: str, max_nodes: int = 200):
    """
    Parse HTML string into (node_features, edge_index) tensors
    suitable for PyTorch Geometric.

    Returns:
        x          : FloatTensor [N, NODE_FEAT_DIM]
        edge_index : LongTensor  [2, E]  (parent→child edges)
    """
    soup = BeautifulSoup(html, "lxml")
    nodes, edges = [], []
    node_map = {}   # element → node index

    def traverse(element, parent_idx=None):
        if not isinstance(element, Tag):
            return
        if len(nodes) >= max_nodes:
            return

        idx = len(nodes)
        node_map[id(element)] = idx
        nodes.append(extract_node_features(element))

        if parent_idx is not None:
            edges.append([parent_idx, idx])

        for child in element.children:
            traverse(child, idx)

    body = soup.find("body") or soup
    traverse(body)

    if not nodes:
        return torch.zeros(1, NODE_FEAT_DIM), torch.zeros(2, 0, dtype=torch.long)

    x          = torch.tensor(nodes, dtype=torch.float)
    edge_index = torch.tensor(edges, dtype=torch.long).t().contiguous() if edges else torch.zeros(2, 0, dtype=torch.long)
    return x, edge_index


# ── GNN Model ─────────────────────────────────────────────────────────────────

try:
    from torch_geometric.nn import GCNConv, global_mean_pool, global_max_pool

    class DOMGraphModel(nn.Module):
        """
        2-layer Graph Convolutional Network on the HTML DOM tree.
        Global mean + max pooling → MLP classifier.
        """

        def __init__(self, in_channels: int = NODE_FEAT_DIM, hidden: int = 64, out_classes: int = 2):
            super().__init__()
            self.conv1 = GCNConv(in_channels, hidden)
            self.conv2 = GCNConv(hidden, hidden)
            self.conv3 = GCNConv(hidden, hidden // 2)
            self.classifier = nn.Sequential(
                nn.Linear(hidden, 32),
                nn.ReLU(),
                nn.Dropout(0.3),
                nn.Linear(32, out_classes),
            )

        def forward(self, x, edge_index, batch=None):
            # 3 GCN layers with ReLU + dropout
            x = F.relu(self.conv1(x, edge_index))
            x = F.dropout(x, p=0.3, training=self.training)
            x = F.relu(self.conv2(x, edge_index))
            x = F.dropout(x, p=0.3, training=self.training)
            x = F.relu(self.conv3(x, edge_index))

            # Global pooling (mean + max concatenated)
            if batch is None:
                batch = torch.zeros(x.size(0), dtype=torch.long, device=x.device)
            pooled = torch.cat([
                global_mean_pool(x, batch),
                global_max_pool(x, batch),
            ], dim=-1)

            return self.classifier(pooled)

    GNN_AVAILABLE = True

except ImportError:
    GNN_AVAILABLE = False
    logger.warning("torch_geometric not installed — DOM-GNN will use heuristic fallback.")
    logger.warning("Install: pip install torch-geometric")


# ── Analyzer Wrapper ──────────────────────────────────────────────────────────

class DOMAnalyzer:
    """
    Wraps DOMGraphModel (or heuristic fallback) for pipeline use.
    """

    SUSPICIOUS_PATTERNS = [
        (r"<form[^>]+action=['\"]https?://(?!legitimate)", "External form action"),
        (r"<input[^>]+type=['\"]hidden", "Hidden input field"),
        (r"display\s*:\s*none", "CSS-hidden element"),
        (r"<iframe", "Iframe embedding"),
        (r"password.*verify|verify.*password", "Password verification pattern"),
    ]

    def __init__(self, model_path: str = None, device: str = None):
        self.device = device or ("cuda" if torch.cuda.is_available() else "cpu")
        self.model  = None

        if GNN_AVAILABLE:
            self.model = DOMGraphModel()
            if model_path:
                self.model.load_state_dict(torch.load(model_path, map_location=self.device))
            self.model.to(self.device)
            self.model.eval()
            logger.info(f"DOMGraphModel loaded on {self.device}")
        else:
            logger.info("DOMAnalyzer running in heuristic mode (no torch_geometric).")

    def predict_html(self, html: str) -> DOMResult:
        import time
        start = time.perf_counter()
        suspicious = self._heuristic_flags(html)
        heuristic_score = min(len(suspicious) * 0.15, 0.9)

        if self.model is not None and GNN_AVAILABLE:
            x, edge_index = html_to_graph(html)
            x = x.to(self.device)
            edge_index = edge_index.to(self.device)
            with torch.no_grad():
                logits = self.model(x, edge_index)
                probs  = F.softmax(logits, dim=-1)
                neural_score = probs[0][1].item()
            final_score = 0.6 * neural_score + 0.4 * heuristic_score
        else:
            final_score = heuristic_score

        latency_ms = (time.perf_counter() - start) * 1000
        return DOMResult(
            score=round(final_score, 4),
            confidence=0.75 if self.model else 0.5,
            latency_ms=round(latency_ms, 2),
            suspicious_elements=suspicious,
        )

    def _heuristic_flags(self, html: str) -> list[str]:
        flags = []
        for pattern, label in self.SUSPICIOUS_PATTERNS:
            if re.search(pattern, html, re.IGNORECASE):
                flags.append(label)
        return flags

    async def predict_async(self, dom_features: dict) -> DOMResult:
        import asyncio
        html = dom_features.get("html_body", "")
        if not html:
            return DOMResult(score=0.0, confidence=0.0, latency_ms=0.0, suspicious_elements=[])
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(None, self.predict_html, html)
