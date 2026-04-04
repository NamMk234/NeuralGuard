# notebooks/05_dom_gnn_training.py
"""
NeuralGuard — DOM Graph Neural Network Training

Trains a 2-layer GCN on HTML DOM trees extracted from phishing and
legitimate email HTML bodies.

Requirements:
  pip install torch-geometric

Dataset:
  - HTML bodies from Nazario phishing corpus
  - HTML bodies from Enron legitimate corpus
  - SpamAssassin HTML emails

Graph construction:
  - Nodes = HTML elements (up to 200 per email)
  - Edges = parent → child relationships
  - Node features = 16-dimensional vector (see dom_model.py)
"""

import sys, os
sys.path.insert(0, os.path.abspath(".."))

import torch
import torch.nn.functional as F
import pandas as pd
import numpy as np
from torch.utils.data import DataLoader
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, f1_score, roc_auc_score
import mlflow
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

# ── Check torch_geometric is available ───────────────────────────────────────
try:
    from torch_geometric.data import Data, Batch
    from torch_geometric.loader import DataLoader as GeoDataLoader
    from backend.models.dom_model import DOMGraphModel, html_to_graph, NODE_FEAT_DIM
    GNN_AVAILABLE = True
except ImportError:
    logger.error("torch_geometric not installed. Run: pip install torch-geometric")
    sys.exit(1)


# ─────────────────────────────────────────────────────────────────────────────
# 1. BUILD DATASET
# ─────────────────────────────────────────────────────────────────────────────
print("=" * 60)
print("1. Building DOM graph dataset")
print("=" * 60)

# Load HTML bodies
phish_df = pd.read_csv("../data/raw/nazario_phishing.csv")
legit_df  = pd.read_csv("../data/raw/enron_legitimate.csv")

# Filter to emails that have HTML bodies
phish_html = phish_df[phish_df.get("html_body", phish_df.get("body", "")).str.contains("<html|<body|<div", case=False, na=False)]
legit_html  = legit_df[legit_df.get("html_body", legit_df.get("body", "")).str.contains("<html|<body|<div", case=False, na=False)]

print(f"Phishing emails with HTML: {len(phish_html)}")
print(f"Legitimate emails with HTML: {len(legit_html)}")

# Balance dataset
n = min(len(phish_html), len(legit_html), 5000)
phish_sample = phish_html.sample(n=n, random_state=42)
legit_sample  = legit_html.sample(n=n, random_state=42)


def build_graph_dataset(df, label: int, html_col: str = "html_body"):
    """Convert HTML emails to PyG Data objects."""
    graphs = []
    html_col = html_col if html_col in df.columns else "body"

    for _, row in df.iterrows():
        html = str(row.get(html_col, ""))
        if not html:
            continue
        try:
            x, edge_index = html_to_graph(html, max_nodes=200)
            graph = Data(x=x, edge_index=edge_index, y=torch.tensor([label]))
            graphs.append(graph)
        except Exception as e:
            continue   # skip malformed HTML

    return graphs


print("\nBuilding phishing graph dataset...")
phish_graphs = build_graph_dataset(phish_sample, label=1)
print(f"  Phishing graphs built: {len(phish_graphs)}")

print("Building legitimate graph dataset...")
legit_graphs  = build_graph_dataset(legit_sample,  label=0)
print(f"  Legitimate graphs built: {len(legit_graphs)}")

all_graphs = phish_graphs + legit_graphs
print(f"  Total graphs: {len(all_graphs)}")

# ── Train/val/test split ──────────────────────────────────────────────────────
labels = [g.y.item() for g in all_graphs]
train_idx, temp_idx = train_test_split(range(len(all_graphs)), test_size=0.4, stratify=labels, random_state=42)
val_idx, test_idx   = train_test_split(temp_idx, test_size=0.5,
                                        stratify=[labels[i] for i in temp_idx], random_state=42)

train_graphs = [all_graphs[i] for i in train_idx]
val_graphs   = [all_graphs[i] for i in val_idx]
test_graphs  = [all_graphs[i] for i in test_idx]

print(f"\nSplit — Train: {len(train_graphs)} | Val: {len(val_graphs)} | Test: {len(test_graphs)}")


# ─────────────────────────────────────────────────────────────────────────────
# 2. TRAIN DOM-GNN
# ─────────────────────────────────────────────────────────────────────────────
print("\n" + "=" * 60)
print("2. Training DOM-GNN")
print("=" * 60)

device = "cuda" if torch.cuda.is_available() else "cpu"
print(f"Device: {device}")

model     = DOMGraphModel(in_channels=NODE_FEAT_DIM, hidden=64).to(device)
optimizer = torch.optim.AdamW(model.parameters(), lr=5e-4, weight_decay=1e-4)
scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=50)

train_loader = GeoDataLoader(train_graphs, batch_size=32, shuffle=True)
val_loader   = GeoDataLoader(val_graphs,   batch_size=64, shuffle=False)
test_loader  = GeoDataLoader(test_graphs,  batch_size=64, shuffle=False)


def evaluate(loader):
    model.eval()
    all_probs, all_labels = [], []
    with torch.no_grad():
        for batch in loader:
            batch = batch.to(device)
            logits = model(batch.x, batch.edge_index, batch.batch)
            probs  = F.softmax(logits, dim=-1)[:, 1]
            all_probs.extend(probs.cpu().tolist())
            all_labels.extend(batch.y.cpu().tolist())
    return all_probs, all_labels


mlflow.set_experiment("neuralguard-dom-gnn")
with mlflow.start_run(run_name="dom-gcn-v1"):
    mlflow.log_params({
        "model":      "DOMGraphModel",
        "hidden":     64,
        "n_layers":   3,
        "lr":         5e-4,
        "batch_size": 32,
        "epochs":     50,
        "device":     device,
    })

    best_f1 = 0.0
    for epoch in range(50):
        model.train()
        total_loss = 0.0

        for batch in train_loader:
            batch = batch.to(device)
            optimizer.zero_grad()
            logits = model(batch.x, batch.edge_index, batch.batch)
            loss   = F.cross_entropy(logits, batch.y)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            total_loss += loss.item()

        scheduler.step()

        # Validate every 5 epochs
        if (epoch + 1) % 5 == 0:
            val_probs, val_labels = evaluate(val_loader)
            val_preds = [1 if p >= 0.5 else 0 for p in val_probs]
            val_f1    = f1_score(val_labels, val_preds)
            val_auc   = roc_auc_score(val_labels, val_probs)
            avg_loss  = total_loss / len(train_loader)

            print(f"Epoch {epoch+1:02d}/50 | Loss: {avg_loss:.4f} | Val F1: {val_f1:.4f} | AUC: {val_auc:.4f}")
            mlflow.log_metrics({"loss": avg_loss, "val_f1": val_f1, "val_auc": val_auc}, step=epoch)

            if val_f1 > best_f1:
                best_f1 = val_f1
                torch.save(model.state_dict(), "../weights/dom_gnn_v1.pt")
                print(f"  ✅ Saved (F1={val_f1:.4f})")


# ─────────────────────────────────────────────────────────────────────────────
# 3. FINAL EVALUATION ON TEST SET
# ─────────────────────────────────────────────────────────────────────────────
print("\n" + "=" * 60)
print("3. Test Set Evaluation")
print("=" * 60)

# Load best checkpoint
model.load_state_dict(torch.load("../weights/dom_gnn_v1.pt", map_location=device))
test_probs, test_labels = evaluate(test_loader)
test_preds = [1 if p >= 0.5 else 0 for p in test_probs]

print(classification_report(test_labels, test_preds, target_names=["Legitimate","Phishing"]))
print(f"AUC-ROC: {roc_auc_score(test_labels, test_probs):.4f}")
print(f"\n✅  DOM-GNN training complete. Best F1: {best_f1:.4f}")
print("    Model saved: ../weights/dom_gnn_v1.pt")
print("\nNote: DOM-GNN is the weakest modality (limited by HTML availability).")
print("It contributes 15% weight in the ensemble — mainly boosts detection of")
print("fake login forms with suspicious field structures.")
