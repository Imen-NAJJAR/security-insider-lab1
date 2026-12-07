"""
Lab 3 - Task 3: compare all models (accuracy, precision, recall, F1, AUC) and draw ROC curves

Needs, in the current folder:
    lab3_task1_scores.csv   (from lab3_task1.py: GNB, Gradient Boosting, AdaBoost, KNN, SVM)
    lab3_task2_scores.csv   (from lab3_task2.py: MLP, LSTM, CNN)
and the dataset CSV, because the two Lab 2 models (decision tree, logistic regression)
are retrained here on exactly the same split to get their scores.

Usage:
    python3 lab3_task3.py Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv | tee lab3_task3_output.txt

Outputs:
    lab3_task3_comparison.csv   - comparison table of all 10 models
    lab3_task3_table.tex        - the same table as a LaTeX table for the report
    lab3_task3_roc.png          - ROC curves, classic view (linear axes)
    lab3_task3_roc_zoom.png     - ROC curves, zoom on low false-positive rates (log axis)
"""
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.feature_selection import SelectKBest, f_classif
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                             precision_score, recall_score, roc_auc_score, roc_curve)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import MinMaxScaler
from sklearn.tree import DecisionTreeClassifier

CSV_PATH = sys.argv[1] if len(sys.argv) > 1 else "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
K = 20

# ------------------------------------------------------------------ 1. Retrain the two Lab 2 models (same split)
print(f"Loading {CSV_PATH} ...")
df = pd.read_csv(CSV_PATH, low_memory=False, encoding="latin-1")
df.columns = df.columns.str.strip()
df["Label"] = df["Label"].astype(str).str.strip()
df = df.drop(columns=[c for c in df.columns if c.endswith(".1")])
id_cols = ["Flow ID", "Source IP", "Src IP", "Source Port", "Src Port",
           "Destination IP", "Dst IP", "Timestamp"]
df = df.drop(columns=[c for c in id_cols if c in df.columns])
y = (df["Label"] != "BENIGN").astype(int)
X = df.drop(columns=["Label"]).apply(pd.to_numeric, errors="coerce")
X = X.replace([np.inf, -np.inf], np.nan)
keep = X.notna().all(axis=1)
X, y = X[keep], y[keep]
X = X.drop(columns=X.columns[X.nunique() <= 1])
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.3, random_state=42, stratify=y)
selector = SelectKBest(f_classif, k=K).fit(MinMaxScaler().fit_transform(X_train), y_train)
best = X.columns[selector.get_support()].tolist()
scaler = MinMaxScaler().fit(X_train[best])
Xtr, Xte = scaler.transform(X_train[best]), scaler.transform(X_test[best])

lab2 = pd.DataFrame({"y_true": y_test.values})
print("Retraining decision tree and logistic regression (Lab 2 models) ...")
lab2["Decision Tree"] = DecisionTreeClassifier(random_state=42).fit(Xtr, y_train).predict_proba(Xte)[:, 1]
lab2["Logistic Regression"] = LogisticRegression(max_iter=1000).fit(Xtr, y_train).predict_proba(Xte)[:, 1]

# ------------------------------------------------------------------ 2. Put all scores together
t1 = pd.read_csv("lab3_task1_scores.csv")
t2 = pd.read_csv("lab3_task2_scores.csv")
for name, part in [("lab3_task1_scores.csv", t1), ("lab3_task2_scores.csv", t2)]:
    if len(part) != len(lab2) or not (part["y_true"].values == lab2["y_true"].values).all():
        raise SystemExit(f"{name} does not match this test set. Run all scripts on the same dataset file.")
scores = pd.concat([lab2, t1.drop(columns="y_true"), t2.drop(columns="y_true")], axis=1)
y_true = scores["y_true"].values
models = [c for c in scores.columns if c != "y_true"]

family = {"Decision Tree": "Classic ML", "Logistic Regression": "Classic ML",
          "MLP": "Neural network", "LSTM": "Neural network", "CNN": "Neural network"}

# ------------------------------------------------------------------ 3. Comparison table
rows = []
for m in models:
    s = scores[m].values
    threshold = 0.0 if m.startswith("SVM") else 0.5   # SVM gives a distance to the boundary, not a probability
    pred = (s > threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, pred).ravel()
    rows.append({
        "Model": m,
        "Family": family.get(m, "Classic ML"),
        "Accuracy": accuracy_score(y_true, pred),
        "Precision": precision_score(y_true, pred, zero_division=0),
        "Recall": recall_score(y_true, pred, zero_division=0),
        "F1": f1_score(y_true, pred, zero_division=0),
        "AUC": roc_auc_score(y_true, s),
        "False alarms (FP)": fp,
        "Missed attacks (FN)": fn,
    })
table = pd.DataFrame(rows).sort_values(["F1", "AUC"], ascending=False).reset_index(drop=True)
table.index += 1

pd.set_option("display.width", 220)
metric = lambda v: f"{v:.4f}"
print("\nCOMPARISON OF ALL MODELS (sorted by F1, then AUC)")
print(table.to_string(formatters={c: metric for c in ["Accuracy", "Precision", "Recall", "F1", "AUC"]}))
table.to_csv("lab3_task3_comparison.csv", index_label="Rank")

with open("lab3_task3_table.tex", "w") as f:
    f.write("\\begin{table}[htbp]\n  \\centering\n  \\small\n")
    f.write("  \\begin{tabular}{rlccccccc}\n    \\toprule\n")
    f.write("    \\# & Model & Accuracy & Precision & Recall & F1 & AUC & FP & FN \\\\\n    \\midrule\n")
    for i, r in table.iterrows():
        f.write(f"    {i} & {r['Model']} & {r['Accuracy']:.4f} & {r['Precision']:.4f} & {r['Recall']:.4f} & "
                f"{r['F1']:.4f} & {r['AUC']:.4f} & {r['False alarms (FP)']:,} & {r['Missed attacks (FN)']:,} \\\\\n"
                .replace(",", "{,}"))
    f.write("    \\bottomrule\n  \\end{tabular}\n")
    n_flows = f"{len(y_true):,}".replace(",", "{,}")
    f.write(f"  \\caption{{Comparison of all models on the test set ({n_flows} flows), sorted by F1.}}\n")
    f.write("  \\label{tab:all-models}\n\\end{table}\n")
print("\nSaved lab3_task3_comparison.csv and lab3_task3_table.tex")

# ------------------------------------------------------------------ 4. ROC curves
# Two panels so that no panel has more than 7 colours:
#   left  = the 7 classic machine-learning models
#   right = the 3 neural networks, with the best classic model as a grey dashed reference
PALETTE = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4", "#008300", "#6250d6"]
INK, QUIET, GRID = "#0b0b0b", "#52514e", "#e4e3df"
classic = [m for m in table["Model"] if family.get(m, "Classic ML") == "Classic ML"]
neural = [m for m in table["Model"] if family.get(m) == "Neural network"]
best_classic = classic[0]
auc = dict(zip(table["Model"], table["AUC"]))
curves = {m: roc_curve(y_true, scores[m].values)[:2] for m in models}

plt.rcParams.update({"font.size": 10, "axes.edgecolor": QUIET, "axes.labelcolor": INK,
                     "xtick.color": QUIET, "ytick.color": QUIET, "text.color": INK})


def draw(zoom, filename):
    fig, axes = plt.subplots(1, 2, figsize=(12, 5.2), sharey=True)
    panels = [("Classic machine learning", classic, None),
              ("Neural networks", neural, best_classic)]
    for ax, (title, names, ref) in zip(axes, panels):
        if ref:
            fpr, tpr = curves[ref]
            ax.plot(fpr, tpr, color=QUIET, lw=1.5, ls="--", label=f"{ref} (reference) · AUC {auc[ref]:.4f}")
        for color, m in zip(PALETTE, names):
            fpr, tpr = curves[m]
            ax.plot(fpr, tpr, color=color, lw=2, label=f"{m} · AUC {auc[m]:.4f}")
        if zoom:
            ax.set_xscale("log")
            ax.set_xlim(1e-5, 1)
            ax.set_ylim(0.9, 1.002)
            ax.set_xlabel("False positive rate (log scale)")
        else:
            ax.plot([0, 1], [0, 1], color=GRID, lw=1.2, ls=":", label="Random guess · AUC 0.5")
            ax.set_xlim(0, 1)
            ax.set_ylim(0, 1.01)
            ax.set_xlabel("False positive rate")
        ax.set_title(title, loc="left", fontsize=12, fontweight="bold")
        ax.grid(color=GRID, lw=0.8)
        ax.legend(loc="lower right", fontsize=8.5, frameon=False)
        for side in ("top", "right"):
            ax.spines[side].set_visible(False)
    axes[0].set_ylabel("True positive rate (recall)")
    fig.suptitle(f"ROC curves on the test set ({len(y_true):,} flows)" + (" - zoom on low false-alarm rates" if zoom else ""),
                 x=0.01, ha="left", fontsize=13)
    fig.tight_layout()
    fig.savefig(filename, dpi=160)
    plt.close(fig)
    print(f"Saved {filename}")


draw(False, "lab3_task3_roc.png")
draw(True, "lab3_task3_roc_zoom.png")
