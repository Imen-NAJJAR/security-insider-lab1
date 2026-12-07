"""
Lab 3 - Task 1: apply 5 different machine-learning classifiers
(Gaussian Naive Bayes, Gradient Boosting, AdaBoost, K-Nearest Neighbours, SVM)

Same data and same preparation as Lab 2 (train_ddos.py), so the results can be
compared directly with the decision tree and logistic regression of Lab 2:
  - CIC-IDS2017 Friday afternoon DDoS file
  - Infinity/NaN rows removed, duplicate + constant columns removed
  - stratified 70/30 split with random_state=42  (same test set as Lab 2)
  - min-max scaling fitted on the training data only
  - SelectKBest (ANOVA F-test) -> 20 best features

Usage:
    python3 lab3_task1.py Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv | tee lab3_task1_output.txt

Outputs:
    lab3_task1_results.csv  - comparison table (accuracy, precision, recall, F1, times)
    lab3_task1_scores.csv   - true label + score of every model on the test set (for ROC curves, Task 3)
"""
import sys
import time

import numpy as np
import pandas as pd
from sklearn.ensemble import AdaBoostClassifier, GradientBoostingClassifier
from sklearn.feature_selection import SelectKBest, f_classif
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                             precision_score, recall_score)
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import GaussianNB
from sklearn.neighbors import KNeighborsClassifier
from sklearn.preprocessing import MinMaxScaler
from sklearn.svm import SVC

CSV_PATH = sys.argv[1] if len(sys.argv) > 1 else "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
K = 20                 # number of features, same as Lab 2
SVM_TRAIN_ROWS = 20000  # SVM (RBF kernel) is too slow on 158,000 rows -> train it on a sample

# ------------------------------------------------------------------ 1. Data preparation (same as Lab 2)
print(f"Loading {CSV_PATH} ...")
df = pd.read_csv(CSV_PATH, low_memory=False, encoding="latin-1")
df.columns = df.columns.str.strip()
df["Label"] = df["Label"].astype(str).str.strip()
df = df.drop(columns=[c for c in df.columns if c.endswith(".1")])
id_cols = ["Flow ID", "Source IP", "Src IP", "Source Port", "Src Port",
           "Destination IP", "Dst IP", "Timestamp"]
df = df.drop(columns=[c for c in id_cols if c in df.columns])

y = (df["Label"] != "BENIGN").astype(int)            # 0 = BENIGN, 1 = DDoS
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
Xtr = scaler.transform(X_train[best])
Xte = scaler.transform(X_test[best])
print(f"Training flows: {len(Xtr)}   Test flows: {len(Xte)}   Features: {len(best)}")

# Stratified sample for the SVM only
if len(Xtr) > SVM_TRAIN_ROWS:
    Xtr_svm, _, ytr_svm, _ = train_test_split(
        Xtr, y_train, train_size=SVM_TRAIN_ROWS, random_state=42, stratify=y_train)
else:
    Xtr_svm, ytr_svm = Xtr, y_train

# ------------------------------------------------------------------ 2. The five classifiers
models = {
    "Gaussian Naive Bayes": GaussianNB(),
    "Gradient Boosting":    GradientBoostingClassifier(n_estimators=100, random_state=42),
    "AdaBoost":             AdaBoostClassifier(n_estimators=100, random_state=42),
    "K-Nearest Neighbours": KNeighborsClassifier(n_neighbors=5, n_jobs=-1),
    "SVM (RBF kernel)":     SVC(kernel="rbf", C=1.0, gamma="scale", random_state=42),
}

results = []
scores = pd.DataFrame({"y_true": y_test.values})

for name, model in models.items():
    print("\n" + "=" * 60)
    print(name.upper())
    Xfit, yfit = (Xtr_svm, ytr_svm) if name.startswith("SVM") else (Xtr, y_train)
    if name.startswith("SVM"):
        print(f"(trained on a stratified sample of {len(Xfit)} flows)")

    t0 = time.time()
    model.fit(Xfit, yfit)
    train_s = time.time() - t0

    t0 = time.time()
    pred = model.predict(Xte)
    predict_s = time.time() - t0

    # Continuous score for the ROC curve in Task 3
    if hasattr(model, "predict_proba"):
        scores[name] = model.predict_proba(Xte)[:, 1]
    else:
        scores[name] = model.decision_function(Xte)

    cm = confusion_matrix(y_test, pred)
    tn, fp, fn, tp = cm.ravel()
    row = {
        "Model": name,
        "Accuracy": accuracy_score(y_test, pred),
        "Precision": precision_score(y_test, pred, zero_division=0),
        "Recall": recall_score(y_test, pred, zero_division=0),
        "F1": f1_score(y_test, pred, zero_division=0),
        "False alarms (FP)": fp,
        "Missed attacks (FN)": fn,
        "Train time (s)": round(train_s, 1),
        "Predict time (s)": round(predict_s, 1),
    }
    results.append(row)
    print(f"Accuracy {row['Accuracy']:.4f} | Precision {row['Precision']:.4f} | "
          f"Recall {row['Recall']:.4f} | F1 {row['F1']:.4f}")
    print("Confusion matrix [rows = real, cols = predicted] (0=BENIGN, 1=DDoS):")
    print(cm)
    print(f"Training: {train_s:.1f} s   Prediction: {predict_s:.1f} s")

# ------------------------------------------------------------------ 3. Comparison table
table = pd.DataFrame(results).sort_values("F1", ascending=False)
pd.set_option("display.width", 200)
print("\n" + "=" * 60)
print("COMPARISON (sorted by F1)")
metric = lambda v: f"{v:.4f}"
print(table.to_string(index=False, formatters={c: metric for c in ["Accuracy", "Precision", "Recall", "F1"]}))

table.to_csv("lab3_task1_results.csv", index=False)
scores.to_csv("lab3_task1_scores.csv", index=False)
print("\nSaved lab3_task1_results.csv and lab3_task1_scores.csv (for the ROC curves in Task 3)")
