"""
Lab 2 - Tasks 3 & 4: DDoS detection on CIC-IDS2017 (Friday afternoon DDoS file)

Usage:
    python3 train_ddos.py Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv

Outputs:
    best_features.csv   - all features ranked by SelectKBest score
    ddos_model.joblib   - selected features + scaler + both trained models
"""
import sys

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_selection import SelectKBest, f_classif
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import MinMaxScaler
from sklearn.tree import DecisionTreeClassifier

CSV_PATH = sys.argv[1] if len(sys.argv) > 1 else "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
K = 20  # number of best features to keep

# ---------------------------------------------------------------- 1. Load and look at the data
print(f"Loading {CSV_PATH} ...")
df = pd.read_csv(CSV_PATH, low_memory=False, encoding="latin-1")
df.columns = df.columns.str.strip()          # CIC-IDS2017 headers have leading spaces (" Label")
print("Shape (rows, columns):", df.shape)

df["Label"] = df["Label"].astype(str).str.strip()
print("\nLabel distribution:")
print(df["Label"].value_counts())
print("\nLabel percentages:")
print((df["Label"].value_counts(normalize=True) * 100).round(2))

# ---------------------------------------------------------------- 2. Clean
# Duplicate column in CIC-IDS2017 ("Fwd Header Length" appears twice)
df = df.drop(columns=[c for c in df.columns if c.endswith(".1")])
# Identifier columns (only present in some versions) - they don't describe behaviour
id_cols = ["Flow ID", "Source IP", "Src IP", "Source Port", "Src Port",
           "Destination IP", "Dst IP", "Timestamp"]
df = df.drop(columns=[c for c in id_cols if c in df.columns])

y = (df["Label"] != "BENIGN").astype(int)    # 0 = BENIGN, 1 = DDoS
X = df.drop(columns=["Label"]).apply(pd.to_numeric, errors="coerce")

# Infinity and NaN
n_inf = np.isinf(X.values).sum()
X = X.replace([np.inf, -np.inf], np.nan)
n_nan = X.isna().sum()
print(f"\nInfinity values found: {n_inf}")
print("Columns with NaN (after turning Infinity into NaN):")
print(n_nan[n_nan > 0])

rows_before = len(X)
keep = X.notna().all(axis=1)
X, y = X[keep], y[keep]
print(f"Dropped {rows_before - len(X)} rows containing NaN/Infinity ({len(X)} rows left)")

# Columns with a single constant value carry no information
const_cols = X.columns[X.nunique() <= 1].tolist()
X = X.drop(columns=const_cols)
print(f"Dropped {len(const_cols)} constant columns: {const_cols}")

# ---------------------------------------------------------------- 3. Train/test split
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.3, random_state=42, stratify=y)

# ---------------------------------------------------------------- 4. Min-max scaling (fit on training data only)
scaler_all = MinMaxScaler()
X_train_s = pd.DataFrame(scaler_all.fit_transform(X_train), columns=X.columns, index=X_train.index)

# ---------------------------------------------------------------- 5. SelectKBest -> 20 best features
selector = SelectKBest(score_func=f_classif, k=K)
selector.fit(X_train_s, y_train)
scores = pd.Series(selector.scores_, index=X.columns).fillna(0).sort_values(ascending=False)
scores.to_csv("best_features.csv", header=["score"])
best = scores.head(K).index.tolist()
print(f"\nTop {K} features (SelectKBest, ANOVA F-score):")
for i, f in enumerate(best, 1):
    print(f"{i:2d}. {f:35s} {scores[f]:.1f}")

# Min-max scaling works column by column, so scaling only these 20 columns
# gives exactly the same values - and is all we need at prediction time.
scaler = MinMaxScaler().fit(X_train[best])
Xtr = scaler.transform(X_train[best])
Xte = scaler.transform(X_test[best])

# ---------------------------------------------------------------- 6. Classifiers
models = {
    "logistic_regression": LogisticRegression(max_iter=1000),
    "decision_tree": DecisionTreeClassifier(random_state=42),
}
for name, model in models.items():
    model.fit(Xtr, y_train)
    pred = model.predict(Xte)
    print("\n" + "=" * 60)
    print(name.upper())
    print("Accuracy:", round(accuracy_score(y_test, pred), 4))
    print("Confusion matrix [rows = real, cols = predicted] (0=BENIGN, 1=DDoS):")
    print(confusion_matrix(y_test, pred))
    print(classification_report(y_test, pred, target_names=["BENIGN", "DDoS"], digits=4))

joblib.dump({"features": best, "scaler": scaler, "models": models}, "ddos_model.joblib")
print("Saved model bundle to ddos_model.joblib and feature ranking to best_features.csv")
