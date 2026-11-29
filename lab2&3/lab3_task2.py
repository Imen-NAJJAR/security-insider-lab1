"""
Lab 3 - Task 2: neural networks and deep learning
(Multi-Layer Perceptron, LSTM, CNN) with TensorFlow / Keras

Same data and same preparation as Lab 2 and Lab 3 Task 1 (same 20 features,
same min-max scaling, same 70/30 split with random_state=42), so the results
can be compared with all previous models.

Flow features are NOT a time series. For the LSTM and the CNN, the 20 features of
one flow are given to the network as a sequence of 20 steps with 1 value each
(shape: 20 x 1). This is the usual way to apply these models to tabular data;
see the explanation in the report.

Usage:
    python3 lab3_task2.py Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv | tee lab3_task2_output.txt
    python3 lab3_task2.py <csv> --epochs 5          # faster test run

Outputs:
    lab3_task2_results.csv          - comparison table (accuracy, precision, recall, F1, times)
    lab3_task2_scores.csv           - true label + P(DDoS) of every model on the test set (ROC, Task 3)
    lab3_task2_training_curves.png  - training / validation loss per epoch (if matplotlib is installed)
"""
import argparse
import os
import time

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")   # hide TensorFlow info messages

import numpy as np
import pandas as pd
from sklearn.feature_selection import SelectKBest, f_classif
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                             precision_score, recall_score)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import MinMaxScaler
from tensorflow import keras

ap = argparse.ArgumentParser()
ap.add_argument("csv", nargs="?", default="Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv")
ap.add_argument("--epochs", type=int, default=10, help="maximum number of epochs (early stopping may stop earlier)")
ap.add_argument("--batch", type=int, default=256, help="batch size")
args = ap.parse_args()
K = 20

keras.utils.set_random_seed(42)   # same results every run (as far as TensorFlow allows)

# ------------------------------------------------------------------ 1. Data preparation (same as Lab 2 / Task 1)
print(f"Loading {args.csv} ...")
df = pd.read_csv(args.csv, low_memory=False, encoding="latin-1")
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
Xtr = scaler.transform(X_train[best]).astype("float32")
Xte = scaler.transform(X_test[best]).astype("float32")
ytr = y_train.values.astype("float32")
yte = y_test.values
print(f"Training flows: {len(Xtr)}   Test flows: {len(Xte)}   Features: {len(best)}")

# 2-D input (flows x 20) for the MLP, 3-D input (flows x 20 steps x 1 value) for LSTM and CNN
Xtr_seq, Xte_seq = Xtr[..., np.newaxis], Xte[..., np.newaxis]

# ------------------------------------------------------------------ 2. The three networks
def build_mlp():
    return keras.Sequential([
        keras.Input(shape=(K,)),
        keras.layers.Dense(64, activation="relu"),
        keras.layers.Dropout(0.2),
        keras.layers.Dense(32, activation="relu"),
        keras.layers.Dense(1, activation="sigmoid"),
    ], name="MLP")


def build_lstm():
    return keras.Sequential([
        keras.Input(shape=(K, 1)),
        keras.layers.LSTM(64),
        keras.layers.Dropout(0.2),
        keras.layers.Dense(32, activation="relu"),
        keras.layers.Dense(1, activation="sigmoid"),
    ], name="LSTM")


def build_cnn():
    return keras.Sequential([
        keras.Input(shape=(K, 1)),
        keras.layers.Conv1D(32, kernel_size=3, activation="relu", padding="same"),
        keras.layers.Conv1D(64, kernel_size=3, activation="relu", padding="same"),
        keras.layers.MaxPooling1D(pool_size=2),
        keras.layers.Flatten(),
        keras.layers.Dense(64, activation="relu"),
        keras.layers.Dropout(0.2),
        keras.layers.Dense(1, activation="sigmoid"),
    ], name="CNN")


networks = {
    "MLP":  (build_mlp,  Xtr,     Xte),
    "LSTM": (build_lstm, Xtr_seq, Xte_seq),
    "CNN":  (build_cnn,  Xtr_seq, Xte_seq),
}

results, histories = [], {}
scores = pd.DataFrame({"y_true": yte})

for name, (build, x_fit, x_eval) in networks.items():
    print("\n" + "=" * 60)
    print(name)
    model = build()
    model.compile(optimizer=keras.optimizers.Adam(learning_rate=1e-3),
                  loss="binary_crossentropy", metrics=["accuracy"])
    model.summary()

    # 10 % of the training data is kept aside to watch for overfitting;
    # training stops when the validation loss has not improved for 3 epochs.
    stop = keras.callbacks.EarlyStopping(monitor="val_loss", patience=3, restore_best_weights=True)

    t0 = time.time()
    hist = model.fit(x_fit, ytr, validation_split=0.1, epochs=args.epochs,
                     batch_size=args.batch, callbacks=[stop], verbose=2)
    train_s = time.time() - t0
    histories[name] = hist.history

    t0 = time.time()
    prob = model.predict(x_eval, batch_size=2048, verbose=0).ravel()
    predict_s = time.time() - t0
    pred = (prob > 0.5).astype(int)
    scores[name] = prob

    cm = confusion_matrix(yte, pred)
    tn, fp, fn, tp = cm.ravel()
    row = {
        "Model": name,
        "Accuracy": accuracy_score(yte, pred),
        "Precision": precision_score(yte, pred, zero_division=0),
        "Recall": recall_score(yte, pred, zero_division=0),
        "F1": f1_score(yte, pred, zero_division=0),
        "False alarms (FP)": fp,
        "Missed attacks (FN)": fn,
        "Epochs": len(hist.history["loss"]),
        "Parameters": model.count_params(),
        "Train time (s)": round(train_s, 1),
        "Predict time (s)": round(predict_s, 1),
    }
    results.append(row)
    print(f"Accuracy {row['Accuracy']:.4f} | Precision {row['Precision']:.4f} | "
          f"Recall {row['Recall']:.4f} | F1 {row['F1']:.4f}")
    print("Confusion matrix [rows = real, cols = predicted] (0=BENIGN, 1=DDoS):")
    print(cm)
    print(f"Epochs: {row['Epochs']}   Training: {train_s:.1f} s   Prediction: {predict_s:.1f} s")

# ------------------------------------------------------------------ 3. Comparison table and files
table = pd.DataFrame(results).sort_values("F1", ascending=False)
pd.set_option("display.width", 220)
metric = lambda v: f"{v:.4f}"
print("\n" + "=" * 60)
print("COMPARISON (sorted by F1)")
print(table.to_string(index=False, formatters={c: metric for c in ["Accuracy", "Precision", "Recall", "F1"]}))
table.to_csv("lab3_task2_results.csv", index=False)
scores.to_csv("lab3_task2_scores.csv", index=False)
print("\nSaved lab3_task2_results.csv and lab3_task2_scores.csv (for the ROC curves in Task 3)")

# Training curves for the report
try:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig, axes = plt.subplots(1, len(histories), figsize=(4.2 * len(histories), 3.4), sharey=True)
    for ax, (name, h) in zip(np.atleast_1d(axes), histories.items()):
        ep = range(1, len(h["loss"]) + 1)
        ax.plot(ep, h["loss"], marker="o", lw=2, label="training loss")
        ax.plot(ep, h["val_loss"], marker="o", lw=2, label="validation loss")
        ax.set_title(name)
        ax.set_xlabel("epoch")
        ax.grid(alpha=0.3)
    np.atleast_1d(axes)[0].set_ylabel("binary cross-entropy")
    np.atleast_1d(axes)[0].legend()
    fig.tight_layout()
    fig.savefig("lab3_task2_training_curves.png", dpi=150)
    print("Saved lab3_task2_training_curves.png")
except ImportError:
    print("matplotlib not installed: no training-curve plot (pip install matplotlib)")
