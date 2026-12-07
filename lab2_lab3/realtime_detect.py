"""
Lab 2 - Task 4 (bonus): use the trained classifier on live traffic.

1. Start CICFlowMeter, pick your network interface, click Start.
   It keeps appending finished flows to ~/CICFlowMeter/data/daily/<date>_Flow.csv
2. Run this script; it watches that CSV and classifies every new flow:
       sudo python3 realtime_detect.py ~/CICFlowMeter/data/daily/            (newest *_Flow.csv)
       sudo python3 realtime_detect.py path/to/file_Flow.csv --model logistic_regression
       python3 realtime_detect.py lab1_Flow.csv --once                     (classify a file once)
"""
import argparse
import glob
import os
import re
import time

import joblib
import numpy as np
import pandas as pd

# CICFlowMeter v4 may write abbreviated column names; CIC-IDS2017 uses long ones.
ABBREV_TO_2017 = {
    "Dst Port": "Destination Port", "Tot Fwd Pkts": "Total Fwd Packets",
    "Tot Bwd Pkts": "Total Backward Packets", "TotLen Fwd Pkts": "Total Length of Fwd Packets",
    "TotLen Bwd Pkts": "Total Length of Bwd Packets", "Fwd Pkt Len Max": "Fwd Packet Length Max",
    "Fwd Pkt Len Min": "Fwd Packet Length Min", "Fwd Pkt Len Mean": "Fwd Packet Length Mean",
    "Fwd Pkt Len Std": "Fwd Packet Length Std", "Bwd Pkt Len Max": "Bwd Packet Length Max",
    "Bwd Pkt Len Min": "Bwd Packet Length Min", "Bwd Pkt Len Mean": "Bwd Packet Length Mean",
    "Bwd Pkt Len Std": "Bwd Packet Length Std", "Flow Byts/s": "Flow Bytes/s",
    "Flow Pkts/s": "Flow Packets/s", "Fwd IAT Tot": "Fwd IAT Total", "Bwd IAT Tot": "Bwd IAT Total",
    "Fwd Header Len": "Fwd Header Length", "Bwd Header Len": "Bwd Header Length",
    "Fwd Pkts/s": "Fwd Packets/s", "Bwd Pkts/s": "Bwd Packets/s",
    "Pkt Len Min": "Min Packet Length", "Pkt Len Max": "Max Packet Length",
    "Pkt Len Mean": "Packet Length Mean", "Pkt Len Std": "Packet Length Std",
    "Pkt Len Var": "Packet Length Variance", "FIN Flag Cnt": "FIN Flag Count",
    "SYN Flag Cnt": "SYN Flag Count", "RST Flag Cnt": "RST Flag Count",
    "PSH Flag Cnt": "PSH Flag Count", "ACK Flag Cnt": "ACK Flag Count",
    "URG Flag Cnt": "URG Flag Count", "ECE Flag Cnt": "ECE Flag Count",
    "Pkt Size Avg": "Average Packet Size", "Fwd Seg Size Avg": "Avg Fwd Segment Size",
    "Bwd Seg Size Avg": "Avg Bwd Segment Size", "Fwd Byts/b Avg": "Fwd Avg Bytes/Bulk",
    "Fwd Pkts/b Avg": "Fwd Avg Packets/Bulk", "Fwd Blk Rate Avg": "Fwd Avg Bulk Rate",
    "Bwd Byts/b Avg": "Bwd Avg Bytes/Bulk", "Bwd Pkts/b Avg": "Bwd Avg Packets/Bulk",
    "Bwd Blk Rate Avg": "Bwd Avg Bulk Rate", "Subflow Fwd Pkts": "Subflow Fwd Packets",
    "Subflow Fwd Byts": "Subflow Fwd Bytes", "Subflow Bwd Pkts": "Subflow Bwd Packets",
    "Subflow Bwd Byts": "Subflow Bwd Bytes", "Init Fwd Win Byts": "Init_Win_bytes_forward",
    "Init Bwd Win Byts": "Init_Win_bytes_backward", "Fwd Act Data Pkts": "act_data_pkt_fwd",
    "Fwd Seg Size Min": "min_seg_size_forward",
    "Src IP": "Source IP", "Dst IP": "Destination IP", "Src Port": "Source Port",
    # Newer CICFlowMeter (GitHub master) long names
    "Total Fwd Packet": "Total Fwd Packets", "Total Bwd packets": "Total Backward Packets",
    "Total Length of Fwd Packet": "Total Length of Fwd Packets",
    "Total Length of Bwd Packet": "Total Length of Bwd Packets",
    "Packet Length Min": "Min Packet Length", "Packet Length Max": "Max Packet Length",
    "Fwd Segment Size Avg": "Avg Fwd Segment Size", "Bwd Segment Size Avg": "Avg Bwd Segment Size",
    "Fwd Bytes/Bulk Avg": "Fwd Avg Bytes/Bulk", "Fwd Packet/Bulk Avg": "Fwd Avg Packets/Bulk",
    "Fwd Bulk Rate Avg": "Fwd Avg Bulk Rate", "Bwd Bytes/Bulk Avg": "Bwd Avg Bytes/Bulk",
    "Bwd Packet/Bulk Avg": "Bwd Avg Packets/Bulk", "Bwd Bulk Rate Avg": "Bwd Avg Bulk Rate",
    "FWD Init Win Bytes": "Init_Win_bytes_forward", "Bwd Init Win Bytes": "Init_Win_bytes_backward",
    "Fwd Act Data Pkts": "act_data_pkt_fwd", "Fwd Seg Size Min": "min_seg_size_forward",
}


def norm(name):
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


NORM_MAP = {norm(k): v for k, v in ABBREV_TO_2017.items()}


def harmonise(df):
    """Rename CICFlowMeter columns to CIC-IDS2017 names."""
    df = df.copy()
    df.columns = [NORM_MAP.get(norm(c), str(c).strip()) for c in df.columns]
    return df


def pick_csv(path):
    if os.path.isdir(path):
        files = glob.glob(os.path.join(path, "*_Flow.csv")) or glob.glob(os.path.join(path, "*.csv"))
        if not files:
            raise SystemExit(f"No CSV files in {path} yet - start a capture in CICFlowMeter first.")
        return max(files, key=os.path.getmtime)
    return path


def keep_tcp_udp(rows):
    """Keep only TCP (6) and UDP (17) flows. CICFlowMeter v4 writes protocol 0 for
    IPv6/ARP/ICMP packets it cannot decode; their features are meaningless."""
    if len(rows) == 0:
        return rows
    proto_col = next((c for c in rows.columns if norm(c) == "protocol"), None)
    if proto_col is None:
        return rows
    return rows[pd.to_numeric(rows[proto_col], errors="coerce").isin([6, 17])]


def classify(rows, bundle, model):
    rows = harmonise(rows)
    by_norm = {norm(c): c for c in rows.columns}
    missing = [f for f in bundle["features"] if norm(f) not in by_norm]
    if missing:
        import difflib
        msg = ["These trained features are missing from the CICFlowMeter CSV:"]
        for f in missing:
            close = difflib.get_close_matches(f, list(rows.columns), n=3, cutoff=0.4)
            msg.append(f"  - {f!r}   closest columns in your CSV: {close}")
        msg.append("Add the right pair to ABBREV_TO_2017 at the top of this script.")
        raise SystemExit("\n".join(msg))
    X = rows[[by_norm[norm(f)] for f in bundle["features"]]].apply(pd.to_numeric, errors="coerce")
    X = X.replace([np.inf, -np.inf], np.nan).fillna(0)
    X.columns = bundle["features"]
    return model.predict(bundle["scaler"].transform(X))


def show(rows, preds):
    rows = harmonise(rows)
    for (_, r), p in zip(rows.iterrows(), preds):
        tag = "!!! DDoS  " if p == 1 else "    BENIGN"
        print(f"{tag} {r.get('Source IP', '?')}:{r.get('Source Port', '?')} -> "
              f"{r.get('Destination IP', '?')}:{r.get('Destination Port', '?')} "
              f"proto={r.get('Protocol', '?')}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path", help="CICFlowMeter *_Flow.csv file, or the data/daily folder")
    ap.add_argument("--model", default="decision_tree", choices=["decision_tree", "logistic_regression"])
    ap.add_argument("--bundle", default="ddos_model.joblib")
    ap.add_argument("--interval", type=float, default=3.0, help="seconds between checks")
    ap.add_argument("--once", action="store_true", help="classify the whole file once and exit")
    args = ap.parse_args()

    bundle = joblib.load(args.bundle)
    model = bundle["models"][args.model]
    csv_path = pick_csv(args.path)
    print(f"Model: {args.model}   File: {csv_path}")

    if args.once:
        rows = keep_tcp_udp(pd.read_csv(csv_path, low_memory=False))
        if len(rows) == 0:
            raise SystemExit("No TCP/UDP flows in this file.")
        preds = classify(rows, bundle, model)
        show(rows, preds)
        print(f"\nTotal flows: {len(preds)}  DDoS: {int(preds.sum())}  BENIGN: {int((preds == 0).sum())}")
        return

    seen, total, attacks = 0, 0, 0
    print("Watching for new flows (Ctrl+C to stop)...")
    try:
        while True:
            try:
                rows = pd.read_csv(csv_path, low_memory=False)
            except (pd.errors.EmptyDataError, FileNotFoundError):
                rows = pd.DataFrame()
            if len(rows) > seen:
                new = rows.iloc[seen:]          # 1) take only the rows we haven't seen yet
                seen = len(rows)                # 2) remember how many rows we've processed
                new = keep_tcp_udp(new)         # 3) drop IPv6/ARP/ICMP garbage (proto=0)
                if len(new) > 0:                # 4) classify only if something is left
                    preds = classify(new, bundle, model)
                    show(new, preds)
                    total += len(preds)
                    attacks += int(preds.sum())
                    print(f"--- flows so far: {total}, flagged as DDoS: {attacks}")
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print(f"\nStopped. Flows: {total}, DDoS: {attacks}")


if __name__ == "__main__":
    main()