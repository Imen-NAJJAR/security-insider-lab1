"""realtime_xdp.py - real-time cycle: CICFlowMeter CSV -> classifier -> XDP blocklist"""
import argparse, ipaddress, os, subprocess, time
from collections import defaultdict
import joblib, pandas as pd
from realtime_detect import harmonise, keep_tcp_udp, classify, pick_csv

MAP = "/sys/fs/bpf/ddos_maps/blocklist"
ap = argparse.ArgumentParser()
ap.add_argument("path", help="CICFlowMeter data/daily folder or *_Flow.csv")
ap.add_argument("--model", default="decision_tree", choices=["decision_tree", "logistic_regression"])
ap.add_argument("--bundle", default="ddos_model.joblib")
ap.add_argument("--strikes", type=int, default=3, help="DDoS flows from one IP before blocking it")
ap.add_argument("--whitelist", nargs="*", default=["10.0.0.1"])
ap.add_argument("--demo-ip", help="DEMO ONLY: treat flows from this IP as DDoS to show the response path")
args = ap.parse_args()

bundle = joblib.load(args.bundle)
model = bundle["models"][args.model]
strikes, blocked = defaultdict(int), set()

def block(ip):
    key = [f"{b:02x}" for b in ipaddress.IPv4Address(ip).packed]
    subprocess.run(["sudo", "bpftool", "map", "update", "pinned", MAP,
                    "key", "hex", *key, "value", "hex", "01"], check=True)
    blocked.add(ip)
    print(f"    [XDP] {ip} added to kernel blocklist -> packets dropped at the driver hook", flush=True)

def handle(line, header):
    fields = line.split(",")
    if len(fields) != len(header):
        return
    t0 = time.perf_counter()
    row = keep_tcp_udp(pd.DataFrame([fields], columns=header))
    if row.empty:
        return
    src = harmonise(row).iloc[0]["Source IP"]
    pred = int(classify(row, bundle, model)[0])
    demo = args.demo_ip is not None and src == args.demo_ip
    if demo:
        pred = 1
    label = "DDoS  " if pred else "BENIGN"
    print(f"{time.strftime('%H:%M:%S')} {label} src={src}{'  [DEMO forced]' if demo else ''}", flush=True)
    if pred:
        strikes[src] += 1
        if strikes[src] >= args.strikes and src not in args.whitelist and src not in blocked:
            block(src)
    print(f"    decision time: {(time.perf_counter() - t0) * 1000:.1f} ms", flush=True)

csv_path = pick_csv(args.path)
print(f"Model: {args.model}   Watching: {csv_path}", flush=True)
with open(csv_path, newline="") as f:
    while True:                                   # wait for the header line
        header = f.readline().strip().split(",")
        if header != [""]:
            break
        time.sleep(0.5)
    f.seek(0, os.SEEK_END)                        # only new flows from now on
    buf = ""
    while True:
        chunk = f.read()
        if not chunk:
            time.sleep(0.2)
            continue
        buf += chunk
        *lines, buf = buf.split("\n")
        for line in lines:
            if line.strip():
                handle(line, header)