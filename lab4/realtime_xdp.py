"""realtime_xdp.py - Lab 4 Task 2: CICFlowMeter CSV -> classifier -> XDP blocklist

Follows the flow CSV that CICFlowMeter writes, classifies every new TCP/UDP flow
with the Lab 2 model and, once a source has enough DDoS flows (--strikes), writes
its IP into the pinned blocklist map of xdp_ddos_filter.o. From then on the XDP
program drops that source's IPv4 packets.

Every decision is also appended to events.jsonl, which the Task 3 dashboard
(dashboard.py) reads to show the live cycle.

    python3 realtime_xdp.py ~/CICFlowMeter/data/daily/ --model decision_tree
    python3 realtime_xdp.py ~/CICFlowMeter/data/daily/ --demo-ip 10.0.0.2 --strikes 1   # forced, marked [DEMO forced]
"""
import argparse, ipaddress, json, os, subprocess, time
from collections import defaultdict
import joblib, pandas as pd
from realtime_detect import harmonise, keep_tcp_udp, classify, pick_csv

MAP = "/sys/fs/bpf/ddos_maps/blocklist"
ap = argparse.ArgumentParser()
ap.add_argument("path", help="CICFlowMeter data/daily folder or *_Flow.csv")
ap.add_argument("--model", default="decision_tree")
ap.add_argument("--bundle", default="ddos_model.joblib")
ap.add_argument("--strikes", type=int, default=3, help="DDoS flows from one IP before blocking it")
ap.add_argument("--whitelist", nargs="*", default=["10.0.0.1"])
ap.add_argument("--demo-ip", help="DEMO ONLY: treat flows from this IP as DDoS to show the response path")
ap.add_argument("--events", default="events.jsonl", help="event log read by the dashboard")
args = ap.parse_args()

bundle = joblib.load(args.bundle)
model = bundle["models"][args.model]
strikes = defaultdict(int)


def log_event(**event):
    event["ts"] = time.time()
    with open(args.events, "a") as f:
        f.write(json.dumps(event) + "\n")


def block(ip):
    # bpftool map update is idempotent, so blocking again (e.g. after an unblock
    # from the dashboard) is safe
    key = [f"{b:02x}" for b in ipaddress.IPv4Address(ip).packed]
    subprocess.run(["sudo", "bpftool", "map", "update", "pinned", MAP,
                    "key", "hex", *key, "value", "hex", "01"], check=True)
    print(f"    [XDP] {ip} added to kernel blocklist -> packets dropped at the driver hook", flush=True)
    log_event(type="block", ip=ip, by="classifier")


def handle(line, header):
    fields = line.split(",")
    if len(fields) != len(header):
        return
    t0 = time.perf_counter()
    row = keep_tcp_udp(pd.DataFrame([fields], columns=header))
    if row.empty:
        return
    info = harmonise(row).iloc[0]
    src = info["Source IP"]
    pred = int(classify(row, bundle, model)[0])
    demo = args.demo_ip is not None and src == args.demo_ip
    if demo:
        pred = 1
    decision_ms = (time.perf_counter() - t0) * 1000
    label = "DDoS" if pred else "BENIGN"
    print(f"{time.strftime('%H:%M:%S')} {label:6s} src={src}{'  [DEMO forced]' if demo else ''}", flush=True)
    print(f"    decision time: {decision_ms:.1f} ms", flush=True)

    if pred:
        strikes[src] += 1
    log_event(type="flow", src=src, sport=str(info.get("Source Port", "")),
              dst=str(info.get("Destination IP", "")), dport=str(info.get("Destination Port", "")),
              proto=str(info.get("Protocol", "")), label=label, demo=demo,
              ms=round(decision_ms, 1), strikes=strikes[src])

    if pred and strikes[src] >= args.strikes and src not in args.whitelist:
        block(src)


csv_path = pick_csv(args.path)
print(f"Model: {args.model}   Watching: {csv_path}   Events: {args.events}", flush=True)
log_event(type="start", model=args.model, csv=csv_path, demo_ip=args.demo_ip, strikes=args.strikes)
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
