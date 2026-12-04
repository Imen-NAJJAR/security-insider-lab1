#!/usr/bin/env python3
"""Task 3 - web front end for the real-time DDoS cycle (Python standard library only).

Shows: live flows and their verdicts (from events.jsonl written by realtime_xdp.py),
the kernel blocklist and the XDP counters (read with bpftool), and lets the
operator block / unblock an IP in the XDP filter.

Run (root is needed for bpftool):
    sudo python3 dashboard.py
then open http://127.0.0.1:5000 in a browser.
"""
import argparse, ipaddress, json, os, subprocess, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ap = argparse.ArgumentParser()
ap.add_argument("--events", default="events.jsonl")
ap.add_argument("--maps", default="/sys/fs/bpf/ddos_maps")
ap.add_argument("--iface", default="veth0")
ap.add_argument("--port", type=int, default=5000)
ap.add_argument("--protect", nargs="*", default=["10.0.0.1"], help="IPs that may never be blocked")
args = ap.parse_args()

HERE = os.path.dirname(os.path.abspath(__file__))
STAT_NAMES = {0: "pass", 1: "drop_blocklist", 2: "drop_ratelimit"}


def ensure_events_file():
    """Create events.jsonl owned by the normal user, so realtime_xdp.py
    (which runs without sudo) can still append to it."""
    if not os.path.exists(args.events):
        open(args.events, "a").close()
        uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
        if uid and gid:
            os.chown(args.events, int(uid), int(gid))


def log_event(**event):
    event["ts"] = time.time()
    with open(args.events, "a") as f:
        f.write(json.dumps(event) + "\n")


def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout).strip() or f"{cmd[0]} failed")
    return r.stdout


def le_int(hex_bytes):
    """bpftool -j prints raw keys/values as lists like ["0x0a","0x00",...]."""
    return int.from_bytes(bytes(int(x, 16) for x in hex_bytes), "little")


def dump_map(name):
    out = run(["bpftool", "-j", "map", "dump", "pinned", f"{args.maps}/{name}"])
    return json.loads(out) if out.strip() else []


def ip_key(ip):
    return [f"{b:02x}" for b in ipaddress.IPv4Address(ip).packed]


def kernel_state():
    state = {"blocked": [], "stats": {}, "xdp_attached": False, "errors": []}
    try:
        for e in dump_map("blocklist"):
            raw = bytes(int(x, 16) for x in e["key"])        # network byte order, as written
            state["blocked"].append(str(ipaddress.IPv4Address(raw)))
    except Exception as exc:
        state["errors"].append(f"blocklist: {exc}")
    try:
        for e in dump_map("stats"):
            key = le_int(e["key"])
            if "values" in e:                                  # per-CPU map
                total = sum(le_int(v["value"]) for v in e["values"])
            else:
                total = le_int(e["value"])
            state["stats"][STAT_NAMES.get(key, f"key_{key}")] = total
    except Exception as exc:
        state["errors"].append(f"stats: {exc}")
    try:
        state["xdp_attached"] = "xdp" in run(["ip", "link", "show", args.iface])
    except Exception as exc:
        state["errors"].append(f"ip link: {exc}")
    return state


def read_events():
    events = []
    try:
        with open(args.events) as f:
            for line in f:
                try:
                    events.append(json.loads(line))
                except ValueError:
                    pass
    except FileNotFoundError:
        pass
    return events


def full_state():
    events = read_events()
    flows = [e for e in events if e.get("type") == "flow"]
    starts = [e for e in events if e.get("type") == "start"]
    recent_ms = [e["ms"] for e in flows[-50:] if "ms" in e]
    state = kernel_state()
    state.update({
        "now": time.time(),
        "iface": args.iface,
        "protect": args.protect,
        "controller": starts[-1] if starts else None,
        "totals": {
            "flows": len(flows),
            "benign": sum(e.get("label") == "BENIGN" for e in flows),
            "ddos": sum(e.get("label") == "DDoS" for e in flows),
            "demo": sum(bool(e.get("demo")) for e in flows),
        },
        "avg_ms": round(sum(recent_ms) / len(recent_ms), 1) if recent_ms else None,
        "last_flow_ts": flows[-1]["ts"] if flows else None,
        "flows": flows[-100:][::-1],
        "activity": [e for e in events if e.get("type") in ("block", "unblock", "start")][-15:][::-1],
    })
    return state


def do_action(action, ip):
    ipaddress.IPv4Address(ip)                                  # raises ValueError if invalid
    path = f"{args.maps}/blocklist"
    if action == "block":
        if ip in args.protect:
            raise ValueError(f"{ip} is protected and cannot be blocked")
        run(["bpftool", "map", "update", "pinned", path, "key", "hex", *ip_key(ip), "value", "hex", "01"])
    else:
        run(["bpftool", "map", "delete", "pinned", path, "key", "hex", *ip_key(ip)])
    log_event(type=action, ip=ip, by="dashboard")


class Handler(BaseHTTPRequestHandler):
    def send_json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            with open(os.path.join(HERE, "dashboard.html"), "rb") as f:
                body = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/api/state":
            self.send_json(full_state())
        else:
            self.send_json({"error": "not found"}, 404)

    def do_POST(self):
        action = self.path.rsplit("/", 1)[-1]
        if self.path not in ("/api/block", "/api/unblock"):
            return self.send_json({"error": "not found"}, 404)
        try:
            length = int(self.headers.get("Content-Length", 0))
            ip = json.loads(self.rfile.read(length) or b"{}").get("ip", "").strip()
            do_action(action, ip)
            self.send_json({"ok": True, "message": f"{ip} {action}ed"})
        except Exception as exc:
            self.send_json({"ok": False, "message": str(exc)}, 400)

    def log_message(self, *a):                                 # keep the terminal quiet
        pass


if __name__ == "__main__":
    ensure_events_file()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"Dashboard on http://127.0.0.1:{args.port}   (events: {args.events}, maps: {args.maps})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
