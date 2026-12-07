# Lab 4: DDoS defense with eBPF/XDP, real-time detection, front end and containers

Report: `G9.Report4.pdf` (submitted by e-mail). Everything below runs on Linux as root.
No attack tool is used anywhere: all traffic is `ping`, `curl` and normal HTTP.

| File | Task | What it does |
|---|---|---|
| `task1/testbed.sh` | 1 | Builds the test bed: `veth0` 10.0.0.1 (host, XDP attached here) ↔ namespace `test` with `veth1` 10.0.0.2, web server on 10.0.0.1:8000 |
| `task1/run_task1.sh` | 1 | All xdp-filter and xdpdump example commands in order; log of our run in `task1/output/task1.log` |
| `xdp_ddos_filter.c` / `.o` | 2 | Our XDP program: blocklist map, 1000 packets/s rate limit per source, per-CPU counters |
| `start_lab.sh` | 2 | Test bed + loads and attaches `xdp_ddos_filter.o`, pins its maps in `/sys/fs/bpf/ddos_maps` |
| `realtime_xdp.py` | 2 | Real-time controller: follows the CICFlowMeter CSV, classifies each flow, writes bad sources into the blocklist map |
| `realtime_detect.py` | 2 | Helpers shared with Lab 2 (column mapping, TCP/UDP filter, classification) |
| `ddos_model.joblib` | 2 | Lab 2 Decision Tree + scaler + the 20 selected features |
| `dashboard.py` / `dashboard.html` | 3 | Web front end on http://127.0.0.1:5000 |
| `events_sample.jsonl` | 3 | Event log of our test run (4 December 2026), for looking at the dashboard without a live run |
| `docker-compose.yml` | 4 | Nginx, Apache and an Alpine client |

## 0. Requirements

All tasks were run on Ubuntu 22.04 LTS (x86-64). Task 1, `start_lab.sh`, the manual block and the dashboard API
were re-run on Debian 13 in a VM with kernel 7.1 (aarch64).

```bash
sudo apt install clang llvm libelf-dev libpcap-dev m4 zlib1g-dev gcc-multilib pkg-config \
                 linux-tools-common linux-tools-generic iproute2 tcpdump curl python3-pip
pip install pandas numpy scikit-learn==1.7.2 joblib
```

`ddos_model.joblib` was saved with scikit-learn 1.7.2; use the same version to load it.

## 1. Task 1: xdp-tools, xdp-filter, xdpdump

Build xdp-tools v1.6.3. On Ubuntu 22.04 the system libbpf (0.5.0) is too old and the `master` branch
needs a newer compiler, hence the release tag and `FORCE_SUBDIR_LIBBPF=1`:

```bash
git clone --recurse-submodules https://github.com/xdp-project/xdp-tools.git
cd xdp-tools && git checkout v1.6.3 && git submodule update --init
FORCE_SUBDIR_LIBBPF=1 ./configure
make && sudo make install
xdpdump --version            # xdpdump version 1.6.3 using libbpf version 1.5.0
```

Run all examples (each step prints a header; compare with `task1/output/task1.log`):

```bash
cd lab4/task1
sudo ./run_task1.sh 2>&1 | tee output/task1.log
```

| Step | Command | Expected |
|---|---|---|
| 1 | `xdp-filter load --mode skb veth0` + `status` | program `xdpfilt_alw_all`, empty lists |
| 2-3 | `xdp-filter ip 10.0.0.2 --mode src` (then `--remove`) | 100 % ping loss, hit counter 3; then 0 % |
| 4 | `xdp-filter port 8000` | curl exit 28, ping still works; removed: HTTP 200 |
| 5 | `xdp-filter ether <MAC> --mode src` | 100 % ping loss |
| 6 | `xdp-filter poll` | `XDP_DROP` grows by 2 per second |
| 7 | `xdpdump -D` | `xdp_dispatcher` + `xdpfilt_alw_all` on `veth0` |
| 8 | `xdpdump -i veth0 --rx-capture entry,exit` | `@entry` and `@exit[DROP]` per packet |
| 9 | `xdpdump -i veth0 -w output/xdpdump_capture.pcap` | pcap readable with `tcpdump -nr` |
| 10 | `--policy deny` + allowlisted 10.0.0.2 | empty list drops all; allowlisted host passes, its ARP too |

## 2. Task 2: real-time cycle (CICFlowMeter → Decision Tree → XDP)

```bash
cd lab4
# (optional) rebuild the XDP object from source
clang -O2 -g -target bpf -I/usr/include/$(uname -m)-linux-gnu -c xdp_ddos_filter.c -o xdp_ddos_filter.o

sudo ./start_lab.sh          # test bed, XDP attached in xdpgeneric mode, maps pinned, web server :8000
sudo ip link show veth0 | grep -o xdpgeneric
sudo ls /sys/fs/bpf/ddos_maps   # blocklist  rate_map  stats
```

Check the kernel side by hand (10.0.0.2 = `0a 00 00 02` in network byte order):

```bash
sudo bpftool map update pinned /sys/fs/bpf/ddos_maps/blocklist key hex 0a 00 00 02 value hex 01
sudo ip netns exec test ping -c 3 10.0.0.1          # 100 % loss
sudo bpftool map delete pinned /sys/fs/bpf/ddos_maps/blocklist key hex 0a 00 00 02
```

Start CICFlowMeter ([ahlashkari/CICFlowMeter](https://github.com/ahlashkari/CICFlowMeter), needs Java; see its README), select `veth0`, press
*Start*. It writes finished flows to `~/CICFlowMeter/data/daily/<date>_Flow.csv`. Then:

```bash
# terminal 1: controller (normal mode: block after 3 DDoS flows from one source)
python3 realtime_xdp.py ~/CICFlowMeter/data/daily/ --bundle ddos_model.joblib --model decision_tree

# terminal 2: normal traffic from the namespace
for i in 1 2 3 4 5; do sudo ip netns exec test curl -s -o /dev/null http://10.0.0.1:8000/; sleep 1; done
```

Expected: every flow printed as `BENIGN src=10.0.0.2`, about 5 ms per decision.

Show the blocking path without attack tools (decisions are marked `[DEMO forced]`):

```bash
python3 realtime_xdp.py ~/CICFlowMeter/data/daily/ --bundle ddos_model.joblib --model decision_tree --demo-ip 10.0.0.2 --strikes 1
for i in 1 2 3; do sudo ip netns exec test curl -s -m 3 -o /dev/null http://10.0.0.1:8000/; echo "exit: $?"; done   # exit: 28
sudo bpftool map dump pinned /sys/fs/bpf/ddos_maps/stats     # per-CPU: 0 pass, 1 drop_blocklist, 2 drop_ratelimit
```

## 3. Task 3: dashboard

```bash
cd lab4
sudo python3 dashboard.py                    # live: reads events.jsonl + the kernel maps
# or, to look at our recorded run (copy it: block/unblock append to the events file)
cp events_sample.jsonl events.jsonl && sudo python3 dashboard.py
```

Open http://127.0.0.1:5000. Block/Unblock write to `/sys/fs/bpf/ddos_maps/blocklist`; 10.0.0.1 is protected.

## 4. Task 4: Docker

```bash
sudo docker network create lab-net
sudo docker run -d   --name nginx-server  --network lab-net -p 8080:80 nginx
sudo docker run -d   --name apache-server --network lab-net -p 8081:80 httpd
sudo docker run -dit --name client        --network lab-net alpine sh
sudo docker exec client ping -c 3 nginx-server      # 0 % loss
sudo docker exec client ping -c 3 apache-server     # 0 % loss

# isolation: a container on another network
sudo docker network create other-net
sudo docker run -dit --name outsider --network other-net alpine sh
sudo docker exec outsider ping -c 2 -W 2 nginx-server    # bad address
sudo docker exec outsider ping -c 2 -W 2 172.20.0.2      # 100 % loss (use the IP from: docker inspect nginx-server)

# the same deployment with Compose
sudo docker rm -f nginx-server apache-server client outsider
sudo docker compose up -d && sudo docker compose ps -a
```

## Clean up

```bash
sudo bpftool net detach xdpgeneric dev veth0; sudo rm -rf /sys/fs/bpf/ddos_prog /sys/fs/bpf/ddos_maps
sudo ip netns del test; sudo docker compose down
```
