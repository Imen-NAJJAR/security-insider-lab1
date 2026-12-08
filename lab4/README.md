# Lab 4: DDoS defense with eBPF/XDP, real-time detection, front end and containers

Group 9: Imen Najjar and Mithulram Gunasekaran. Report: `G9.Report4.pdf` (sent by e-mail).

What this folder shows:

- **Task 1:** xdp-tools built from source, with the example commands of `xdp-filter` and `xdpdump` run on a small virtual network.
- **Task 2:** the acceptable case of the lab sheet. CICFlowMeter turns packets into flows, our Lab 2 Decision Tree
  classifies them in user space, and flagged sources are dropped in the kernel by our own XDP program.
- **Task 3:** a web dashboard that shows the cycle live and can block or unblock an IP.
- **Task 4:** Nginx, Apache and a client in Docker containers, first by hand and then with Compose.

Everything runs on Linux as a user with `sudo`. No attack tool is used: all traffic is `ping`, `curl` and normal HTTP.

```bash
git clone https://github.com/Imen-NAJJAR/security-insider-lab1.git
cd security-insider-lab1 && REPO=$(pwd)        # all commands below start from here
```

| File | Task | What it does |
|---|---|---|
| `task1/testbed.sh` | 1 | Test bed: `veth0` 10.0.0.1 (host, XDP attached here) ↔ namespace `test` with `veth1` 10.0.0.2, web server on 10.0.0.1:8000 |
| `task1/run_task1.sh` | 1 | All xdp-filter and xdpdump example commands in order; log of our run in `task1/output/task1.log` |
| `xdp_ddos_filter.c` / `.o` | 2 | Our XDP program: blocklist map, 1000 packets/s rate limit per source, per-CPU counters |
| `start_lab.sh` | 2 | Test bed + loads and attaches `xdp_ddos_filter.o` (generic mode), pins its maps in `/sys/fs/bpf/ddos_maps`; stops with an error if a step fails |
| `realtime_xdp.py` | 2 | Real-time controller: follows the CICFlowMeter CSV, classifies each new flow, writes bad sources into the blocklist map |
| `realtime_detect.py` | 2 | Helpers shared with Lab 2 (column mapping, TCP/UDP filter, classification) |
| `ddos_model.joblib` | 2 | Lab 2 Decision Tree + scaler + the 20 selected features |
| `dashboard.py` / `dashboard.html` | 3 | Web front end on http://127.0.0.1:5000 |
| `events_sample.jsonl` | 3 | Event log of our test run (4 December 2026) |
| `docker-compose.yml` | 4 | Nginx, Apache and an Alpine client |

Where it was run: environment A, Ubuntu 22.04 LTS (x86-64) laptop, all four tasks (screenshots in the report).
Environment B, Debian 13 in a privileged container on a Fedora CoreOS VM (kernel 7.1, aarch64): `task1/run_task1.sh`
(its log is `task1/output/task1.log`) and `start_lab.sh` (log: `output/start_lab_B.log`). Expected outputs below for Tasks 2-4 come from the A run.

## 0. Requirements (Ubuntu 22.04)

```bash
sudo apt install clang llvm libelf-dev libpcap-dev libbpf-dev m4 zlib1g-dev gcc-multilib pkg-config \
                 linux-tools-common linux-tools-generic iproute2 iputils-ping tcpdump curl python3-pip
pip install pandas numpy scikit-learn==1.7.2 joblib      # the model was saved with scikit-learn 1.7.2
# Task 4: Docker Engine with the compose plugin, see https://docs.docker.com/engine/install/ubuntu/
```

CICFlowMeter (Task 2): [ahlashkari/CICFlowMeter](https://github.com/ahlashkari/CICFlowMeter). It is a Java GUI that
captures with jNetPcap; follow its README (Java 8, jNetPcap native library, x86-64, run with capture rights).

## 1. Task 1: xdp-tools, xdp-filter, xdpdump

Build xdp-tools v1.6.3 (outside this repository). On Ubuntu 22.04 the system libbpf (0.5.0) is too old and the
`master` branch needs a newer compiler, hence the release tag and `FORCE_SUBDIR_LIBBPF=1`:

```bash
cd ~ && git clone --recurse-submodules https://github.com/xdp-project/xdp-tools.git
cd xdp-tools && git checkout v1.6.3 && git submodule update --init
FORCE_SUBDIR_LIBBPF=1 ./configure
make && sudo make install
xdpdump --version            # xdpdump version 1.6.3 using libbpf version 1.5.0
```

Run all examples (each step prints a header; compare with `task1/output/task1.log`):

```bash
cd "$REPO/lab4/task1"
sudo ./run_task1.sh 2>&1 | tee output/my_task1.log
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
| 9 | `xdpdump -i veth0 -w output/xdpdump_capture.pcap` | pcapng file (xdpdump default), readable with `tcpdump -nr` |
| 10 | `--policy deny` + allowlisted 10.0.0.2 | empty list drops all; allowlisted host passes, its ARP too (xdpdump trace: 42-byte ARP → PASS) |

## 2. Task 2: real-time cycle (CICFlowMeter → Decision Tree → XDP)

### 2a. Kernel side

```bash
cd "$REPO/lab4"
# optional: rebuild the XDP object from source (needs libbpf-dev headers)
clang -O2 -g -target bpf -I/usr/include/$(uname -m)-linux-gnu -c xdp_ddos_filter.c -o xdp_ddos_filter.o
sudo ./start_lab.sh          # prints xdpgeneric, the three maps, and 0 % ping loss
```

Check the blocklist by hand (10.0.0.2 = `0a 00 00 02` in network byte order):

```bash
sudo bpftool map update pinned /sys/fs/bpf/ddos_maps/blocklist key hex 0a 00 00 02 value hex 01
sudo ip netns exec test ping -c 3 -W 1 10.0.0.1          # 100 % loss
sudo bpftool map delete pinned /sys/fs/bpf/ddos_maps/blocklist key hex 0a 00 00 02
sudo ip netns exec test ping -c 3 -W 1 10.0.0.1          # 0 % loss
```

### 2b. Flowmeter

Start CICFlowMeter, select `veth0`, press *Start*. Send one request so that today's file
`~/CICFlowMeter/data/daily/<date>_Flow.csv` exists (the controller follows the newest file and only reads
flows written **after** it starts):

```bash
sudo ip netns exec test curl -s -o /dev/null http://10.0.0.1:8000/
ls ~/CICFlowMeter/data/daily/
```

### 2c. Normal traffic (terminal 1: controller, terminal 2: traffic)

```bash
# terminal 1
cd "$REPO/lab4"
python3 realtime_xdp.py ~/CICFlowMeter/data/daily/ --bundle ddos_model.joblib --model decision_tree

# terminal 2
for i in 1 2 3 4 5; do sudo ip netns exec test curl -s -o /dev/null http://10.0.0.1:8000/; sleep 1; done
```

Expected in terminal 1 (after CICFlowMeter has exported the flows, which can take a few seconds):
`BENIGN src=10.0.0.2` per flow and `decision time` of a few ms. Stop the controller with Ctrl+C.

### 2d. Blocking path without attack tools

`--demo-ip` forces flows from one address to count as DDoS; these lines are marked `[DEMO forced]`.

```bash
# terminal 1
python3 realtime_xdp.py ~/CICFlowMeter/data/daily/ --bundle ddos_model.joblib --model decision_tree \
        --demo-ip 10.0.0.2 --strikes 1

# terminal 2: one request that still succeeds and creates the flow that triggers the block
sudo ip netns exec test curl -s -o /dev/null -w "trigger: HTTP %{http_code}\n" http://10.0.0.1:8000/
# wait until terminal 1 prints "[XDP] 10.0.0.2 added to kernel blocklist", or check:
sudo bpftool map dump pinned /sys/fs/bpf/ddos_maps/blocklist          # key 0a 00 00 02
# now requests from 10.0.0.2 are dropped in the kernel
for i in 1 2 3; do sudo ip netns exec test curl -s -m 3 -o /dev/null http://10.0.0.1:8000/; echo "exit: $?"; done   # exit: 28
sudo bpftool map dump pinned /sys/fs/bpf/ddos_maps/stats  # per-CPU values; key 0 pass, 1 drop_blocklist, 2 drop_ratelimit
```

Stop the controller (Ctrl+C) before unblocking, otherwise it blocks again at the next forced flow. Then:

```bash
sudo bpftool map delete pinned /sys/fs/bpf/ddos_maps/blocklist key hex 0a 00 00 02
sudo ip netns exec test curl -s -m 3 -o /dev/null http://10.0.0.1:8000/; echo "exit: $?"                            # exit: 0
```

## 3. Task 3: dashboard

Live, together with the controller of 2c/2d (both use `events.jsonl` in `lab4/`):

```bash
cd "$REPO/lab4"
sudo python3 dashboard.py          # open http://127.0.0.1:5000
```

The page reads the event log and the kernel maps (blocklist, counters). Block/Unblock write to
`/sys/fs/bpf/ddos_maps/blocklist`; 10.0.0.1 is protected.

To look at our recorded run, use a copy (Block/Unblock append to the event file):

```bash
cd "$REPO/lab4"
cp events_sample.jsonl /tmp/replay.jsonl && sudo python3 dashboard.py --events /tmp/replay.jsonl
```

The flow table, verdicts, decision times and activity log come from the recording; the blocklist, XDP counters and
"attached" status always come from the current kernel.

## 4. Task 4: Docker

```bash
sudo docker network create lab-net
sudo docker run -d   --name nginx-server  --network lab-net -p 8080:80 nginx
sudo docker run -d   --name apache-server --network lab-net -p 8081:80 httpd
sudo docker run -dit --name client        --network lab-net alpine sh
sudo docker exec client ping -c 3 nginx-server      # 0 % loss
sudo docker exec client ping -c 3 apache-server     # 0 % loss
NGINX_IP=$(sudo docker inspect -f '{{(index .NetworkSettings.Networks "lab-net").IPAddress}}' nginx-server)
sudo docker exec client ping -c 2 "$NGINX_IP"       # 0 % loss

# isolation: a container on another network
sudo docker network create other-net
sudo docker run -dit --name outsider --network other-net alpine sh
sudo docker exec outsider ping -c 2 -W 2 nginx-server     # ping: bad address 'nginx-server'
sudo docker exec outsider ping -c 2 -W 2 "$NGINX_IP"      # 100 % loss

# the same deployment with Compose
sudo docker rm -f nginx-server apache-server client outsider
sudo docker network rm lab-net other-net
cd "$REPO/lab4" && sudo docker compose up -d && sudo docker compose ps -a
```

## Clean up

```bash
cd "$REPO/lab4" && sudo docker compose down
sudo bpftool net detach xdpgeneric dev veth0; sudo rm -rf /sys/fs/bpf/ddos_prog /sys/fs/bpf/ddos_maps
pkill -f "http.server 8000 --bind 10.0.0.1"; sudo ip netns del test
```
