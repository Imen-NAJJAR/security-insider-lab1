#!/bin/bash
cd "$(dirname "$0")"   # run from anywhere: ./start_lab.sh

# Sets up the Lab 4 Task 2 test bed and loads our XDP filter (see README.md, step 2a).

# 1. remove leftovers from an earlier run
sudo bpftool net detach xdpgeneric dev veth0 2>/dev/null
sudo rm -rf /sys/fs/bpf/ddos_prog /sys/fs/bpf/ddos_maps
sudo xdp-filter unload veth0 2>/dev/null
sudo ip netns del test 2>/dev/null
sudo ip link del veth0 2>/dev/null
pkill -f "http.server 8000 --bind 10.0.0.1" 2>/dev/null

# 2. virtual network
sudo ip netns add test
sudo ip link add veth0 type veth peer name veth1
sudo ip link set veth1 netns test
sudo ip addr add 10.0.0.1/24 dev veth0
sudo ip link set veth0 up
sudo ip netns exec test ip addr add 10.0.0.2/24 dev veth1
sudo ip netns exec test ip link set veth1 up
sudo ip netns exec test ip link set lo up

# 3. load our XDP program, pin its maps, attach it to veth0 in generic (skb) mode
sudo mkdir -p /sys/fs/bpf/ddos_maps
sudo bpftool prog load xdp_ddos_filter.o /sys/fs/bpf/ddos_prog type xdp pinmaps /sys/fs/bpf/ddos_maps \
  || { echo "ERROR: loading xdp_ddos_filter.o failed"; exit 1; }
sudo bpftool net attach xdpgeneric pinned /sys/fs/bpf/ddos_prog dev veth0 \
  || { echo "ERROR: attaching the XDP program to veth0 failed"; exit 1; }

# 4. web server for the normal traffic
nohup python3 -m http.server 8000 --bind 10.0.0.1 >/dev/null 2>&1 &
sleep 1
pgrep -f "http.server 8000 --bind 10.0.0.1" >/dev/null || { echo "ERROR: web server did not start"; exit 1; }

# 5. checks
ip link show veth0 | grep -o "xdpgeneric" || { echo "ERROR: no XDP program on veth0"; exit 1; }
for m in blocklist rate_map stats; do sudo test -e /sys/fs/bpf/ddos_maps/$m || { echo "ERROR: map $m not pinned"; exit 1; }; done
sudo ls /sys/fs/bpf/ddos_maps
ping -c 2 10.0.0.2