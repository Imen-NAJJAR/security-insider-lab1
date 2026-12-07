#!/bin/bash
# Lab 4 Task 1: the example commands of xdp-filter and xdpdump on a virtual test bed.
# Run as root on Linux with xdp-tools installed:   sudo ./run_task1.sh  |& tee output/task1.log
# Test bed: host side veth0 = 10.0.0.1 (XDP attached here), namespace "test" with veth1 = 10.0.0.2.
# Only ping and curl are used as traffic. No attack tool.
set -u
cd "$(dirname "$0")"
OUT=output; mkdir -p "$OUT"
step() { printf '\n===== %s =====\n' "$*"; }
FAIL=0; expect() { [ "$1" = "$2" ] || { echo "UNEXPECTED: $3 (got $1, expected $2)"; FAIL=1; }; }
in_ns() { ip netns exec test "$@"; }

step "0. clean up and build the test bed"
xdp-filter unload veth0 2>/dev/null
ip netns del test 2>/dev/null; ip link del veth0 2>/dev/null; pkill -f "http.server 8000 --bind 10.0.0.1" 2>/dev/null
ip netns add test
ip link add veth0 type veth peer name veth1
ip link set veth1 netns test
ip addr add 10.0.0.1/24 dev veth0 && ip link set veth0 up
in_ns ip addr add 10.0.0.2/24 dev veth1 && in_ns ip link set veth1 up && in_ns ip link set lo up
(python3 -m http.server 8000 --bind 10.0.0.1 >/dev/null 2>&1 &) ; sleep 1
ip -br addr show veth0; in_ns ip -br addr show veth1
in_ns ping -c 2 -W 1 10.0.0.1 | tail -2

step "1. xdp-filter load (default policy allow) and status"
xdp-filter load --mode skb veth0 || { echo "ERROR: xdp-filter load failed"; exit 1; }
xdp-filter status

step "2. block one source IP: xdp-filter ip 10.0.0.2 --mode src"
xdp-filter ip 10.0.0.2 --mode src
in_ns ping -c 3 -W 1 10.0.0.1 | tail -2
xdp-filter status | sed -n '/Filtered IP/,/Filtered MAC/p'

step "3. remove the rule (-r): traffic passes again"
xdp-filter ip 10.0.0.2 --mode src --remove
in_ns ping -c 3 -W 1 10.0.0.1 | tail -2

step "4. block a destination port: xdp-filter port 8000 (ping still works)"
xdp-filter port 8000
in_ns curl -s -m 3 -o /dev/null -w "curl http_code=%{http_code}\n" http://10.0.0.1:8000/; rc=$?; echo "curl exit: $rc"; expect $rc 28 "port 8000 should be blocked"
in_ns ping -c 2 -W 1 10.0.0.1 | tail -2
xdp-filter status | sed -n '/Filtered ports/,/Filtered IP/p'
xdp-filter port 8000 --remove
in_ns curl -s -m 3 -o /dev/null -w "curl http_code=%{http_code}\n" http://10.0.0.1:8000/; rc=$?; echo "curl exit: $rc"; expect $rc 0 "port 8000 should be open again"

step "5. block a MAC address: xdp-filter ether <MAC of veth1> --mode src"
MAC=$(in_ns cat /sys/class/net/veth1/address); echo "veth1 MAC = $MAC"
xdp-filter ether "$MAC" --mode src
in_ns ping -c 2 -W 1 10.0.0.1 | tail -2
xdp-filter ether "$MAC" --mode src --remove

step "6. xdp-filter poll: live counters while 10.0.0.2 is blocked"
xdp-filter ip 10.0.0.2 --mode src
(in_ns ping -c 6 -i 0.5 -W 1 10.0.0.1 >/dev/null &)
timeout -s INT 4 stdbuf -oL xdp-filter poll --interval 1000
xdp-filter ip 10.0.0.2 --mode src --remove

step "7. xdpdump -D: interfaces and attached XDP programs"
xdpdump -D

step "8. xdpdump --rx-capture entry,exit: see the verdict of each packet"
xdp-filter ip 10.0.0.2 --mode src
(sleep 1; in_ns ping -c 2 -W 1 10.0.0.1 >/dev/null) &
timeout -s INT 5 stdbuf -oL xdpdump -i veth0 --rx-capture entry,exit 2>&1
wait
xdp-filter ip 10.0.0.2 --mode src --remove

step "9. xdpdump -w: write a pcap and read it with tcpdump"
(sleep 1; in_ns ping -c 3 -W 1 10.0.0.1 >/dev/null) &
timeout -s INT 6 xdpdump -i veth0 -w "$OUT/xdpdump_capture.pcap" 2>&1
wait
tcpdump -nr "$OUT/xdpdump_capture.pcap" 2>/dev/null

step "10. deny policy: only listed addresses pass (an allowlist)"
xdp-filter unload veth0
xdp-filter load --mode skb --policy deny veth0 || { echo "ERROR: xdp-filter load (deny) failed"; exit 1; }
in_ns ping -c 2 -W 1 10.0.0.1 | tail -2
xdp-filter ip 10.0.0.2 --mode src
ip neigh flush dev veth0; in_ns ip neigh flush dev veth1
echo "-- 10.0.0.2 allowlisted, ARP caches flushed: xdp-filter also checks the ARP sender IP, so ARP and ping pass"
in_ns ping -c 2 -W 1 10.0.0.1 | tail -2
echo "-- verdict trace with flushed ARP caches (42-byte packets = ARP, ethertype 0806)"
ip neigh flush dev veth0; in_ns ip neigh flush dev veth1
(sleep 1; in_ns ping -c 1 -W 1 10.0.0.1 >/dev/null) &
timeout -s INT 4 stdbuf -oL xdpdump -i veth0 --rx-capture entry,exit -x 2>&1 | grep -E "@exit|0x0000" | awk 'NR%3!=0'
wait
xdp-filter status | sed -n '/Aggregate/,/XDP_PASS/p'

step "11. clean up"
xdp-filter unload veth0
ip netns del test; ip link del veth0 2>/dev/null; pkill -f "http.server 8000 --bind 10.0.0.1"
[ $FAIL -eq 0 ] || { echo "FAILED: see UNEXPECTED lines above"; exit 1; }
echo done
