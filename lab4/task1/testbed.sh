#!/bin/bash
# Build the Task 1 test bed (same as step 0 of run_task1.sh): veth0 10.0.0.1 <-> namespace test, veth1 10.0.0.2
xdp-filter unload veth0 2>/dev/null; ip netns del test 2>/dev/null; ip link del veth0 2>/dev/null; pkill -f "http.server 8000 --bind 10.0.0.1" 2>/dev/null
ip netns add test && ip link add veth0 type veth peer name veth1 && ip link set veth1 netns test
ip addr add 10.0.0.1/24 dev veth0 && ip link set veth0 up
ip netns exec test sh -c 'ip addr add 10.0.0.2/24 dev veth1; ip link set veth1 up; ip link set lo up'
(python3 -m http.server 8000 --bind 10.0.0.1 >/dev/null 2>&1 &); sleep 1
