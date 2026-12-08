// SPDX-License-Identifier: GPL-2.0
/*
 * Lab 3 - Task 4: a small XDP filter against DDoS traffic
 * (used unchanged in Lab 4: realtime_xdp.py fills the blocklist map)
 *
 * For every IPv4 packet that arrives on the interface, BEFORE the Linux network stack sees it:
 *   1. Blocklist  : if the source IP is in the map "blocklist"          -> XDP_DROP
 *   2. Rate limit : if the source IP sends more than RATE_LIMIT_PPS
 *                   packets in one second                               -> XDP_DROP
 *   3. Otherwise                                                        -> XDP_PASS
 * The map "stats" counts how many packets were passed / dropped.
 *
 * Compile:
 *   clang -O2 -g -target bpf -I/usr/include/$(uname -m)-linux-gnu \
 *         -c xdp_ddos_filter.c -o xdp_ddos_filter.o
 */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define RATE_LIMIT_PPS 1000              /* max packets per second per source IP */
#define ONE_SECOND_NS  1000000000ULL

/* Source IPs to drop. Key = IPv4 address (network byte order), value unused. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10000);
	__type(key, __u32);
	__type(value, __u8);
} blocklist SEC(".maps");

/* Packet counter per source IP for the rate limit (LRU: old IPs are evicted automatically). */
struct rate {
	__u64 window_start;   /* start of the current 1-second window (ns) */
	__u64 packets;        /* packets seen in this window */
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u32);
	__type(value, struct rate);
} rate_map SEC(".maps");

/* Statistics: index 0 = passed, 1 = dropped by blocklist, 2 = dropped by rate limit. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 3);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

enum { STAT_PASS = 0, STAT_DROP_BLOCKLIST = 1, STAT_DROP_RATELIMIT = 2 };

static __always_inline void count(__u32 idx)
{
	__u64 *value = bpf_map_lookup_elem(&stats, &idx);
	if (value)
		*value += 1;            /* per-CPU map: no lock needed */
}

SEC("xdp")
int xdp_ddos_filter(struct xdp_md *ctx)
{
	void *data     = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;

	/* Ethernet header. The verifier requires this bounds check before any read. */
	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return XDP_PASS;
	if (eth->h_proto != bpf_htons(ETH_P_IP))
		return XDP_PASS;        /* not IPv4 (IPv6, ARP, ...): let it through */

	/* IPv4 header */
	struct iphdr *ip = (void *)(eth + 1);
	if ((void *)(ip + 1) > data_end)
		return XDP_PASS;

	__u32 src = ip->saddr;

	/* 1. Blocklist */
	if (bpf_map_lookup_elem(&blocklist, &src)) {
		count(STAT_DROP_BLOCKLIST);
		return XDP_DROP;
	}

	/* 2. Rate limit per source IP (fixed 1-second window) */
	__u64 now = bpf_ktime_get_ns();
	struct rate *r = bpf_map_lookup_elem(&rate_map, &src);
	if (!r) {
		struct rate first = { .window_start = now, .packets = 1 };
		bpf_map_update_elem(&rate_map, &src, &first, BPF_ANY);
	} else {
		if (now - r->window_start > ONE_SECOND_NS) {
			r->window_start = now;     /* new second: start counting again */
			r->packets = 0;
		}
		__sync_fetch_and_add(&r->packets, 1);
		if (r->packets > RATE_LIMIT_PPS) {
			count(STAT_DROP_RATELIMIT);
			return XDP_DROP;
		}
	}

	/* 3. Normal packet */
	count(STAT_PASS);
	return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
