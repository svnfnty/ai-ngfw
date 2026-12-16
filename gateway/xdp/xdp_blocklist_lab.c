// SPDX-License-Identifier: GPL-2.0
// AI-NGFW Phase 10 Research Program: Early IPv4 Blocklist Drop via eBPF/XDP.
// Inspects L2/L3 headers before sk_buff allocation; falls back to XDP_PASS for non-IPv4 or unlisted IPs.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);    // IPv4 source address in network byte order
    __type(value, __u64);  // Dropped packet counter
} xdp_ipv4_blocklist SEC(".maps");

SEC("xdp")
int ai_ngfw_xdp_filter(struct xdp_md *ctx)
{
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        return XDP_PASS;
    }

    if (eth->h_proto != bpf_htons(ETH_P_IP)) {
        return XDP_PASS;
    }

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end) {
        return XDP_PASS;
    }

    __u32 src_ip = ip->saddr;
    __u64 *drop_count = bpf_map_lookup_elem(&xdp_ipv4_blocklist, &src_ip);
    if (drop_count) {
        __sync_fetch_and_add(drop_count, 1);
        return XDP_DROP;
    }

    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";

