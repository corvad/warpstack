// SPDX-License-Identifier: MIT
// Self-contained XDP fast path for plain 48-byte NTPv1-v4 client requests (IPv4 + IPv6).
// NTS (>48B), self-checks, unsynced state, and all non-NTP traffic return XDP_PASS.

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef long long __s64;

#define SEC(name) __attribute__((section(name), used))
#define __always_inline inline __attribute__((always_inline))

#define XDP_DROP 1
#define XDP_PASS 2
#define XDP_TX   3

#define ETH_P_IP   0x0800
#define ETH_P_IPV6 0x86DD
#define IPPROTO_UDP 17

#define BPF_MAP_TYPE_ARRAY        2
#define BPF_MAP_TYPE_PERCPU_ARRAY 6

#define RL_SLOTS      65536
#define SAMPLE_SLOTS  1024
#define SAMPLE_MASK   (SAMPLE_SLOTS - 1)
#define SAMPLE_STRIDE 16

#define NTP_EPOCH_OFFSET 2208988800ULL

struct xdp_md {
	__u32 data;
	__u32 data_end;
	__u32 data_meta;
	__u32 ingress_ifindex;
	__u32 rx_queue_index;
	__u32 egress_ifindex;
};

struct bpf_map_def {
	__u32 type;
	__u32 key_size;
	__u32 value_size;
	__u32 max_entries;
	__u32 map_flags;
};

struct ethhdr {
	__u8  h_dest[6];
	__u8  h_source[6];
	__u16 h_proto;
} __attribute__((packed));

struct iphdr {
	__u8  ihl_version;
	__u8  tos;
	__u16 tot_len;
	__u16 id;
	__u16 frag_off;
	__u8  ttl;
	__u8  protocol;
	__u16 check;
	__u32 saddr;
	__u32 daddr;
} __attribute__((packed));

struct ipv6hdr {
	__u32 ver_tc_flow;
	__u16 payload_len;
	__u8  nexthdr;
	__u8  hop_limit;
	__u32 saddr[4];
	__u32 daddr[4];
} __attribute__((packed));

struct udphdr {
	__u16 source;
	__u16 dest;
	__u16 len;
	__u16 check;
} __attribute__((packed));

// Shared with Go (little-endian, 96 bytes).
struct ntp_cfg {
	__u32 enabled;
	__u32 synced;
	__u8  leap;
	__u8  stratum;
	__u16 port;           // network byte order
	__u32 v4_addr;        // network byte order (0 if unset)
	__u32 v6_addr[4];     // network byte order (all 0 if unset)
	__u32 root_delay;     // network byte order
	__u32 root_disp;      // network byte order
	__u32 ref_id;         // network byte order
	__u32 ref_ts_sec;     // network byte order
	__u32 ref_ts_frac;    // network byte order
	__u32 has_v6;
	__s64 tai_offset_ns;  // CLOCK_TAI - CLOCK_REALTIME in ns
	__u64 rl_interval;    // ns
	__u64 rl_slack;       // ns
	__u64 last_update_ns; // CLOCK_MONOTONIC ns from userspace
	__u64 rl_seed;        // per-boot random odd hash seed
};

#define STAT_REQUESTS 0
#define STAT_REPLIES  1
#define STAT_LIMITED  2
#define STAT_INVALID  3
#define STAT_MAX      4

struct rl_slot {
	__u64 key;
	__u64 next;
};

struct geo_sample {
	__u64 seq;
	__u8  family; // 4 or 6
	__u8  pad[7];
	__u32 addr[4];
};

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;
static __s64 (*bpf_csum_diff)(__u32 *from, __u32 from_size, __u32 *to, __u32 to_size, __u32 seed) = (void *)28;
static __u64 (*bpf_ktime_get_tai_ns)(void) = (void *)208;

SEC("maps")
struct bpf_map_def cfg_map = {
	.type        = BPF_MAP_TYPE_ARRAY,
	.key_size    = sizeof(__u32),
	.value_size  = sizeof(struct ntp_cfg),
	.max_entries = 1,
};

SEC("maps")
struct bpf_map_def stats_map = {
	.type        = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size    = sizeof(__u32),
	.value_size  = sizeof(__u64),
	.max_entries = STAT_MAX,
};

SEC("maps")
struct bpf_map_def rl_map = {
	.type        = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size    = sizeof(__u32),
	.value_size  = sizeof(struct rl_slot),
	.max_entries = RL_SLOTS,
};

SEC("maps")
struct bpf_map_def sample_map = {
	.type        = BPF_MAP_TYPE_ARRAY,
	.key_size    = sizeof(__u32),
	.value_size  = sizeof(struct geo_sample),
	.max_entries = SAMPLE_SLOTS,
};

SEC("maps")
struct bpf_map_def sample_seq_map = {
	.type        = BPF_MAP_TYPE_ARRAY,
	.key_size    = sizeof(__u32),
	.value_size  = sizeof(__u64),
	.max_entries = 1,
};

static __always_inline __u16 bswap16(__u16 v) {
	return (__u16)((v >> 8) | (v << 8));
}

static __always_inline __u32 bswap32(__u32 v) {
	return ((v & 0x000000ffU) << 24) |
	       ((v & 0x0000ff00U) << 8)  |
	       ((v & 0x00ff0000U) >> 8)  |
	       ((v & 0xff000000U) >> 24);
}

static __always_inline __u16 csum_fold(__u32 sum) {
	sum = (sum & 0xffff) + (sum >> 16);
	sum = (sum & 0xffff) + (sum >> 16);
	return (__u16)(~sum);
}

static __always_inline int rate_allow(__u64 key, __u64 seed, __u64 now_ns, __u64 interval, __u64 slack) {
	__u64 h = (key ^ seed) * (seed | 1ULL);
	h ^= h >> 33;
	h *= 0xff51afd7ed558ccdULL;
	__u32 idx = (__u32)(h >> 48);
	struct rl_slot *s = bpf_map_lookup_elem(&rl_map, &idx);
	if (!s)
		return 1;
	__u64 next = s->next;
	if (next < now_ns) {
		s->key = key;
		next = now_ns;
	} else if (s->key != key) {
		// Active slot occupied by another key: do not grant a free burst reset.
		s->key = key;
	}
	if (next - now_ns > slack)
		return 0;
	s->next = next + interval;
	return 1;
}

static __always_inline void record_sample(__u8 family, const __u32 *addr) {
	__u32 zero = 0;
	__u64 *seqp = bpf_map_lookup_elem(&sample_seq_map, &zero);
	if (!seqp)
		return;
	__u64 seq = __sync_fetch_and_add(seqp, 1) + 1;
	__u32 idx = (__u32)(seq & SAMPLE_MASK);
	struct geo_sample *g = bpf_map_lookup_elem(&sample_map, &idx);
	if (!g)
		return;
	g->family = family;
	g->addr[0] = addr[0];
	if (family == 6) {
		g->addr[1] = addr[1];
		g->addr[2] = addr[2];
		g->addr[3] = addr[3];
	}
	*(volatile __u64 *)&g->seq = seq;
}

static __always_inline void fill_ntp_reply(__u8 *ntp, const struct ntp_cfg *cfg, __u8 ver, __u8 poll, __u64 utc_ns) {
	__u32 tx0 = *(__u32 *)(ntp + 40);
	__u32 tx1 = *(__u32 *)(ntp + 44);

	ntp[0] = (__u8)((cfg->leap << 6) | (ver << 3) | 4);
	ntp[1] = cfg->stratum;
	ntp[2] = poll;
	ntp[3] = (__u8)(-20);

	*(__u32 *)(ntp + 4)  = cfg->root_delay;
	*(__u32 *)(ntp + 8)  = cfg->root_disp;
	*(__u32 *)(ntp + 12) = cfg->ref_id;
	*(__u32 *)(ntp + 16) = cfg->ref_ts_sec;
	*(__u32 *)(ntp + 20) = cfg->ref_ts_frac;
	*(__u32 *)(ntp + 24) = tx0;
	*(__u32 *)(ntp + 28) = tx1;

	__u64 sec = utc_ns / 1000000000ULL;
	__u64 nsec = utc_ns - sec * 1000000000ULL;
	__u32 ntp_sec = bswap32((__u32)(sec + NTP_EPOCH_OFFSET));
	__u32 ntp_frac = bswap32((__u32)((nsec << 32) / 1000000000ULL));

	*(__u32 *)(ntp + 32) = ntp_sec;
	*(__u32 *)(ntp + 36) = ntp_frac;
	*(__u32 *)(ntp + 40) = ntp_sec;
	*(__u32 *)(ntp + 44) = ntp_frac;
}

static __always_inline __u64 inc_stat(__u32 key) {
	__u64 *v = bpf_map_lookup_elem(&stats_map, &key);
	if (!v)
		return 0;
	__u64 n = *v + 1;
	*v = n;
	return n;
}

static __always_inline int handle_v4(struct ethhdr *eth, void *data_end, const struct ntp_cfg *cfg, __u64 mono_ns) {
	struct iphdr *ip4 = (void *)(eth + 1);
	if ((void *)(ip4 + 1) > data_end)
		return XDP_PASS;
	if ((ip4->ihl_version >> 4) != 4 || (ip4->ihl_version & 0x0f) != 5 || ip4->protocol != IPPROTO_UDP)
		return XDP_PASS;
	if (ip4->frag_off & bswap16(0x3fff))
		return XDP_PASS;
	if (ip4->tot_len != bswap16(76))
		return XDP_PASS;
	if (cfg->v4_addr == 0 || ip4->daddr != cfg->v4_addr)
		return XDP_PASS;

	struct udphdr *udp = (void *)(ip4 + 1);
	if ((void *)(udp + 1) > data_end)
		return XDP_PASS;
	if (udp->dest != cfg->port || udp->len != bswap16(56))
		return XDP_PASS;

	__u8 *ntp = (__u8 *)(udp + 1);
	if ((void *)(ntp + 48) > data_end)
		return XDP_PASS;

	__u8 first_octet = (__u8)(ip4->saddr & 0xff);
	if ((eth->h_source[0] & 1) || ip4->saddr == ip4->daddr || first_octet == 0 || first_octet == 127 || first_octet >= 224)
		return XDP_DROP;

	__u8 ver = (ntp[0] >> 3) & 7;
	__u8 mode = ntp[0] & 7;
	if (mode != 3 && !(mode == 0 && ver == 1))
		return XDP_PASS;

	__u64 reqs = inc_stat(STAT_REQUESTS);
	if (ver < 1 || ver > 4 || udp->source == 0) {
		inc_stat(STAT_INVALID);
		return XDP_DROP;
	}

	__u64 rl_key = (__u64)bswap32(ip4->saddr);
	if (!rate_allow(rl_key, cfg->rl_seed, mono_ns, cfg->rl_interval, cfg->rl_slack)) {
		inc_stat(STAT_LIMITED);
		return XDP_DROP;
	}

	if ((reqs & (SAMPLE_STRIDE - 1)) == 0) {
		__u32 src[4] = {ip4->saddr, 0, 0, 0};
		record_sample(4, src);
	}

	__u64 tai_ns = bpf_ktime_get_tai_ns();
	__s64 utc_signed = (__s64)tai_ns - cfg->tai_offset_ns;
	if (utc_signed <= 0)
		return XDP_PASS;

	fill_ntp_reply(ntp, cfg, ver, ntp[2], (__u64)utc_signed);

	__u8 tmp_mac[6];
#pragma unroll
	for (int i = 0; i < 6; i++) {
		tmp_mac[i] = eth->h_dest[i];
		eth->h_dest[i] = eth->h_source[i];
		eth->h_source[i] = tmp_mac[i];
	}

	__u16 tmp_port = udp->source;
	udp->source = udp->dest;
	udp->dest = tmp_port;
	udp->check = 0;

	__u32 tmp_ip = ip4->saddr;
	ip4->saddr = ip4->daddr;
	ip4->daddr = tmp_ip;
	ip4->ttl = 64;
	ip4->check = 0;
	__s64 ip_csum = bpf_csum_diff(0, 0, (__u32 *)ip4, 20, 0);
	if (ip_csum < 0)
		return XDP_PASS;
	ip4->check = csum_fold((__u32)ip_csum);

	__u32 pseudo = (ip4->saddr & 0xffff) + (ip4->saddr >> 16) +
	               (ip4->daddr & 0xffff) + (ip4->daddr >> 16) +
	               bswap16(IPPROTO_UDP) + udp->len;
	__s64 udp_csum = bpf_csum_diff(0, 0, (__u32 *)udp, 56, pseudo);
	if (udp_csum < 0)
		return XDP_PASS;
	__u16 uc = csum_fold((__u32)udp_csum);
	udp->check = uc ? uc : 0xffff;

	inc_stat(STAT_REPLIES);
	return XDP_TX;
}

static __always_inline int handle_v6(struct ethhdr *eth, void *data_end, const struct ntp_cfg *cfg, __u64 mono_ns) {
	struct ipv6hdr *ip6 = (void *)(eth + 1);
	if ((void *)(ip6 + 1) > data_end)
		return XDP_PASS;
	if (((*(__u8 *)ip6) >> 4) != 6 || ip6->nexthdr != IPPROTO_UDP || !cfg->has_v6)
		return XDP_PASS;
	if (ip6->payload_len != bswap16(56))
		return XDP_PASS;
	if (ip6->daddr[0] != cfg->v6_addr[0] || ip6->daddr[1] != cfg->v6_addr[1] ||
	    ip6->daddr[2] != cfg->v6_addr[2] || ip6->daddr[3] != cfg->v6_addr[3])
		return XDP_PASS;

	struct udphdr *udp = (void *)(ip6 + 1);
	if ((void *)(udp + 1) > data_end)
		return XDP_PASS;
	if (udp->dest != cfg->port || udp->len != bswap16(56))
		return XDP_PASS;

	__u8 *ntp = (__u8 *)(udp + 1);
	if ((void *)(ntp + 48) > data_end)
		return XDP_PASS;

	if ((eth->h_source[0] & 1) || ((ip6->saddr[0] & 0xff) == 0xff))
		return XDP_DROP;
	if (ip6->saddr[0] == ip6->daddr[0] && ip6->saddr[1] == ip6->daddr[1] &&
	    ip6->saddr[2] == ip6->daddr[2] && ip6->saddr[3] == ip6->daddr[3])
		return XDP_DROP;
	if (ip6->saddr[0] == 0 && ip6->saddr[1] == 0 && ip6->saddr[2] == 0 &&
	    (ip6->saddr[3] == 0 || ip6->saddr[3] == bswap32(1)))
		return XDP_DROP;

	__u8 ver = (ntp[0] >> 3) & 7;
	__u8 mode = ntp[0] & 7;
	if (mode != 3 && !(mode == 0 && ver == 1))
		return XDP_PASS;

	__u64 reqs = inc_stat(STAT_REQUESTS);
	if (ver < 1 || ver > 4 || udp->source == 0) {
		inc_stat(STAT_INVALID);
		return XDP_DROP;
	}

	__u64 hi = ((__u64)bswap32(ip6->saddr[0]) << 32) | (__u64)bswap32(ip6->saddr[1]);
	__u64 rl_key = (hi >> 8) | (1ULL << 63);
	if (!rate_allow(rl_key, cfg->rl_seed, mono_ns, cfg->rl_interval, cfg->rl_slack)) {
		inc_stat(STAT_LIMITED);
		return XDP_DROP;
	}

	if ((reqs & (SAMPLE_STRIDE - 1)) == 0) {
		__u32 src[4] = {ip6->saddr[0], ip6->saddr[1], ip6->saddr[2], ip6->saddr[3]};
		record_sample(6, src);
	}

	__u64 tai_ns = bpf_ktime_get_tai_ns();
	__s64 utc_signed = (__s64)tai_ns - cfg->tai_offset_ns;
	if (utc_signed <= 0)
		return XDP_PASS;

	fill_ntp_reply(ntp, cfg, ver, ntp[2], (__u64)utc_signed);

	__u8 tmp_mac[6];
#pragma unroll
	for (int i = 0; i < 6; i++) {
		tmp_mac[i] = eth->h_dest[i];
		eth->h_dest[i] = eth->h_source[i];
		eth->h_source[i] = tmp_mac[i];
	}

	__u16 tmp_port = udp->source;
	udp->source = udp->dest;
	udp->dest = tmp_port;
	udp->check = 0;

#pragma unroll
	for (int i = 0; i < 4; i++) {
		__u32 t = ip6->saddr[i];
		ip6->saddr[i] = ip6->daddr[i];
		ip6->daddr[i] = t;
	}
	ip6->hop_limit = 64;

	__u32 pseudo = bswap16(IPPROTO_UDP) + udp->len;
	__s64 csum = bpf_csum_diff(0, 0, ip6->saddr, 32, pseudo);
	if (csum < 0)
		return XDP_PASS;
	csum = bpf_csum_diff(0, 0, (__u32 *)udp, 56, (__u32)csum);
	if (csum < 0)
		return XDP_PASS;
	__u16 uc = csum_fold((__u32)csum);
	udp->check = uc ? uc : 0xffff;

	inc_stat(STAT_REPLIES);
	return XDP_TX;
}

SEC("xdp")
int ntp_xdp(struct xdp_md *ctx) {
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return XDP_PASS;

	__u16 proto = bswap16(eth->h_proto);
	if (proto != ETH_P_IP && proto != ETH_P_IPV6)
		return XDP_PASS;

	__u32 zero = 0;
	struct ntp_cfg *cfg = bpf_map_lookup_elem(&cfg_map, &zero);
	if (!cfg || !cfg->enabled || !cfg->synced)
		return XDP_PASS;

	__u64 mono_ns = bpf_ktime_get_ns();
	if (cfg->last_update_ns == 0 || mono_ns < cfg->last_update_ns || mono_ns - cfg->last_update_ns > 15000000000ULL)
		return XDP_PASS;

	if (proto == ETH_P_IP)
		return handle_v4(eth, data_end, cfg, mono_ns);
	return handle_v6(eth, data_end, cfg, mono_ns);
}

SEC("license")
char _license[] = "GPL";
