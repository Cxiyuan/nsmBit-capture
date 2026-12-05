// XDP capture and symmetric-filter program for nsmBit.
//
// Contract:
//   * always return XDP_PASS; mirrored traffic is never dropped or modified;
//   * copy at most `snaplen` bytes of the original L2 frame (VLAN/QinQ tags
//     included) into a ring buffer entry;
//   * when the ring buffer is full, drop only the copy and increment a
//     per-CPU counter. Traffic keeps flowing;
//   * when the stage-4 veth filter is enabled, the same pass parses Ethernet/
//     VLAN/QinQ -> IPv4/IPv6 -> ports, evaluates the bidirectional stateless
//     symmetric rule with an LPM trie (networks) and arrays (ports/protos),
//     and records the match bit/category in the ring record. The original
//     packet is still passed; only the userspace copy is filtered.
//
// The object is compiled for the generic `bpf` target by src/build.rs with
// clang -O2 -g. BTF is emitted so aya can discover the map definitions and
// libbpf can load the same object.

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

#define XDP_PASS 2

#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_PERCPU_ARRAY 6
#define BPF_MAP_TYPE_LPM_TRIE 11
#define BPF_MAP_TYPE_RINGBUF 27

/* LPM tries require preallocation to be disabled. */
#define BPF_F_NO_PREALLOC 1

#define DEFAULT_SNAPLEN 9000
#define MAX_CAPTURE_BYTES 65535

/* The ring buffer capacity is fixed when the map is created, so the stage-1
 * CLI loads one of several pre-built objects, each compiled with a different
 * RING_BUFFER_BYTES value (see src/build.rs):
 *
 *   - 8 MiB  is the stage-0 probe default (kept byte-for-byte compatible with
 *            the committed contract tests);
 *   - 64 MiB is the stage-1 production default;
 *   - 128 MiB is the larger configurable size and the hard cap.
 *
 * RING_BUFFER_BYTES may be overridden with -D at compile time; the #ifndef
 * keeps the stage-0 object on its original 8 MiB default. */
#ifndef RING_BUFFER_BYTES
#define RING_BUFFER_BYTES 8388608
#endif
#define STAGE1_RING_BUFFER_BYTES 67108864
#define RING_BUFFER_BYTES_MAX 134217728

/* bpf_ringbuf_reserve() requires a compile-time constant size
 * (ARG_CONST_ALLOC_SIZE_OR_ZERO). Two constant reservation sizes cover the
 * realistic cases: frames up to CAPTURE_INLINE_BYTES use a 2 KiB slot; larger
 * frames (jumbo / unusual MTU) use a maximum-size slot. */
#define CAPTURE_INLINE_BYTES 2048

#define MAX_VLAN_TAGS 2
#define MAX_IPV6_EXT_HEADERS 8

#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD
#define ETH_P_8021Q 0x8100
#define ETH_P_8021AD 0x88A8
#define ETH_P_8021Q_OLD 0x9100

#define IPPROTO_TCP 6
#define IPPROTO_UDP 17
#define IPPROTO_ICMPV6 58
#define IPPROTO_NONE 59

/* filter_config.mode values (low two bits of the mode field). */
#define FILTER_MODE_DISABLED 0
#define FILTER_MODE_ALL 1
#define FILTER_MODE_SYMMETRIC 2
#define FILTER_MODE_MASK 3

/* filter_config.flags bits. */
#define CFG_ARCHIVE_ALL 4
#define CFG_NETS_V4 8
#define CFG_NETS_V6 16
#define CFG_PORTS 32
#define CFG_PROTOS 64
#define CFG_NON_IP_PASS 128
#define CFG_PARSE_FAILURE_PASS 256

/* Ring-record flags, packed in the high 8 bits of orig_len so the frozen
 * 16-byte record header does not change. Bits 0..23 keep the original frame
 * length (16 MiB is far above any XDP frame); bits 24..31 carry the match bit
 * and the category. Existing stage-0/1/2/3 objects leave these bits zero. */
#define RECORD_ORIG_LEN_MASK 16777215
#define RECORD_FLAG_SHIFT 24
#define RECORD_FLAG_MATCH 1
#define RECORD_CATEGORY_SHIFT 25

#define CAT_MATCH 0
#define CAT_NO_PORTS 1
#define CAT_FILTERED 2
#define CAT_NON_IP 3
#define CAT_PARSE_FAILURE 4

/* Per-CPU capture counters, indexed by these values. */
#define C_EVALUATED 0
#define C_PASSED 1
#define C_FILTERED 2
#define C_NON_IP 3
#define C_NON_IP_DROPPED 4
#define C_PARSE_FAILURE 5
#define C_PARSE_FAILURE_DROPPED 6
#define C_NO_PORTS 7
#define C_TRUNCATED_HEADERS 8
#define XDP_COUNTER_COUNT 9

struct xdp_md_min {
    __u32 data;
    __u32 data_end;
    __u32 data_meta;
    __u32 ingress_ifindex;
    __u32 rx_queue_index;
    __u32 egress_ifindex;
};

struct record_hdr {
    __u64 ts_ns;   /* CLOCK_MONOTONIC nanoseconds from bpf_ktime_get_ns(). */
    __u32 cap_len; /* bytes copied into this record. */
    __u32 orig_len; /* full frame length plus record flags in the high byte. */
} __attribute__((packed));

/* Rust generates `RECORD_HEADER_LEN` from this value (src/build.rs); the
 * assertion fails the C build if the packed layout ever changes. */
#define RECORD_HEADER_BYTES 16
_Static_assert(sizeof(struct record_hdr) == RECORD_HEADER_BYTES,
               "record_hdr layout changed; update RECORD_HEADER_BYTES");

struct xdp_filter_config {
    __u32 mode;
    __u32 flags;
};

/* LPM keys: the layout must match aya's `Key<K>` (prefix_len + data). */
struct lpm_key_v4 {
    __u32 prefixlen;
    __u8 addr[4];
};

struct lpm_key_v6 {
    __u32 prefixlen;
    __u8 addr[16];
};

struct l2_info {
    __u16 ethertype;
    __u32 l3_off;
};

struct pkt_info {
    __u8 family; /* 4 or 6 */
    __u8 proto;
    __u8 has_ports;
    __u16 sport;
    __u16 dport;
    __u32 l4_off;
    __u8 src[16];
    __u8 dst[16];
};

struct decision {
    __u8 send;
    __u8 category;
    __u8 truncated;
    __u8 flags_valid;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, RING_BUFFER_BYTES);
} events SEC(".maps");

/* Existing snaplen map: index 0, u32. Kept unchanged so the stage-0 libbpf
 * comparison PoC and its contract tests still work. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} config SEC(".maps");

/* Stage-4 filter configuration: mode + feature bits. Zero (disabled) for the
 * stage-0 probe and for every capture without [veth]. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct xdp_filter_config);
} filter_config SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 1024);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_key_v4);
    __type(value, __u8);
} nets_v4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 1024);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_key_v6);
    __type(value, __u8);
} nets_v6 SEC(".maps");

/* Port bitmap: index = TCP/UDP port, value 1 = monitored. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, __u8);
} ports SEC(".maps");

/* Protocol bitmap: index = IP protocol number, value 1 = monitored. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, __u8);
} protos SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, XDP_COUNTER_COUNT);
    __type(key, __u32);
    __type(value, __u64);
} counters SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} drops SEC(".maps");

static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, __u64 size, __u64 flags) = (void *)131;
static void (*bpf_ringbuf_submit)(void *data, __u64 flags) = (void *)132;
static void (*bpf_ringbuf_discard)(void *data, __u64 flags) = (void *)133;
/* BPF_FUNC_xdp_load_bytes, available since Linux 5.18. The userspace probe
 * checks the kernel version before attaching and reports a clear error on
 * older kernels instead of pretending the program works. */
static long (*bpf_xdp_load_bytes)(struct xdp_md_min *ctx, __u32 offset, void *buf,
                                  __u32 len) = (void *)189;

static __attribute__((always_inline)) void count_drop(void) {
    __u32 key = 0;
    __u64 *value = bpf_map_lookup_elem(&drops, &key);
    if (value)
        *value += 1;
}

static __attribute__((always_inline)) void count(__u32 index) {
    __u32 key = index;
    __u64 *value = bpf_map_lookup_elem(&counters, &key);
    if (value)
        *value += 1;
}

static __attribute__((always_inline)) int is_vlan(__u16 ethertype) {
    return ethertype == ETH_P_8021Q || ethertype == ETH_P_8021AD ||
           ethertype == ETH_P_8021Q_OLD;
}

/* All packet reads go through bpf_xdp_load_bytes(), so the helper, not the
 * verifier, proves every offset is inside the frame. Parsing therefore never
 * indexes a stack array with a variable offset. */
static __attribute__((always_inline)) int load_u8(struct xdp_md_min *ctx,
                                                  __u32 off, __u8 *out) {
    return bpf_xdp_load_bytes(ctx, off, out, 1) < 0 ? -1 : 0;
}

static __attribute__((always_inline)) int load_u16(struct xdp_md_min *ctx,
                                                   __u32 off, __u16 *out) {
    __u8 tmp[2];
    if (bpf_xdp_load_bytes(ctx, off, tmp, 2) < 0)
        return -1;
    *out = (__u16)(((__u16)tmp[0] << 8) | (__u16)tmp[1]);
    return 0;
}

static __attribute__((always_inline)) int load_bytes(struct xdp_md_min *ctx,
                                                     __u32 off, void *dst,
                                                     __u32 len) {
    return bpf_xdp_load_bytes(ctx, off, dst, len) < 0 ? -1 : 0;
}

static __attribute__((always_inline)) int parse_l2(struct xdp_md_min *ctx,
                                                   struct l2_info *out) {
    __u32 off = 12;
    __u16 ethertype;
    if (load_u16(ctx, off, &ethertype) != 0)
        return -1;

#pragma unroll
    for (int i = 0; i < MAX_VLAN_TAGS; i++) {
        if (!is_vlan(ethertype))
            break;
        if (load_u16(ctx, off + 4, &ethertype) != 0)
            return -1;
        off += 4;
    }
    if (is_vlan(ethertype))
        return -2; /* more than two tags */

    out->ethertype = ethertype;
    out->l3_off = off + 2;
    return 0;
}

static __attribute__((always_inline)) int parse_ipv4(
    struct xdp_md_min *ctx, __u32 off, __u32 pkt_len, struct pkt_info *out) {
    __u8 version_ihl;
    if (off > pkt_len || pkt_len - off < 20)
        return -1;
    if (load_u8(ctx, off, &version_ihl) != 0)
        return -1;
    if ((version_ihl >> 4) != 4)
        return -1;
    __u32 header_len = ((__u32)(version_ihl & 0x0f)) * 4;
    if (header_len < 20)
        return -1;
    if (off > pkt_len || pkt_len - off < header_len)
        return -1;

    __u16 total_len;
    __u16 fragment;
    __u8 proto;
    if (load_u16(ctx, off + 2, &total_len) != 0)
        return -1;
    if (total_len < header_len)
        return -1;
    if ((__u32)total_len > pkt_len - off)
        return -1;
    __u32 ip_end = off + (__u32)total_len;
    if (load_u16(ctx, off + 6, &fragment) != 0)
        return -1;
    if (load_u8(ctx, off + 9, &proto) != 0)
        return -1;
    if (load_bytes(ctx, off + 12, out->src, 4) != 0)
        return -1;
    if (load_bytes(ctx, off + 16, out->dst, 4) != 0)
        return -1;

    out->family = 4;
    out->proto = proto;
    out->has_ports = 0;

    __u32 l4 = off + header_len;
    out->l4_off = l4;
    if ((fragment & 0x1fff) == 0 &&
        (proto == IPPROTO_TCP || proto == IPPROTO_UDP) && l4 <= ip_end &&
        ip_end - l4 >= 4) {
        if (load_u16(ctx, l4, &out->sport) == 0 &&
            load_u16(ctx, l4 + 2, &out->dport) == 0)
            out->has_ports = 1;
    }
    return 0;
}

static __attribute__((always_inline)) int parse_ipv6(
    struct xdp_md_min *ctx, __u32 off, __u32 pkt_len, struct pkt_info *out) {
    if (off > pkt_len || pkt_len - off < 40)
        return -1;
    __u8 version;
    if (load_u8(ctx, off, &version) != 0)
        return -1;
    if ((version >> 4) != 6)
        return -1;

    __u8 next_header;
    __u16 payload_len;
    if (load_u8(ctx, off + 6, &next_header) != 0)
        return -1;
    if (load_u16(ctx, off + 4, &payload_len) != 0)
        return -1;
    if ((__u32)payload_len > pkt_len - off - 40)
        return -1;
    __u32 ip_end = off + 40 + (__u32)payload_len;
    if (load_bytes(ctx, off + 8, out->src, 16) != 0)
        return -1;
    if (load_bytes(ctx, off + 24, out->dst, 16) != 0)
        return -1;

    out->family = 6;
    out->proto = next_header;
    out->has_ports = 0;

    __u32 cursor = off + 40;
    __u8 fragment_seen = 0;
    __u8 fragment_first = 1;
    __u8 finished = 0;

#pragma unroll
    for (int i = 0; i < MAX_IPV6_EXT_HEADERS; i++) {
        if (next_header == IPPROTO_TCP || next_header == IPPROTO_UDP ||
            next_header == IPPROTO_ICMPV6 || next_header == IPPROTO_NONE) {
            finished = 1;
            break;
        }

        if (next_header == 0 || next_header == 43 || next_header == 60) {
            __u8 next;
            __u8 length_units;
            if (cursor > ip_end || ip_end - cursor < 2 ||
                load_u8(ctx, cursor, &next) != 0 ||
                load_u8(ctx, cursor + 1, &length_units) != 0)
                return -1;
            cursor += ((__u32)length_units + 1) * 8;
            if (cursor > ip_end)
                return -1;
            next_header = next;
        } else if (next_header == 51) {
            __u8 next;
            __u8 length_units;
            if (cursor > ip_end || ip_end - cursor < 2 ||
                load_u8(ctx, cursor, &next) != 0 ||
                load_u8(ctx, cursor + 1, &length_units) != 0)
                return -1;
            cursor += ((__u32)length_units + 2) * 4;
            if (cursor > ip_end)
                return -1;
            next_header = next;
        } else if (next_header == 44) {
            __u8 next;
            __u16 fragment;
            if (cursor > ip_end || ip_end - cursor < 8 ||
                load_u8(ctx, cursor, &next) != 0 ||
                load_u16(ctx, cursor + 2, &fragment) != 0)
                return -1;
            fragment_seen = 1;
            fragment_first = (fragment >> 3) == 0;
            cursor += 8;
            if (cursor > ip_end)
                return -1;
            next_header = next;
        } else {
            finished = 1;
            break;
        }
    }
    if (next_header == IPPROTO_TCP || next_header == IPPROTO_UDP ||
        next_header == IPPROTO_ICMPV6 || next_header == IPPROTO_NONE)
        finished = 1;
    if (!finished)
        return -1; /* more extension headers than the documented maximum */

    out->proto = next_header;
    out->l4_off = cursor;
    if ((next_header == IPPROTO_TCP || next_header == IPPROTO_UDP) &&
        (!fragment_seen || fragment_first) && cursor <= ip_end &&
        ip_end - cursor >= 4) {
        if (load_u16(ctx, cursor, &out->sport) == 0 &&
            load_u16(ctx, cursor + 2, &out->dport) == 0)
            out->has_ports = 1;
    }
    return 0;
}

static __attribute__((always_inline)) int net_v4_match(const __u8 *addr) {
    struct lpm_key_v4 key = {0};
    key.prefixlen = 32;
    __builtin_memcpy(key.addr, addr, 4);
    return bpf_map_lookup_elem(&nets_v4, &key) != 0;
}

static __attribute__((always_inline)) int net_v6_match(const __u8 *addr) {
    struct lpm_key_v6 key = {0};
    key.prefixlen = 128;
    __builtin_memcpy(key.addr, addr, 16);
    return bpf_map_lookup_elem(&nets_v6, &key) != 0;
}

static __attribute__((always_inline)) int port_match(__u16 port) {
    __u32 key = (__u32)port;
    __u8 *value = bpf_map_lookup_elem(&ports, &key);
    return value && *value;
}

static __attribute__((always_inline)) int proto_match(__u8 proto) {
    __u32 key = (__u32)proto;
    __u8 *value = bpf_map_lookup_elem(&protos, &key);
    return value && *value;
}

static __attribute__((always_inline)) void classify(
    struct xdp_md_min *ctx, const struct xdp_filter_config *cfg, __u32 snaplen,
    __u32 pkt_len, struct decision *out) {
    out->send = 1;
    out->category = CAT_MATCH;
    out->truncated = 0;
    out->flags_valid = 1;

    struct l2_info l2 = {0};
    int rc = parse_l2(ctx, &l2);
    if (rc != 0) {
        out->send = (cfg->flags & CFG_PARSE_FAILURE_PASS) ? 1 : 0;
        out->category = CAT_PARSE_FAILURE;
        return;
    }

    if (l2.ethertype != ETH_P_IP && l2.ethertype != ETH_P_IPV6) {
        out->send = (cfg->flags & CFG_NON_IP_PASS) ? 1 : 0;
        out->category = CAT_NON_IP;
        return;
    }

    struct pkt_info packet = {0};
    if (l2.ethertype == ETH_P_IP)
        rc = parse_ipv4(ctx, l2.l3_off, pkt_len, &packet);
    else
        rc = parse_ipv6(ctx, l2.l3_off, pkt_len, &packet);
    if (rc != 0) {
        out->send = (cfg->flags & CFG_PARSE_FAILURE_PASS) ? 1 : 0;
        out->category = CAT_PARSE_FAILURE;
        return;
    }

    if ((cfg->flags & CFG_PROTOS) && !proto_match(packet.proto)) {
        out->send = 0;
        out->category = CAT_FILTERED;
        return;
    }

    if (cfg->flags & (CFG_NETS_V4 | CFG_NETS_V6)) {
        int matched = 0;
        if (packet.family == 4) {
            if (cfg->flags & CFG_NETS_V4)
                matched = net_v4_match(packet.src) || net_v4_match(packet.dst);
        } else {
            if (cfg->flags & CFG_NETS_V6)
                matched = net_v6_match(packet.src) || net_v6_match(packet.dst);
        }
        if (!matched) {
            out->send = 0;
            out->category = CAT_FILTERED;
            return;
        }
    }

    if (packet.has_ports) {
        if ((cfg->flags & CFG_PORTS) && !port_match(packet.sport) &&
            !port_match(packet.dport)) {
            out->send = 0;
            out->category = CAT_FILTERED;
            return;
        }
        out->category = CAT_MATCH;
    } else {
        /* No transport header: fragments after the first, ICMP, ESP, or a
         * header cut by the capture size. The L3/proto conditions above were
         * evaluated; forward and count so a flow is never silently split. */
        out->category = CAT_NO_PORTS;
    }

    if (packet.has_ports && snaplen > 0 && pkt_len > snaplen &&
        packet.l4_off + 4 > snaplen)
        out->truncated = 1;
}

static __attribute__((always_inline)) void count_result(
    const struct decision *decision, __u32 mode) {
    if ((mode & FILTER_MODE_MASK) == FILTER_MODE_DISABLED)
        return;

    count(C_EVALUATED);
    if (decision->send)
        count(C_PASSED);

    switch (decision->category) {
    case CAT_FILTERED:
        count(C_FILTERED);
        break;
    case CAT_NON_IP:
        count(C_NON_IP);
        if (!decision->send)
            count(C_NON_IP_DROPPED);
        break;
    case CAT_PARSE_FAILURE:
        count(C_PARSE_FAILURE);
        if (!decision->send)
            count(C_PARSE_FAILURE_DROPPED);
        break;
    case CAT_NO_PORTS:
        count(C_NO_PORTS);
        break;
    default:
        break;
    }

    if (decision->truncated && decision->send)
        count(C_TRUNCATED_HEADERS);
}

SEC("xdp")
int xdp_capture(struct xdp_md_min *ctx) {
    unsigned char *data = (unsigned char *)(unsigned long)ctx->data;
    unsigned char *data_end = (unsigned char *)(unsigned long)ctx->data_end;
    if (data_end <= data)
        return XDP_PASS;

    __u32 pkt_len = (__u32)(data_end - data);

    __u32 key = 0;
    __u64 snaplen = DEFAULT_SNAPLEN;
    __u32 *configured = bpf_map_lookup_elem(&config, &key);
    if (configured)
        snaplen = (__u64)*configured;
    if (snaplen == 0 || snaplen > MAX_CAPTURE_BYTES)
        snaplen = DEFAULT_SNAPLEN;

    __u64 cap_len = snaplen;
    if (cap_len > pkt_len)
        cap_len = pkt_len;
    if (cap_len > MAX_CAPTURE_BYTES)
        cap_len = MAX_CAPTURE_BYTES;
    if (cap_len == 0)
        return XDP_PASS;

    struct xdp_filter_config cfg = {0, 0};
    struct xdp_filter_config *filter = bpf_map_lookup_elem(&filter_config, &key);
    if (filter)
        cfg = *filter;
    __u32 mode = cfg.mode & FILTER_MODE_MASK;

    struct decision decision = {0};
    decision.send = 1;
    decision.category = CAT_MATCH;
    decision.truncated = 0;
    decision.flags_valid = (mode != FILTER_MODE_DISABLED) ? 1 : 0;

    if (mode == FILTER_MODE_SYMMETRIC)
        classify(ctx, &cfg, (__u32)snaplen, pkt_len, &decision);

    int copy_needed = (cfg.flags & CFG_ARCHIVE_ALL) || decision.send;
    if (!copy_needed) {
        count_result(&decision, mode);
        return XDP_PASS;
    }

    __u32 record_flags = 0;
    if (decision.flags_valid)
        record_flags = (__u32)(decision.send ? 1 : 0) |
                       ((__u32)decision.category << 1);
    __u32 orig_len = (pkt_len & RECORD_ORIG_LEN_MASK) |
                     (record_flags << RECORD_FLAG_SHIFT);

    void *payload;
    long copied;
    struct record_hdr *record;

    __u64 small_len = cap_len;
    if (small_len > CAPTURE_INLINE_BYTES)
        small_len = CAPTURE_INLINE_BYTES;
    if (small_len == 0)
        return XDP_PASS;

    if (cap_len > CAPTURE_INLINE_BYTES) {
        record = bpf_ringbuf_reserve(
            &events, sizeof(struct record_hdr) + MAX_CAPTURE_BYTES, 0);
        if (!record) {
            count_drop();
            return XDP_PASS;
        }
        record->ts_ns = bpf_ktime_get_ns();
        record->cap_len = (__u32)cap_len;
        record->orig_len = orig_len;
        payload = (void *)((unsigned long)record + sizeof(struct record_hdr));
        copied = bpf_xdp_load_bytes(ctx, 0, payload, (__u32)cap_len);
        if (copied < 0) {
            bpf_ringbuf_discard(record, 0);
            count_drop();
            return XDP_PASS;
        }
        bpf_ringbuf_submit(record, 0);
    } else {
        record = bpf_ringbuf_reserve(
            &events, sizeof(struct record_hdr) + CAPTURE_INLINE_BYTES, 0);
        if (!record) {
            count_drop();
            return XDP_PASS;
        }
        record->ts_ns = bpf_ktime_get_ns();
        record->cap_len = (__u32)small_len;
        record->orig_len = orig_len;
        payload = (void *)((unsigned long)record + sizeof(struct record_hdr));
        copied = bpf_xdp_load_bytes(ctx, 0, payload, (__u32)small_len);
        if (copied < 0) {
            bpf_ringbuf_discard(record, 0);
            count_drop();
            return XDP_PASS;
        }
        bpf_ringbuf_submit(record, 0);
    }

    count_result(&decision, mode);
    return XDP_PASS;
}

char _license[] SEC("license") = "Dual BSD/GPL";
