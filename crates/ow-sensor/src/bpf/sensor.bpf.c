// SPDX-License-Identifier: GPL-2.0
// Сенсор OpenWitness M0 (`DESIGN.md` §7). Программы cgroup прицепляются к cgroup контейнера
// сервера и видят только её (и дочерние cgroup). exec использует ту же область, проверяя
// предка процесса на уровне корня захвата. Все программы только наблюдают.
// Событие уходит в ring buffer; не влезло — счётчик `ow_lost`, который пишется в отчёт.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "GPL";

#define OW_CONNECT 1
#define OW_UDP_SEND 2
#define OW_EGRESS 3
#define OW_EXEC 4

#define AF_INET 2
#define AF_INET6 10
#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17

// Раскладка совпадает с `crates/ow-sensor/src/event.rs` (проверяется размером в userspace).
struct ow_event {
	__u64 ts_ns;
	__u64 cgroup_id;
	__u64 cookie;
	__u32 kind;
	__u32 pid;
	__u32 family;
	__u32 proto;
	__u32 bytes;
	__u16 dport;
	__u16 _pad;
	__u8 daddr[16];
	char comm[16];
	char filename[128];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} ow_events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} ow_lost SEC(".maps");

struct ow_scope {
	__u64 id;
	__u64 level;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct ow_scope);
} ow_cfg SEC(".maps");

static __always_inline struct ow_event *reserve(void)
{
	struct ow_event *e = bpf_ringbuf_reserve(&ow_events, sizeof(*e), 0);
	if (!e) {
		__u32 k = 0;
		__u64 *lost = bpf_map_lookup_elem(&ow_lost, &k);
		if (lost)
			__sync_fetch_and_add(lost, 1);
		return 0;
	}
	__builtin_memset(e, 0, sizeof(*e));
	return e;
}

static __always_inline void sock_addr_event(struct bpf_sock_addr *ctx, __u32 kind, __u32 family)
{
	struct ow_event *e = reserve();
	if (!e)
		return;
	e->ts_ns = bpf_ktime_get_ns();
	e->cgroup_id = bpf_get_current_cgroup_id();
	e->cookie = bpf_get_socket_cookie(ctx);
	e->kind = kind;
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->family = family;
	e->proto = ctx->protocol;
	e->dport = bpf_ntohs((__u16)ctx->user_port);
	if (family == AF_INET) {
		__u32 ip = ctx->user_ip4;
		__builtin_memcpy(e->daddr, &ip, 4);
	} else {
		__u32 ip0 = ctx->user_ip6[0], ip1 = ctx->user_ip6[1], ip2 = ctx->user_ip6[2], ip3 = ctx->user_ip6[3];
		__builtin_memcpy(e->daddr, &ip0, 4);
		__builtin_memcpy(e->daddr + 4, &ip1, 4);
		__builtin_memcpy(e->daddr + 8, &ip2, 4);
		__builtin_memcpy(e->daddr + 12, &ip3, 4);
	}
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	bpf_ringbuf_submit(e, 0);
}

SEC("cgroup/connect4")
int ow_connect4(struct bpf_sock_addr *ctx)
{
	sock_addr_event(ctx, OW_CONNECT, AF_INET);
	return 1;
}

SEC("cgroup/connect6")
int ow_connect6(struct bpf_sock_addr *ctx)
{
	sock_addr_event(ctx, OW_CONNECT, AF_INET6);
	return 1;
}

// UDP sendmsg с адресом в вызове (так ходит DNS: sendto без connect).
SEC("cgroup/sendmsg4")
int ow_sendmsg4(struct bpf_sock_addr *ctx)
{
	sock_addr_event(ctx, OW_UDP_SEND, AF_INET);
	return 1;
}

SEC("cgroup/sendmsg6")
int ow_sendmsg6(struct bpf_sock_addr *ctx)
{
	sock_addr_event(ctx, OW_UDP_SEND, AF_INET6);
	return 1;
}

// TCP с данными и UDP, включая пустые датаграммы, поверх IPv4/IPv6. Пакет с заголовком
// расширения IPv6 или не TCP/UDP (ICMP) пропускается: это граница сенсора M0.
SEC("cgroup_skb/egress")
int ow_egress(struct __sk_buff *skb)
{
	__u32 family, l3, total, l4 = 0;
	__u8 proto;
	__u8 daddr[16] = {};
	if (skb->protocol == bpf_htons(ETH_P_IP)) {
		__u8 vihl;
		__u16 tot;
		if (bpf_skb_load_bytes(skb, 0, &vihl, 1) || bpf_skb_load_bytes(skb, 9, &proto, 1) ||
		    bpf_skb_load_bytes(skb, 2, &tot, 2) || bpf_skb_load_bytes(skb, 16, daddr, 4))
			return 1;
		family = AF_INET;
		l3 = (vihl & 0x0f) * 4;
		total = bpf_ntohs(tot);
	} else if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
		__u16 plen;
		if (bpf_skb_load_bytes(skb, 6, &proto, 1) || bpf_skb_load_bytes(skb, 4, &plen, 2) ||
		    bpf_skb_load_bytes(skb, 24, daddr, 16))
			return 1;
		family = AF_INET6;
		l3 = 40;
		total = 40 + bpf_ntohs(plen);
	} else {
		return 1;
	}
	if (proto == IPPROTO_TCP) {
		__u8 doff;
		if (bpf_skb_load_bytes(skb, l3 + 12, &doff, 1))
			return 1;
		l4 = (doff >> 4) * 4;
	} else if (proto == IPPROTO_UDP) {
		l4 = 8;
	} else {
		return 1; // ICMP, заголовки расширения IPv6 и прочее — M0 не видит (DESIGN.md §8)
	}
	if (total < l3 + l4 || (proto == IPPROTO_TCP && total == l3 + l4))
		return 1; // Усечённый пакет или TCP ACK/SYN/FIN без данных.
	__u16 dport;
	if (bpf_skb_load_bytes(skb, l3 + 2, &dport, 2))
		return 1;
	struct ow_event *e = reserve();
	if (!e)
		return 1;
	e->ts_ns = bpf_ktime_get_ns();
	e->cgroup_id = bpf_skb_cgroup_id(skb);
	e->cookie = bpf_get_socket_cookie(skb);
	e->kind = OW_EGRESS;
	e->family = family;
	e->proto = proto;
	e->bytes = total - l3 - l4;
	e->dport = bpf_ntohs(dport);
	__builtin_memcpy(e->daddr, daddr, 16);
	bpf_ringbuf_submit(e, 0);
	return 1;
}

// Формат из /sys/kernel/tracing/events/sched/sched_process_exec/format (ядро 6.12).
struct sched_process_exec_args {
	__u16 common_type;
	__u8 common_flags;
	__u8 common_preempt_count;
	__s32 common_pid;
	__u32 data_loc_filename;
	__s32 pid;
	__s32 old_pid;
};

SEC("tracepoint/sched/sched_process_exec")
int ow_exec(struct sched_process_exec_args *ctx)
{
	__u32 k = 0;
	const struct ow_scope *target = bpf_map_lookup_elem(&ow_cfg, &k);
	__u64 cg = bpf_get_current_cgroup_id();
	if (!target || !target->id ||
	    (cg != target->id && bpf_get_current_ancestor_cgroup_id(target->level) != target->id))
		return 0;
	struct ow_event *e = reserve();
	if (!e)
		return 0;
	e->ts_ns = bpf_ktime_get_ns();
	e->cgroup_id = cg;
	e->kind = OW_EXEC;
	e->pid = ctx->pid;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	__u16 off = ctx->data_loc_filename & 0xFFFF;
	bpf_probe_read_kernel_str(e->filename, sizeof(e->filename), (void *)ctx + off);
	bpf_ringbuf_submit(e, 0);
	return 0;
}
