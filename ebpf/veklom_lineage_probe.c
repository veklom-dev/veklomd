// Copyright (c) VEKLOM Systems.
// Native eBPF for Windows (ebpf-for-windows) Execution Lineage & Socket Provenance Probe.
// Target pipeline: clang (-target bpf -O2 -g) -> PREVAIL static verifier -> bpf2c -> HVCI-signed .sys

#include "bpf_helpers.h"
#include "ebpf_nethooks.h"

#define VEKLOM_EVENT_BIND 1
#define VEKLOM_EVENT_SOCK_CONNECT 2

struct veklom_lineage_event {
    uint64_t timestamp_ns;
    uint64_t process_id;
    uint64_t logon_id;
    uint32_t event_kind;
    uint32_t protocol;
    uint32_t ipv4_addr;
    uint16_t port;
    uint16_t reserved;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} veklom_lineage_ringbuf SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, uint64_t);
    __type(value, uint32_t);
    __uint(max_entries, 4096);
} veklom_policy_deny_pids SEC(".maps");

SEC("bind")
bind_action_t
veklom_bind_guard(bind_md_t* ctx)
{
    if (ctx == NULL) {
        return BIND_PERMIT;
    }

    uint64_t pid = ctx->process_id;
    uint32_t* denied = bpf_map_lookup_elem(&veklom_policy_deny_pids, &pid);

    struct veklom_lineage_event evt = {0};
    evt.timestamp_ns = bpf_ktime_get_ns();
    evt.process_id = pid;
    evt.logon_id = ctx->app_id_start != NULL ? (uint64_t)(uintptr_t)ctx->app_id_start : 0;
    evt.event_kind = VEKLOM_EVENT_BIND;
    evt.protocol = ctx->protocol;
    evt.port = (uint16_t)ctx->operation;

    if (ctx->socket_address_length >= 4) {
        evt.ipv4_addr = ((uint32_t)ctx->socket_address[0]) |
                        ((uint32_t)ctx->socket_address[1] << 8) |
                        ((uint32_t)ctx->socket_address[2] << 16) |
                        ((uint32_t)ctx->socket_address[3] << 24);
    }

    bpf_ringbuf_output(&veklom_lineage_ringbuf, &evt, sizeof(evt), 0);

    if (denied != NULL && *denied != 0) {
        return BIND_DENY;
    }

    return BIND_PERMIT;
}

SEC("sock_ops")
int
veklom_sockops_lineage(bpf_sock_ops_t* ctx)
{
    if (ctx == NULL) {
        return 0;
    }

    if (ctx->op == BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB ||
        ctx->op == BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB) {
        struct veklom_lineage_event evt = {0};
        evt.timestamp_ns = bpf_ktime_get_ns();
        evt.process_id = bpf_get_current_pid_tgid() >> 32;
        evt.event_kind = VEKLOM_EVENT_SOCK_CONNECT;
        evt.protocol = ctx->protocol;
        evt.ipv4_addr = ctx->remote_ip4;
        evt.port = (uint16_t)ctx->remote_port;

        bpf_ringbuf_output(&veklom_lineage_ringbuf, &evt, sizeof(evt), 0);
    }

    return 0;
}

char _license[] SEC("license") = "Proprietary";
