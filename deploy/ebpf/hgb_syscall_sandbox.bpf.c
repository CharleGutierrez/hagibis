// Hagibis Linux Kernel eBPF Syscall & cgroup Socket Sandbox
// Enforces runtime security policies from `integrations/security_sandbox_guard.py`
// and `crates/hgb-core/src/ebpf_syscall_sandbox.rs` directly inside the Linux kernel.
//
// Compile via:
//   zig cc -target bpfel-freestanding-none -O2 -c -I/usr/include -I/usr/include/x86_64-linux-gnu \
//       deploy/ebpf/hgb_syscall_sandbox.bpf.c -o deploy/ebpf/hgb_syscall_sandbox.bpf.o

#include <linux/bpf.h>
#include <linux/types.h>

#ifndef SEC
#define SEC(NAME) __attribute__((section(NAME), used))
#endif

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

#define __uint(name, val) int(*name)[val]
#define __type(name, val) typeof(val) *name

/* Standard BPF helper signatures (UAPI numbers from <linux/bpf.h>) */
static void *(*const hgb_bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*const hgb_bpf_map_update_elem)(void *map, const void *key, const void *value, __u64 flags) = (void *)2;
static __u64 (*const hgb_bpf_get_current_pid_tgid)(void) = (void *)14;
static __u64 (*const hgb_bpf_get_current_uid_gid)(void) = (void *)15;
static long (*const hgb_bpf_get_current_comm)(void *buf, __u32 size_of_buf) = (void *)16;
static __u64 (*const hgb_bpf_ktime_get_ns)(void) = (void *)5;
static __u64 (*const hgb_bpf_get_current_cgroup_id)(void) = (void *)80;
static long (*const hgb_bpf_send_signal)(__u32 sig) = (void *)109;
static long (*const hgb_bpf_ringbuf_output)(void *ringbuf, void *data, __u64 size, __u64 flags) = (void *)130;

#define SIGKILL_NUM 9
#define HGB_POLICY_AUDIT_ONLY 1
#define HGB_POLICY_ENFORCE_KILL 2

/* x86_64 dangerous & container-escape syscall IDs */
#define HGB_NR_PTRACE 101
#define HGB_NR_MOUNT 165
#define HGB_NR_UMOUNT2 166
#define HGB_NR_INIT_MODULE 175
#define HGB_NR_DELETE_MODULE 176
#define HGB_NR_KEXEC_LOAD 246
#define HGB_NR_KEYCTL 250
#define HGB_NR_UNSHARE 272
#define HGB_NR_OPEN_BY_HANDLE_AT 304
#define HGB_NR_SETNS 308
#define HGB_NR_PROCESS_VM_READV 310
#define HGB_NR_PROCESS_VM_WRITEV 311
#define HGB_NR_FINIT_MODULE 313
#define HGB_NR_KEXEC_FILE_LOAD 320
#define HGB_NR_BPF 321
#define HGB_NR_USERFAULTFD 323
#define HGB_NR_PERF_EVENT_OPEN 298
#define HGB_NR_IO_URING_SETUP 425

struct hgb_sandbox_policy {
    __u32 enforce_mode;     /* 0 = disabled, 1 = audit, 2 = audit + SIGKILL */
    __u32 deny_imds_ssrf;   /* 1 = drop connect4 to 169.254.0.0/16 */
    __u32 deny_ptrace;      /* 1 = block ptrace attach/peek */
    __u32 deny_priv_mounts; /* 1 = block mount/umount2/unshare/setns */
    __u32 deny_kernel_mod;  /* 1 = block init_module/finit_module/kexec */
    __u32 audit_all_exec;   /* 1 = emit sched_process_exec events */
};

struct hgb_sandbox_event {
    __u64 timestamp_ns;
    __u32 pid;
    __u32 uid;
    __u32 syscall_nr;
    __u32 action; /* 1 = audit, 2 = blocked_signal, 3 = blocked_connect4, 4 = exec */
    __u32 ip4_be;
    __u16 port_be;
    __u16 reserved;
    char comm[16];
};

/* Minimal tracepoint layouts matching /sys/kernel/tracing/events/.../format */
struct hgb_tp_sys_enter {
    __u64 common_header;
    long id;
    unsigned long args[6];
};

struct hgb_tp_sched_exec {
    __u64 common_header;
    __u32 filename_loc;
    __s32 pid;
    __s32 old_pid;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct hgb_sandbox_policy);
} hgb_policy_map SEC(".maps");

/* Custom per-syscall deny overrides: key = syscall_nr, value = action (1=audit, 2=kill) */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 512);
    __type(key, __u32);
    __type(value, __u32);
} hgb_denied_syscalls SEC(".maps");

/* Monitored PIDs: empty map applies globally when policy != 0, or PID > 0 filter if key 0 == 1 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, __u32);
} hgb_sandboxed_pids SEC(".maps");

/* Multi-tenant cgroup v2 inheritance map: key = cgroup_id (u64), value = tenant policy rule */
struct hgb_tenant_cgroup_rule {
    __u32 tenant_id;
    __u32 enforce_mode;
    __u32 deny_imds;
    __u32 reserved;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 2048);
    __type(key, __u64);
    __type(value, struct hgb_tenant_cgroup_rule);
} hgb_sandboxed_cgroups SEC(".maps");

/* Counters: idx 0 = total_checks, idx 1 = audit_hits, idx 2 = kill_hits, idx 3 = imds_blocks */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 8);
    __type(key, __u32);
    __type(value, __u64);
} hgb_sandbox_counters SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 18); /* 256 KiB kernel-userspace ring */
} hgb_sandbox_events SEC(".maps");

static __always_inline void bump_counter(__u32 idx) {
    __u64 *cnt = hgb_bpf_map_lookup_elem(&hgb_sandbox_counters, &idx);
    if (cnt) {
        __sync_fetch_and_add(cnt, 1);
    } else {
        __u64 init = 1;
        hgb_bpf_map_update_elem(&hgb_sandbox_counters, &idx, &init, BPF_ANY);
    }
}

static __always_inline int is_pid_or_tenant_scoped(__u32 pid) {
    __u64 cg_id = hgb_bpf_get_current_cgroup_id();
    if (hgb_bpf_map_lookup_elem(&hgb_sandboxed_cgroups, &cg_id) != (void *)0) {
        return 1; /* Inherited tenant cgroup confinement across fork/clone */
    }
    __u32 scope_flag_key = 0;
    __u32 *scoped_only = hgb_bpf_map_lookup_elem(&hgb_sandboxed_pids, &scope_flag_key);
    if (!scoped_only || *scoped_only == 0) {
        return 1; /* Global sandbox policy active */
    }
    return hgb_bpf_map_lookup_elem(&hgb_sandboxed_pids, &pid) != (void *)0;
}

static __always_inline void emit_event(__u32 pid, __u32 uid, __u32 nr, __u32 action, __u32 ip4, __u16 port) {
    struct hgb_sandbox_event ev = {};
    ev.timestamp_ns = hgb_bpf_ktime_get_ns();
    ev.pid = pid;
    ev.uid = uid;
    ev.syscall_nr = nr;
    ev.action = action;
    ev.ip4_be = ip4;
    ev.port_be = port;
    hgb_bpf_get_current_comm(ev.comm, sizeof(ev.comm));
    hgb_bpf_ringbuf_output(&hgb_sandbox_events, &ev, sizeof(ev), 0);
}

SEC("tracepoint/raw_syscalls/sys_enter")
int hgb_tp_sys_enter_sandbox(struct hgb_tp_sys_enter *ctx) {
    __u32 zero = 0;
    struct hgb_sandbox_policy *pol = hgb_bpf_map_lookup_elem(&hgb_policy_map, &zero);
    if (!pol || pol->enforce_mode == 0) {
        return 0;
    }

    __u32 pid = (__u32)(hgb_bpf_get_current_pid_tgid() >> 32);
    if (!is_pid_or_tenant_scoped(pid)) {
        return 0;
    }

    bump_counter(0);
    __u32 nr = (__u32)ctx->id;
    __u32 uid = (__u32)hgb_bpf_get_current_uid_gid();
    __u32 matched_action = 0;

    __u32 *explicit_act = hgb_bpf_map_lookup_elem(&hgb_denied_syscalls, &nr);
    if (explicit_act && *explicit_act > 0) {
        matched_action = *explicit_act;
    } else if (pol->deny_ptrace &&
               (nr == HGB_NR_PTRACE || nr == HGB_NR_PROCESS_VM_READV ||
                nr == HGB_NR_PROCESS_VM_WRITEV || nr == HGB_NR_USERFAULTFD ||
                nr == HGB_NR_KEYCTL)) {
        matched_action = pol->enforce_mode;
    } else if (pol->deny_priv_mounts &&
               (nr == HGB_NR_MOUNT || nr == HGB_NR_UMOUNT2 || nr == HGB_NR_UNSHARE ||
                nr == HGB_NR_SETNS || nr == HGB_NR_OPEN_BY_HANDLE_AT)) {
        matched_action = pol->enforce_mode;
    } else if (pol->deny_kernel_mod &&
               (nr == HGB_NR_INIT_MODULE || nr == HGB_NR_FINIT_MODULE || nr == HGB_NR_DELETE_MODULE ||
                nr == HGB_NR_KEXEC_LOAD || nr == HGB_NR_KEXEC_FILE_LOAD ||
                nr == HGB_NR_BPF || nr == HGB_NR_PERF_EVENT_OPEN || nr == HGB_NR_IO_URING_SETUP)) {
        matched_action = pol->enforce_mode;
    }

    if (matched_action == 0) {
        return 0;
    }

    bump_counter(1);
    emit_event(pid, uid, nr, matched_action, 0, 0);
    if (matched_action >= HGB_POLICY_ENFORCE_KILL && pol->enforce_mode >= HGB_POLICY_ENFORCE_KILL) {
        bump_counter(2);
        hgb_bpf_send_signal(SIGKILL_NUM);
    }
    return 0;
}

SEC("cgroup/connect4")
int hgb_cg_connect4_imds_guard(struct bpf_sock_addr *ctx) {
    __u32 zero = 0;
    struct hgb_sandbox_policy *pol = hgb_bpf_map_lookup_elem(&hgb_policy_map, &zero);
    if (!pol || !pol->deny_imds_ssrf) {
        return 1; /* Allow */
    }

    __u32 pid = (__u32)(hgb_bpf_get_current_pid_tgid() >> 32);
    if (!is_pid_or_tenant_scoped(pid)) {
        return 1;
    }

    /* Block link-local 169.254.0.0/16 cloud metadata endpoints in network byte order (LE host check) */
    __u32 dst_ip = ctx->user_ip4;
    if ((dst_ip & 0x0000FFFFU) == 0x0000FEA9U) {
        __u32 uid = (__u32)hgb_bpf_get_current_uid_gid();
        bump_counter(3);
        emit_event(pid, uid, 42 /* connect */, 3, dst_ip, (__u16)ctx->user_port);
        return 0; /* Kernel returns -EPERM immediately */
    }
    return 1;
}

SEC("cgroup/connect6")
int hgb_cg_connect6_imds_guard(struct bpf_sock_addr *ctx) {
    __u32 zero = 0;
    struct hgb_sandbox_policy *pol = hgb_bpf_map_lookup_elem(&hgb_policy_map, &zero);
    if (!pol || !pol->deny_imds_ssrf) {
        return 1;
    }

    __u32 pid = (__u32)(hgb_bpf_get_current_pid_tgid() >> 32);
    if (!is_pid_or_tenant_scoped(pid)) {
        return 1;
    }

    /* Block IPv4-mapped IPv6 ::ffff:169.254.0.0/112 cloud metadata SSRF bypass attempts */
    if (ctx->user_ip6[0] == 0 && ctx->user_ip6[1] == 0 &&
        ctx->user_ip6[2] == 0xFFFF0000U &&
        (ctx->user_ip6[3] & 0x0000FFFFU) == 0x0000FEA9U) {
        __u32 uid = (__u32)hgb_bpf_get_current_uid_gid();
        bump_counter(3);
        emit_event(pid, uid, 42 /* connect6 */, 3, ctx->user_ip6[3], (__u16)ctx->user_port);
        return 0;
    }
    return 1;
}

SEC("tracepoint/sched/sched_process_exec")
int hgb_tp_sched_exec_audit(struct hgb_tp_sched_exec *ctx) {
    __u32 zero = 0;
    struct hgb_sandbox_policy *pol = hgb_bpf_map_lookup_elem(&hgb_policy_map, &zero);
    if (!pol || !pol->audit_all_exec) {
        return 0;
    }

    __u32 pid = (__u32)(hgb_bpf_get_current_pid_tgid() >> 32);
    if (!is_pid_or_tenant_scoped(pid)) {
        return 0;
    }

    __u32 uid = (__u32)hgb_bpf_get_current_uid_gid();
    emit_event(pid, uid, 59 /* execve */, 4, 0, 0);
    return 0;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
