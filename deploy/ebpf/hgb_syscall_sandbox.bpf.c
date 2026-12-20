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
#define HGB_NR_MMAP 9
#define HGB_NR_MPROTECT 10
#define HGB_NR_BRK 12
#define HGB_NR_MADVISE 28
#define HGB_NR_CLONE 56
#define HGB_NR_PTRACE 101
#define HGB_NR_PIVOT_ROOT 155
#define HGB_NR_CHROOT 161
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
#define HGB_NR_OPEN_TREE 428
#define HGB_NR_MOVE_MOUNT 429
#define HGB_NR_FSOPEN 430
#define HGB_NR_FSMOUNT 432
#define HGB_NR_CLONE3 435
#define HGB_NR_PIDFD_GETFD 438

#define HGB_HOMEOSTATIC_HORIZON_NS 100000000ULL /* 100ms predictive kernel lead */
#define HGB_ACT_HOMEOSTATIC_PREEMPT_100MS 7

struct hgb_sandbox_policy {
    __u32 enforce_mode;        /* 0 = disabled, 1 = audit, 2 = audit + SIGKILL */
    __u32 deny_imds_ssrf;      /* 1 = drop connect4 to 169.254.0.0/16 */
    __u32 deny_ptrace;         /* 1 = block ptrace attach/peek */
    __u32 deny_priv_mounts;    /* 1 = block mount/umount2/unshare/setns */
    __u32 deny_kernel_mod;     /* 1 = block init_module/finit_module/kexec */
    __u32 audit_all_exec;      /* 1 = emit sched_process_exec events */
    __u32 dynamic_map_only;    /* 1 = ignore static fallback lists, use hash maps exclusively */
    __u32 edge_case_audit_only;/* 1 = graceful audit-only fallback for unlisted/edge syscalls */
};

struct hgb_sandbox_event {
    __u64 timestamp_ns;
    __u64 cgroup_id;
    __u32 pid;
    __u32 uid;
    __u32 syscall_nr;
    __u32 action; /* 1=audit, 2=blocked_kill, 3=blocked_connect4, 4=exec, 5=pre_enforce_audit, 6=blocked_connect6 */
    __u32 ip4_be;
    __u16 port_be;
    __u16 enforce_mode;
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

/* Dynamic per-syscall explicit allowlist: key = syscall_nr, value = 1 (allow override) */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 512);
    __type(key, __u32);
    __type(value, __u32);
} hgb_allowed_syscalls SEC(".maps");

/* Dynamic per-(cgroup_id, syscall_nr) policy rule: 0=allow, 1=audit, 2=kill */
struct hgb_cgroup_syscall_key {
    __u64 cgroup_id;
    __u32 syscall_nr;
    __u32 pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct hgb_cgroup_syscall_key);
    __type(value, __u32);
} hgb_cgroup_syscall_rules SEC(".maps");

/* Dynamic syscall risk-category map:
 *   value: 1 = ptrace/mem-inspect, 2 = priv-mount/ns, 3 = kernel-mod/bpf/io_uring
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 512);
    __type(key, __u32);
    __type(value, __u32);
} hgb_syscall_category_map SEC(".maps");

/* Custom per-syscall deny overrides: key = syscall_nr, value = action (1=audit, 2=kill) */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 512);
    __type(key, __u32);
    __type(value, __u32);
} hgb_denied_syscalls SEC(".maps");

#define HGB_ACT_EDGE_CASE_AUDIT 9
#define HGB_ACT_WASM_MEM_DENY 10
#define HGB_CAT_PTRACE 1
#define HGB_CAT_PRIV_MOUNT 2
#define HGB_CAT_KERNEL_MOD 3

/* Linux mmap/mprotect protection bits */
#define HGB_PROT_READ 0x1UL
#define HGB_PROT_WRITE 0x2UL
#define HGB_PROT_EXEC 0x4UL

/* Per-PID whitelisted linear memory region for guest Wasm runtimes */
struct hgb_wasm_mem_region {
    __u64 base_addr;
    __u64 end_addr;      /* exclusive upper bound */
    __u32 allow_exec;    /* 0 = forbid PROT_EXEC (strict W^X data-only linear memory) */
    __u32 enforce_kill;  /* 1 = SIGKILL on breach, 0 = audit-only */
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, struct hgb_wasm_mem_region);
} hgb_wasm_mem_regions SEC(".maps");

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

/* Counters:
 * 0 = total_checks
 * 1 = audit_hits
 * 2 = kill_hits
 * 3 = connect4_imds_blocks
 * 4 = connect6_imds_blocks
 * 5 = exec_events
 * 6 = pre_enforce_audit_events
 * 7 = ringbuf_drops
 * 8 = homeostatic_100ms_preemptions
 * 9 = dynamic_allowlist_hits
 * 10 = edge_case_audit_fallbacks
 * 11 = wasm_mem_region_violations
 */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 16);
    __type(key, __u32);
    __type(value, __u64);
} hgb_sandbox_counters SEC(".maps");

/*
 * Phase 1 (v3.0): Neural-Causal Homeostatic 100ms Kernel Forecast Map (32 bytes)
 * Streamed continuously by `mojo/governance/pid_adaptive_governor.mojo` & `hgbd`.
 */
struct hgb_homeostatic_forecast {
    __u32 preempt_level;              /* 0=nominal, 1=audit, 2=preempt_100ms, 3=quarantine_lock */
    __u32 contention_permille;        /* 0..1000 predicted CPU/IPC contention 100ms ahead */
    __u32 mem_friction_permille;      /* 0..1000 predicted PSI memory friction 100ms ahead */
    __u32 security_anomaly_permille;  /* 0..1000 predicted security anomaly 100ms ahead */
    __u64 forecast_timestamp_ns;
    __u64 horizon_ns;                 /* default 100,000,000 ns (100ms) */
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct hgb_homeostatic_forecast);
} hgb_homeostatic_map SEC(".maps");

/* Per-PID 100ms sliding window causal syscall & memory-friction velocity state */
struct hgb_pid_velocity_state {
    __u64 window_start_ns;
    __u32 syscall_burst_count;
    __u32 mem_friction_syscalls;
    __u32 anomaly_strikes;
    __u32 last_preempt_level;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, struct hgb_pid_velocity_state);
} hgb_pid_velocity_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 18); /* 256 KiB kernel-userspace ring */
} hgb_sandbox_events SEC(".maps");

/* Portable constant host-to-network conversion for little/big-endian eBPF targets */
#if defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define __hgb_htonl(x) __builtin_bswap32((__u32)(x))
#define __hgb_htons(x) __builtin_bswap16((__u16)(x))
#else
#define __hgb_htonl(x) ((__u32)(x))
#define __hgb_htons(x) ((__u16)(x))
#endif

static __always_inline void bump_counter(__u32 idx) {
    __u64 *cnt = hgb_bpf_map_lookup_elem(&hgb_sandbox_counters, &idx);
    if (cnt) {
        __sync_fetch_and_add(cnt, 1);
    } else {
        __u64 init = 1;
        hgb_bpf_map_update_elem(&hgb_sandbox_counters, &idx, &init, BPF_ANY);
    }
}

/*
 * Resolves effective policy for `(cgroup_id, pid)`, honoring per-tenant cgroup rules
 * even when global `enforce_mode` is 0 or less restrictive, without duplicating
 * scoping checks across tracepoint and cgroup socket hooks.
 */
static __always_inline int resolve_effective_policy(
    struct hgb_sandbox_policy *out,
    __u32 pid
) {
    __u32 zero = 0;
    struct hgb_sandbox_policy *global_pol = hgb_bpf_map_lookup_elem(&hgb_policy_map, &zero);
    if (global_pol) {
        *out = *global_pol;
    } else {
        out->enforce_mode = 0;
        out->deny_imds_ssrf = 0;
        out->deny_ptrace = 0;
        out->deny_priv_mounts = 0;
        out->deny_kernel_mod = 0;
        out->audit_all_exec = 0;
        out->dynamic_map_only = 0;
        out->edge_case_audit_only = 1;
    }

    __u64 cg_id = hgb_bpf_get_current_cgroup_id();
    struct hgb_tenant_cgroup_rule *cg_rule = hgb_bpf_map_lookup_elem(&hgb_sandboxed_cgroups, &cg_id);
    if (global_pol == (void *)0 && cg_rule == (void *)0) {
        /* FAIL-CLOSED: missing/unloaded global policy map defaults to strict confinement
         * (audit+SIGKILL for dangerous syscalls + IMDS SSRF block), never unconstrained allow. */
        out->enforce_mode = HGB_POLICY_ENFORCE_KILL;
        out->deny_imds_ssrf = 1;
        out->deny_ptrace = 1;
        out->deny_priv_mounts = 1;
        out->deny_kernel_mod = 1;
        out->audit_all_exec = 1;
        out->dynamic_map_only = 0;
        out->edge_case_audit_only = 0;
        return 1;
    }
    if (cg_rule != (void *)0) {
        if (cg_rule->enforce_mode > out->enforce_mode) {
            out->enforce_mode = cg_rule->enforce_mode;
            /* Enforce baseline protections if global policy was left disabled for non-tenants */
            if (!global_pol || global_pol->enforce_mode == 0) {
                out->deny_ptrace = 1;
                out->deny_priv_mounts = 1;
                out->deny_kernel_mod = 1;
            }
        }
        /* Tenant rules may tighten IMDS SSRF blocking, never relax a global block */
        out->deny_imds_ssrf = (out->deny_imds_ssrf || cg_rule->deny_imds) ? 1 : 0;
        return 1; /* Inherited tenant cgroup confinement across fork/clone */
    }

    if (out->enforce_mode == 0 && !out->deny_imds_ssrf && !out->audit_all_exec) {
        return 0;
    }

    __u32 scope_flag_key = 0;
    __u32 *scoped_only = hgb_bpf_map_lookup_elem(&hgb_sandboxed_pids, &scope_flag_key);
    if (!scoped_only || *scoped_only == 0) {
        return 1; /* Global sandbox policy active */
    }
    return hgb_bpf_map_lookup_elem(&hgb_sandboxed_pids, &pid) != (void *)0;
}

static __always_inline void emit_event(
    __u32 pid,
    __u32 uid,
    __u32 nr,
    __u32 action,
    __u32 enforce_mode,
    __u32 ip4,
    __u16 port
) {
    struct hgb_sandbox_event ev = {};
    ev.timestamp_ns = hgb_bpf_ktime_get_ns();
    ev.cgroup_id = hgb_bpf_get_current_cgroup_id();
    ev.pid = pid;
    ev.uid = uid;
    ev.syscall_nr = nr;
    ev.action = action;
    ev.ip4_be = ip4;
    ev.port_be = port;
    ev.enforce_mode = (__u16)enforce_mode;
    hgb_bpf_get_current_comm(ev.comm, sizeof(ev.comm));
    if (hgb_bpf_ringbuf_output(&hgb_sandbox_events, &ev, sizeof(ev), 0) < 0) {
        bump_counter(7);
    }
}

SEC("tracepoint/raw_syscalls/sys_enter")
int hgb_tp_sys_enter_sandbox(struct hgb_tp_sys_enter *ctx) {
    if (!ctx) {
        return 0;
    }
    __u32 pid = (__u32)(hgb_bpf_get_current_pid_tgid() >> 32);
    struct hgb_sandbox_policy pol = {};
    if (!resolve_effective_policy(&pol, pid) || pol.enforce_mode == 0) {
        return 0;
    }

    bump_counter(0);
    __u32 nr = (__u32)ctx->id;
    __u32 uid = (__u32)hgb_bpf_get_current_uid_gid();
    __u32 matched_action = 0;

    /* 0. Strict Wasm Guest Memory-Region Whitelisting on mmap(9) / mprotect(10) */
    if (nr == HGB_NR_MMAP || nr == HGB_NR_MPROTECT) {
        struct hgb_wasm_mem_region *wreg = hgb_bpf_map_lookup_elem(&hgb_wasm_mem_regions, &pid);
        if (wreg != (void *)0) {
            __u64 req_addr = (__u64)ctx->args[0];
            __u64 req_len = (__u64)ctx->args[1];
            __u64 req_prot = (__u64)ctx->args[2];
            __u64 req_end = req_addr + req_len;
            int wx_violation = ((req_prot & (HGB_PROT_WRITE | HGB_PROT_EXEC)) == (HGB_PROT_WRITE | HGB_PROT_EXEC));
            int exec_violation = (!wreg->allow_exec && (req_prot & HGB_PROT_EXEC));
            int range_overflow = (req_end < req_addr);
            int range_violation = (req_addr != 0 && (req_addr < wreg->base_addr || req_end > wreg->end_addr || range_overflow));
            if (wx_violation || exec_violation || range_violation) {
                bump_counter(11);
                bump_counter(1);
                emit_event(pid, uid, nr, HGB_ACT_WASM_MEM_DENY, pol.enforce_mode, 0, 0);
                if (wreg->enforce_kill && pol.enforce_mode >= HGB_POLICY_ENFORCE_KILL) {
                    bump_counter(2);
                    hgb_bpf_send_signal(SIGKILL_NUM);
                }
                return 0;
            }
        }
    }

    /* 100ms Neural-Causal Homeostatic Telemetry & Preemptive Contention/Anomaly Guard */
    __u64 now_ns = hgb_bpf_ktime_get_ns();
    __u32 zero_idx = 0;
    struct hgb_homeostatic_forecast *forecast =
        hgb_bpf_map_lookup_elem(&hgb_homeostatic_map, &zero_idx);

    int is_mem_friction_nr = (nr == HGB_NR_MMAP || nr == HGB_NR_MPROTECT ||
                              nr == HGB_NR_BRK || nr == HGB_NR_MADVISE ||
                              nr == HGB_NR_CLONE || nr == HGB_NR_CLONE3);

    /* Verify forecast freshness so a stalled governor never locks processes in permanent quarantine */
    int forecast_fresh = 0;
    if (forecast && forecast->forecast_timestamp_ns > 0 && now_ns >= forecast->forecast_timestamp_ns) {
        __u64 horizon = forecast->horizon_ns ? forecast->horizon_ns : HGB_HOMEOSTATIC_HORIZON_NS;
        if (horizon > 5000000000ULL) {
            horizon = 5000000000ULL;
        }
        forecast_fresh = ((now_ns - forecast->forecast_timestamp_ns) <= horizon);
    }

    struct hgb_pid_velocity_state *vel = hgb_bpf_map_lookup_elem(&hgb_pid_velocity_map, &pid);
    if (!vel) {
        struct hgb_pid_velocity_state init_vel = {};
        init_vel.window_start_ns = now_ns;
        init_vel.syscall_burst_count = 1;
        init_vel.mem_friction_syscalls = is_mem_friction_nr ? 1 : 0;
        hgb_bpf_map_update_elem(&hgb_pid_velocity_map, &pid, &init_vel, BPF_ANY);
    } else {
        __u32 cur_mem_syscalls = 0;
        if (now_ns - vel->window_start_ns >= HGB_HOMEOSTATIC_HORIZON_NS) {
            vel->window_start_ns = now_ns;
            vel->syscall_burst_count = 1;
            vel->mem_friction_syscalls = is_mem_friction_nr ? 1 : 0;
            cur_mem_syscalls = vel->mem_friction_syscalls;
        } else {
            __sync_fetch_and_add(&vel->syscall_burst_count, 1);
            if (is_mem_friction_nr) {
                __sync_fetch_and_add(&vel->mem_friction_syscalls, 1);
                cur_mem_syscalls = vel->mem_friction_syscalls;
            }
        }
        if (forecast_fresh && forecast && forecast->preempt_level >= 2 &&
            is_mem_friction_nr &&
            (forecast->mem_friction_permille >= 750 || forecast->security_anomaly_permille >= 750) &&
            cur_mem_syscalls >= 256) {
            __sync_fetch_and_add(&vel->anomaly_strikes, 1);
            vel->last_preempt_level = forecast->preempt_level;
            bump_counter(8);
            emit_event(pid, uid, nr, HGB_ACT_HOMEOSTATIC_PREEMPT_100MS, pol.enforce_mode, 0, 0);
        }
    }

    /* Tighten enforcement mode 100ms ahead when fresh Neural-Causal Governor signals quarantine lock */
    __u32 eff_enforce_mode = pol.enforce_mode;
    if (forecast_fresh && forecast && forecast->preempt_level >= 3 &&
        forecast->security_anomaly_permille >= 780 &&
        eff_enforce_mode == HGB_POLICY_AUDIT_ONLY) {
        eff_enforce_mode = HGB_POLICY_ENFORCE_KILL;
        bump_counter(8);
    }

    /* 1. Explicit per-(cgroup, syscall) dynamic rule takes highest priority */
    __u64 cur_cg = hgb_bpf_get_current_cgroup_id();
    struct hgb_cgroup_syscall_key cg_sys_key = { .cgroup_id = cur_cg, .syscall_nr = nr, .pad = 0 };
    __u32 *cg_sys_act = hgb_bpf_map_lookup_elem(&hgb_cgroup_syscall_rules, &cg_sys_key);
    if (cg_sys_act != (void *)0) {
        if (*cg_sys_act == 0) {
            bump_counter(9);
            return 0;
        }
        matched_action = *cg_sys_act;
    }

    /* 2. Dynamic explicit allowlist map bypasses category/static blocks cleanly */
    if (matched_action == 0) {
        __u32 *allow_flag = hgb_bpf_map_lookup_elem(&hgb_allowed_syscalls, &nr);
        if (allow_flag && *allow_flag > 0) {
            bump_counter(9);
            return 0;
        }
    }

    /* 3. Dynamic explicit per-syscall deny map */
    if (matched_action == 0) {
        __u32 *explicit_act = hgb_bpf_map_lookup_elem(&hgb_denied_syscalls, &nr);
        if (explicit_act && *explicit_act > 0) {
            matched_action = *explicit_act;
        }
    }

    /* 4. Dynamic risk-category map lookup (userspace hot-configurable without BPF reload) */
    if (matched_action == 0) {
        __u32 *dyn_cat = hgb_bpf_map_lookup_elem(&hgb_syscall_category_map, &nr);
        if (dyn_cat != (void *)0) {
            if ((*dyn_cat == HGB_CAT_PTRACE && pol.deny_ptrace) ||
                (*dyn_cat == HGB_CAT_PRIV_MOUNT && pol.deny_priv_mounts) ||
                (*dyn_cat == HGB_CAT_KERNEL_MOD && pol.deny_kernel_mod)) {
                matched_action = eff_enforce_mode;
            }
        }
    }

    /* 5. Backwards-compatible defaults when dynamic_map_only == 0 */
    if (matched_action == 0 && !pol.dynamic_map_only) {
        if (pol.deny_ptrace &&
            (nr == HGB_NR_PTRACE || nr == HGB_NR_PROCESS_VM_READV ||
             nr == HGB_NR_PROCESS_VM_WRITEV || nr == HGB_NR_USERFAULTFD ||
             nr == HGB_NR_KEYCTL || nr == HGB_NR_PIDFD_GETFD)) {
            matched_action = eff_enforce_mode;
        } else if (pol.deny_priv_mounts &&
                   (nr == HGB_NR_MOUNT || nr == HGB_NR_UMOUNT2 || nr == HGB_NR_UNSHARE ||
                    nr == HGB_NR_SETNS || nr == HGB_NR_OPEN_BY_HANDLE_AT ||
                    nr == HGB_NR_PIVOT_ROOT || nr == HGB_NR_CHROOT || nr == HGB_NR_MOVE_MOUNT ||
                    nr == HGB_NR_OPEN_TREE || nr == HGB_NR_FSOPEN || nr == HGB_NR_FSMOUNT)) {
            matched_action = eff_enforce_mode;
        } else if (pol.deny_kernel_mod &&
                   (nr == HGB_NR_INIT_MODULE || nr == HGB_NR_FINIT_MODULE || nr == HGB_NR_DELETE_MODULE ||
                    nr == HGB_NR_KEXEC_LOAD || nr == HGB_NR_KEXEC_FILE_LOAD ||
                    nr == HGB_NR_BPF || nr == HGB_NR_PERF_EVENT_OPEN || nr == HGB_NR_IO_URING_SETUP)) {
            matched_action = eff_enforce_mode;
        }
    }

    if (matched_action == 0) {
        /* Graceful audit-only logging for rare/edge syscalls (>450) instead of abrupt SIGKILL */
        if (pol.edge_case_audit_only && nr >= 450) {
            bump_counter(10);
            emit_event(pid, uid, nr, HGB_ACT_EDGE_CASE_AUDIT, HGB_POLICY_AUDIT_ONLY, 0, 0);
        }
        return 0;
    }

    /* Graceful downgrade: if edge_case_audit_only is set and syscall is unlisted in explicit deny map,
     * log audit event rather than killing high-throughput enterprise plugins. */
    if (pol.edge_case_audit_only &&
        matched_action >= HGB_POLICY_ENFORCE_KILL &&
        hgb_bpf_map_lookup_elem(&hgb_denied_syscalls, &nr) == (void *)0 &&
        cg_sys_act == (void *)0) {
        bump_counter(10);
        emit_event(pid, uid, nr, HGB_ACT_EDGE_CASE_AUDIT, HGB_POLICY_AUDIT_ONLY, 0, 0);
        return 0;
    }

    /* Pre-enforcement audit logging occurs before any hard SIGKILL action. */
    bump_counter(1);
    if (matched_action >= HGB_POLICY_ENFORCE_KILL && eff_enforce_mode >= HGB_POLICY_ENFORCE_KILL) {
        bump_counter(6);
    }
    emit_event(pid, uid, nr, matched_action, eff_enforce_mode, 0, 0);
    if (matched_action >= HGB_POLICY_ENFORCE_KILL && eff_enforce_mode >= HGB_POLICY_ENFORCE_KILL) {
        bump_counter(2);
        hgb_bpf_send_signal(SIGKILL_NUM);
    }
    return 0;
}

SEC("cgroup/connect4")
int hgb_cg_connect4_imds_guard(struct bpf_sock_addr *ctx) {
    if (!ctx) {
        return 1;
    }
    __u32 pid = (__u32)(hgb_bpf_get_current_pid_tgid() >> 32);
    struct hgb_sandbox_policy pol = {};
    if (!resolve_effective_policy(&pol, pid) || !pol.deny_imds_ssrf) {
        return 1; /* Allow */
    }

    /* Block link-local 169.254.0.0/16 and Alibaba Cloud 100.100.100.200 metadata endpoints */
    __u32 dst_ip = ctx->user_ip4;
    int is_link_local_imds = ((dst_ip & __hgb_htonl(0xFFFF0000U)) == __hgb_htonl(0xA9FE0000U));
    int is_alibaba_imds = (dst_ip == __hgb_htonl(0x646464C8U));
    if (is_link_local_imds || is_alibaba_imds) {
        __u32 uid = (__u32)hgb_bpf_get_current_uid_gid();
        bump_counter(1);
        bump_counter(6);
        emit_event(pid, uid, 42 /* connect */, 3, pol.enforce_mode, dst_ip, (__u16)ctx->user_port);
        bump_counter(3);
        return 0; /* Kernel returns -EPERM immediately */
    }
    return 1;
}

SEC("cgroup/connect6")
int hgb_cg_connect6_imds_guard(struct bpf_sock_addr *ctx) {
    if (!ctx) {
        return 1;
    }
    __u32 pid = (__u32)(hgb_bpf_get_current_pid_tgid() >> 32);
    struct hgb_sandbox_policy pol = {};
    if (!resolve_effective_policy(&pol, pid) || !pol.deny_imds_ssrf) {
        return 1;
    }

    /*
     * Block cloud metadata endpoints over IPv6:
     * 1. IPv4-mapped IPv6 `::ffff:169.254.0.0/112`
     * 2. AWS/cloud IPv6 IMDS `fd00:ec2::/32` (specifically `fd00:ec2::254`)
     */
    int is_v4_mapped_imds = (ctx->user_ip6[0] == 0 && ctx->user_ip6[1] == 0 &&
        ctx->user_ip6[2] == __hgb_htonl(0x0000FFFFU) &&
        ((ctx->user_ip6[3] & __hgb_htonl(0xFFFF0000U)) == __hgb_htonl(0xA9FE0000U) ||
         ctx->user_ip6[3] == __hgb_htonl(0x646464C8U)));
    int is_aws_v6_imds = (ctx->user_ip6[0] == __hgb_htonl(0xFD000EC2U));
    int is_link_local_v6 = ((ctx->user_ip6[0] & __hgb_htonl(0xFFC00000U)) == __hgb_htonl(0xFE800000U));

    if (is_v4_mapped_imds || is_aws_v6_imds || is_link_local_v6) {
        __u32 uid = (__u32)hgb_bpf_get_current_uid_gid();
        bump_counter(1);
        bump_counter(6);
        emit_event(pid, uid, 42 /* connect6 */, 6, pol.enforce_mode, ctx->user_ip6[3], (__u16)ctx->user_port);
        bump_counter(4);
        return 0;
    }
    return 1;
}

SEC("tracepoint/sched/sched_process_exec")
int hgb_tp_sched_exec_audit(struct hgb_tp_sched_exec *ctx) {
    __u32 pid = (ctx && ctx->pid > 0) ? (__u32)ctx->pid : (__u32)(hgb_bpf_get_current_pid_tgid() >> 32);
    struct hgb_sandbox_policy pol = {};
    if (!resolve_effective_policy(&pol, pid) || !pol.audit_all_exec) {
        return 0;
    }

    __u32 uid = (__u32)hgb_bpf_get_current_uid_gid();
    bump_counter(5);
    emit_event(pid, uid, 59 /* execve */, 4, pol.enforce_mode, 0, 0);
    return 0;
}

/* Kernel-layer PID thermal/pressure governance thresholds (zero userspace hop) */
struct hgb_pid_governor_state {
    __u32 thermal_limit_mc;   /* millidegrees C, e.g. 78000 = 78.0C */
    __u32 mem_psi_limit_bps;  /* basis points, e.g. 1000 = 10.00% */
    __s32 last_control_u_milli;
    __u32 throttle_active;
    __u64 burst_triggers;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct hgb_pid_governor_state);
} hgb_pid_governor_map SEC(".maps");

static __always_inline __attribute__((unused)) int hgb_kernel_eval_thermal_trigger(__u32 temp_mc, __u32 psi_bps) {
    __u32 key = 0;
    struct hgb_pid_governor_state *st = hgb_bpf_map_lookup_elem(&hgb_pid_governor_map, &key);
    if (!st) {
        return 0;
    }
    if ((st->thermal_limit_mc > 0U && temp_mc >= st->thermal_limit_mc) ||
        (st->mem_psi_limit_bps > 0U && psi_bps >= st->mem_psi_limit_bps)) {
        __sync_fetch_and_add(&st->burst_triggers, 1ULL);
        st->throttle_active = 1U;
        return 1;
    }
    st->throttle_active = 0U;
    return 0;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
