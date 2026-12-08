/*
 * Hagibis execve & syscall interception shim for LD_PRELOAD.
 * Enforces process execution policies, environment sanitization,
 * seccomp-BPF syscall confinement, and OTel security event logging.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <spawn.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifndef PR_SET_NO_NEW_PRIVS
#define PR_SET_NO_NEW_PRIVS 38
#endif
#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif
#ifndef SECCOMP_FILTER_FLAG_TSYNC
#define SECCOMP_FILTER_FLAG_TSYNC (1UL << 0)
#endif

extern char **environ;

static int (*real_execve)(const char *pathname, char *const argv[], char *const envp[]) = NULL;
static int (*real_execv)(const char *pathname, char *const argv[]) = NULL;
static int (*real_execvp)(const char *file, char *const argv[]) = NULL;
static int (*real_execvpe)(const char *file, char *const argv[], char *const envp[]) = NULL;
static int (*real_execveat)(int dirfd, const char *pathname, char *const argv[], char *const envp[], int flags) = NULL;
static int (*real_posix_spawn)(pid_t *pid, const char *path,
                               const posix_spawn_file_actions_t *file_actions,
                               const posix_spawnattr_t *attrp,
                               char *const argv[], char *const envp[]) = NULL;
static int (*real_posix_spawnp)(pid_t *pid, const char *file,
                                const posix_spawn_file_actions_t *file_actions,
                                const posix_spawnattr_t *attrp,
                                char *const argv[], char *const envp[]) = NULL;

static atomic_int g_seccomp_installed = 0;

static void resolve_real_symbols(void) {
    if (!real_execve) {
        real_execve = dlsym(RTLD_NEXT, "execve");
    }
    if (!real_execv) {
        real_execv = dlsym(RTLD_NEXT, "execv");
    }
    if (!real_execvp) {
        real_execvp = dlsym(RTLD_NEXT, "execvp");
    }
    if (!real_execvpe) {
        real_execvpe = dlsym(RTLD_NEXT, "execvpe");
    }
    if (!real_execveat) {
        real_execveat = dlsym(RTLD_NEXT, "execveat");
    }
    if (!real_posix_spawn) {
        real_posix_spawn = dlsym(RTLD_NEXT, "posix_spawn");
    }
    if (!real_posix_spawnp) {
        real_posix_spawnp = dlsym(RTLD_NEXT, "posix_spawnp");
    }
}

typedef enum {
    SHIM_MODE_PASSTHROUGH = 0,
    SHIM_MODE_AUDIT = 1,
    SHIM_MODE_ENFORCE = 2,
} hgb_shim_mode_t;

static hgb_shim_mode_t get_shim_mode(void) {
    const char *m = getenv("HGB_SHIM_MODE");
    if (!m || !*m || strcmp(m, "passthrough") == 0) {
        return SHIM_MODE_PASSTHROUGH;
    }
    if (strcmp(m, "audit") == 0) {
        return SHIM_MODE_AUDIT;
    }
    if (strcmp(m, "enforce") == 0) {
        return SHIM_MODE_ENFORCE;
    }
    return SHIM_MODE_PASSTHROUGH;
}

static const char *path_basename_ptr(const char *p) {
    if (!p) return "";
    const char *slash = strrchr(p, '/');
    return slash ? (slash + 1) : p;
}

static size_t json_escape(char *dst, size_t dst_cap, const char *src) {
    if (!dst || dst_cap == 0) return 0;
    if (!src) {
        dst[0] = '\0';
        return 0;
    }
    size_t j = 0;
    for (size_t i = 0; src[i] != '\0' && j + 2 < dst_cap; ++i) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            if (j + 3 >= dst_cap) break;
            dst[j++] = '\\';
            dst[j++] = (char)c;
        } else if (c < 0x20 || c == 0x7f) {
            dst[j++] = ' ';
        } else {
            dst[j++] = (char)c;
        }
    }
    dst[j] = '\0';
    return j;
}

static void write_line_append(const char *path, const char *buf, size_t len) {
    if (!path || !*path || !buf || len == 0) return;
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd >= 0) {
        size_t off = 0;
        while (off < len) {
            ssize_t w = write(fd, buf + off, len - off);
            if (w <= 0) break;
            off += (size_t)w;
        }
        close(fd);
    }
}

static void emit_security_telemetry(const char *action, const char *syscall_name,
                                    const char *target_path, const char *reason,
                                    int blocked) {
    const char *shim_log = getenv("HGB_SHIM_LOG");
    const char *otel_sink = getenv("HGB_OTEL_SINK");
    const char *emit_otel = getenv("HGB_SHIM_EMIT_OTEL");

    int should_write_otel = (otel_sink && *otel_sink &&
                             (blocked || (emit_otel && strcmp(emit_otel, "1") == 0)));
    if ((!shim_log || !*shim_log) && !should_write_otel) {
        return;
    }

    char esc_path[256];
    char esc_reason[256];
    json_escape(esc_path, sizeof(esc_path), target_path ? target_path : "<null>");
    json_escape(esc_reason, sizeof(esc_reason), reason ? reason : "ok");

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    struct tm tm_utc;
    gmtime_r(&ts.tv_sec, &tm_utc);
    char iso_ts[40];
    snprintf(iso_ts, sizeof(iso_ts), "%04d-%02d-%02dT%02d:%02d:%02d.%03ld+00:00",
             tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
             tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec, ts.tv_nsec / 1000000L);

    unsigned long long unix_ms =
        (unsigned long long)ts.tv_sec * 1000ULL + (unsigned long long)(ts.tv_nsec / 1000000L);

    char json_buf[1400];
    int n = snprintf(
        json_buf, sizeof(json_buf),
        "{\"event_id\":\"shim-%d-%llu\",\"event_type\":\"security_incident_event\","
        "\"tenant_id\":\"default\",\"node_id\":\"host-execve-shim\","
        "\"severity\":\"%s\",\"timestamp_unix_ms\":%llu,\"timestamp_iso\":\"%s\","
        "\"summary\":\"%s %s: %s (%s)\","
        "\"attributes\":{\"component\":\"execve_shim\",\"action\":\"%s\","
        "\"syscall\":\"%s\",\"target\":\"%s\",\"reason\":\"%s\","
        "\"blocked\":%s,\"pid\":%d,\"uid\":%u}}\n",
        (int)getpid(), unix_ms,
        blocked ? "CRITICAL" : "INFO",
        unix_ms, iso_ts,
        action, syscall_name, esc_path, esc_reason,
        action, syscall_name, esc_path, esc_reason,
        blocked ? "true" : "false", (int)getpid(), (unsigned int)getuid());

    if (n > 0 && (size_t)n < sizeof(json_buf)) {
        if (shim_log && *shim_log) {
            write_line_append(shim_log, json_buf, (size_t)n);
        }
        if (should_write_otel) {
            write_line_append(otel_sink, json_buf, (size_t)n);
        }
    }
}

static int token_matches_list(const char *list_str, const char *pathname, const char *base) {
    if (!list_str || !*list_str) return 0;
    const char *cur = list_str;
    while (*cur) {
        while (*cur == ':' || *cur == ',' || *cur == ' ') cur++;
        if (!*cur) break;
        const char *end = cur;
        while (*end && *end != ':' && *end != ',') end++;
        size_t len = (size_t)(end - cur);
        if (len > 0) {
            if (cur[len - 1] == '/') {
                if (pathname && strncmp(pathname, cur, len) == 0) return 1;
            } else {
                if ((base && strlen(base) == len && strncmp(base, cur, len) == 0) ||
                    (pathname && strlen(pathname) == len && strncmp(pathname, cur, len) == 0)) {
                    return 1;
                }
            }
        }
        cur = end;
    }
    return 0;
}

static int has_dangerous_inline_shell(const char *base, char *const argv[]) {
    if (!base || !argv) return 0;
    if (strcmp(base, "sh") != 0 && strcmp(base, "bash") != 0 && strcmp(base, "dash") != 0) {
        return 0;
    }
    for (int i = 1; argv[i] != NULL; ++i) {
        if (strcmp(argv[i], "-c") == 0 && argv[i + 1] != NULL) {
            const char *script = argv[i + 1];
            if (strstr(script, "/dev/tcp/") || strstr(script, "/dev/udp/") ||
                strstr(script, "| sh") || strstr(script, "| bash") ||
                strstr(script, "|sh") || strstr(script, "|bash") ||
                strstr(script, "LD_PRELOAD=")) {
                return 1;
            }
        }
    }
    return 0;
}

static int evaluate_exec_policy(const char *pathname, char *const argv[], char *reason_out, size_t reason_cap) {
    static const char *DEFAULT_DENY =
        "nc,ncat,netcat,socat,nmap,masscan,insmod,rmmod,modprobe,kexec";
    static const char *NET_TOOLS_DENY = "curl,wget,ssh,scp,sftp,ftp";

    if (!pathname || !*pathname) {
        snprintf(reason_out, reason_cap, "empty executable path");
        return 0;
    }
    const char *base = path_basename_ptr(pathname);

    if (token_matches_list(DEFAULT_DENY, pathname, base)) {
        snprintf(reason_out, reason_cap, "binary on builtin security denylist");
        return 0;
    }

    const char *extra_deny = getenv("HGB_EXEC_DENYLIST");
    if (token_matches_list(extra_deny, pathname, base)) {
        snprintf(reason_out, reason_cap, "binary matched HGB_EXEC_DENYLIST");
        return 0;
    }

    const char *block_net = getenv("HGB_SHIM_BLOCK_NET_TOOLS");
    if (block_net && strcmp(block_net, "1") == 0 &&
        token_matches_list(NET_TOOLS_DENY, pathname, base)) {
        snprintf(reason_out, reason_cap, "network tool blocked by HGB_SHIM_BLOCK_NET_TOOLS");
        return 0;
    }

    const char *allow = getenv("HGB_EXEC_ALLOWLIST");
    if (allow && *allow && !token_matches_list(allow, pathname, base)) {
        snprintf(reason_out, reason_cap, "binary not present in HGB_EXEC_ALLOWLIST");
        return 0;
    }

    const char *block_shell = getenv("HGB_SHIM_BLOCK_INLINE_SHELL");
    if (block_shell && strcmp(block_shell, "1") == 0 &&
        has_dangerous_inline_shell(base, argv)) {
        snprintf(reason_out, reason_cap, "suspicious shell escape pattern blocked");
        return 0;
    }

    snprintf(reason_out, reason_cap, "policy_ok");
    return 1;
}

static int is_dangerous_env_entry(const char *entry, int lock_preload) {
    static const char *DANGEROUS_PREFIXES[] = {
        "BASH_ENV=",
        "ENV=",
        "PYTHONINSPECT=",
        "PERL5OPT=",
        "RUBYOPT=",
        "GCONV_PATH=",
        "HOSTALIASES=",
        "IFS=",
    };
    if (!entry) return 0;
    for (size_t i = 0; i < sizeof(DANGEROUS_PREFIXES) / sizeof(DANGEROUS_PREFIXES[0]); ++i) {
        if (strncmp(entry, DANGEROUS_PREFIXES[i], strlen(DANGEROUS_PREFIXES[i])) == 0) {
            return 1;
        }
    }
    if (lock_preload && strncmp(entry, "LD_DEBUG=", 9) == 0) {
        return 1;
    }
    return 0;
}

static char **build_sanitized_env(char *const envp[], int *allocated_out) {
    *allocated_out = 0;
    if (!envp) return NULL;
    size_t count = 0;
    while (envp[count] != NULL) count++;
    int lock_preload = 0;
    const char *lp = getenv("HGB_SHIM_LOCK_PRELOAD");
    if (lp && strcmp(lp, "1") == 0) lock_preload = 1;

    char **clean = (char **)calloc(count + 1, sizeof(char *));
    if (!clean) return (char **)envp;
    size_t out_i = 0;
    for (size_t i = 0; i < count; ++i) {
        if (!is_dangerous_env_entry(envp[i], lock_preload)) {
            clean[out_i++] = envp[i];
        }
    }
    clean[out_i] = NULL;
    *allocated_out = 1;
    return clean;
}

int hgb_install_seccomp_filter(void) {
#if defined(__x86_64__)
    int expected = 0;
    if (!atomic_compare_exchange_strong(&g_seccomp_installed, &expected, 1)) {
        return 0;
    }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return -1;
    }

    int allow_bpf = 0;
    const char *ebpf_env = getenv("HGB_SECCOMP_ALLOW_BPF");
    if (ebpf_env && strcmp(ebpf_env, "1") == 0) allow_bpf = 1;

    int allow_perf = 0;
    const char *perf_env = getenv("HGB_SECCOMP_ALLOW_PERF");
    if (perf_env && strcmp(perf_env, "1") == 0) allow_perf = 1;

    int block_unshare = 0;
    const char *unshare_env = getenv("HGB_SECCOMP_BLOCK_UNSHARE");
    if (unshare_env && strcmp(unshare_env, "1") == 0) block_unshare = 1;

    struct sock_filter filter[48];
    unsigned short idx = 0;

    /* Validate architecture == AUDIT_ARCH_X86_64 */
    filter[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
    filter[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0);
    filter[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);

    /* Load syscall number */
    filter[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));

    const uint32_t deny_base[] = {
        __NR_ptrace,
        __NR_kexec_load,
#ifdef __NR_kexec_file_load
        __NR_kexec_file_load,
#endif
        __NR_init_module,
        __NR_finit_module,
        __NR_delete_module,
        __NR_acct,
        __NR_swapon,
        __NR_swapoff,
        __NR_mount,
        __NR_umount2,
        __NR_pivot_root,
#ifdef __NR_userfaultfd
        __NR_userfaultfd,
#endif
        __NR_keyctl,
        __NR_add_key,
        __NR_request_key,
    };

    for (size_t i = 0; i < sizeof(deny_base) / sizeof(deny_base[0]); ++i) {
        filter[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, deny_base[i], 0, 1);
        filter[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & 0x0000ffffU));
    }
    if (!allow_bpf) {
#ifdef __NR_bpf
        filter[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_bpf, 0, 1);
        filter[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & 0x0000ffffU));
#endif
    }
    if (!allow_perf) {
#ifdef __NR_perf_event_open
        filter[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_perf_event_open, 0, 1);
        filter[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & 0x0000ffffU));
#endif
    }
    if (block_unshare) {
        filter[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_unshare, 0, 1);
        filter[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & 0x0000ffffU));
    }

    filter[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);

    struct sock_fprog prog = {
        .len = idx,
        .filter = filter,
    };

    long rc = -1;
#ifdef __NR_seccomp
    rc = syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog);
#endif
    if (rc != 0) {
        if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) {
            return -1;
        }
    }
    return 0;
#else
    return 0;
#endif
}

static void maybe_install_seccomp_from_env(int in_exec_path) {
    const char *sec_env = getenv("HGB_SECCOMP_ENFORCE");
    if (!sec_env || strcmp(sec_env, "1") != 0) {
        return;
    }
    const char *defer = getenv("HGB_SECCOMP_DEFER_EXEC");
    if (!in_exec_path && defer && strcmp(defer, "1") == 0) {
        return;
    }
    if (hgb_install_seccomp_filter() != 0) {
        emit_security_telemetry("seccomp_install_failed", "prctl", "self", "PR_SET_SECCOMP failed", 1);
    }
}

__attribute__((constructor))
static void hgb_shim_ctor(void) {
    resolve_real_symbols();
    if (get_shim_mode() == SHIM_MODE_ENFORCE) {
        char exe_buf[512];
        ssize_t n = readlink("/proc/self/exe", exe_buf, sizeof(exe_buf) - 1);
        if (n > 0) {
            exe_buf[n] = '\0';
            char reason[128];
            if (!evaluate_exec_policy(exe_buf, NULL, reason, sizeof(reason))) {
                emit_security_telemetry("exec_denied_ctor", "ctor", exe_buf, reason, 1);
                _exit(126);
            }
        }
    }
    maybe_install_seccomp_from_env(0);
}

int execve(const char *pathname, char *const argv[], char *const envp[]) {
    resolve_real_symbols();
    maybe_install_seccomp_from_env(1);

    hgb_shim_mode_t mode = get_shim_mode();
    if (mode != SHIM_MODE_PASSTHROUGH) {
        char reason[128];
        int allowed = evaluate_exec_policy(pathname, argv, reason, sizeof(reason));
        if (!allowed && mode == SHIM_MODE_ENFORCE) {
            emit_security_telemetry("exec_denied", "execve", pathname, reason, 1);
            errno = EPERM;
            return -1;
        }
        emit_security_telemetry(allowed ? "exec_allowed" : "exec_audit_violation",
                                "execve", pathname, reason, !allowed);
        if (mode == SHIM_MODE_ENFORCE) {
            int allocated = 0;
            char **clean_env = build_sanitized_env(envp, &allocated);
            int rc = real_execve(pathname, argv, clean_env ? clean_env : envp);
            int saved = errno;
            if (allocated) free(clean_env);
            errno = saved;
            return rc;
        }
    }
    return real_execve(pathname, argv, envp);
}

int execv(const char *pathname, char *const argv[]) {
    resolve_real_symbols();
    maybe_install_seccomp_from_env(1);

    hgb_shim_mode_t mode = get_shim_mode();
    if (mode != SHIM_MODE_PASSTHROUGH) {
        char reason[128];
        int allowed = evaluate_exec_policy(pathname, argv, reason, sizeof(reason));
        if (!allowed && mode == SHIM_MODE_ENFORCE) {
            emit_security_telemetry("exec_denied", "execv", pathname, reason, 1);
            errno = EPERM;
            return -1;
        }
        emit_security_telemetry(allowed ? "exec_allowed" : "exec_audit_violation",
                                "execv", pathname, reason, !allowed);
    }
    return real_execv ? real_execv(pathname, argv) : execve(pathname, argv, environ);
}

int execvp(const char *file, char *const argv[]) {
    resolve_real_symbols();
    maybe_install_seccomp_from_env(1);

    hgb_shim_mode_t mode = get_shim_mode();
    if (mode != SHIM_MODE_PASSTHROUGH) {
        char reason[128];
        int allowed = evaluate_exec_policy(file, argv, reason, sizeof(reason));
        if (!allowed && mode == SHIM_MODE_ENFORCE) {
            emit_security_telemetry("exec_denied", "execvp", file, reason, 1);
            errno = EPERM;
            return -1;
        }
        emit_security_telemetry(allowed ? "exec_allowed" : "exec_audit_violation",
                                "execvp", file, reason, !allowed);
    }
    return real_execvp(file, argv);
}

int execvpe(const char *file, char *const argv[], char *const envp[]) {
    resolve_real_symbols();
    maybe_install_seccomp_from_env(1);

    hgb_shim_mode_t mode = get_shim_mode();
    if (mode != SHIM_MODE_PASSTHROUGH) {
        char reason[128];
        int allowed = evaluate_exec_policy(file, argv, reason, sizeof(reason));
        if (!allowed && mode == SHIM_MODE_ENFORCE) {
            emit_security_telemetry("exec_denied", "execvpe", file, reason, 1);
            errno = EPERM;
            return -1;
        }
        emit_security_telemetry(allowed ? "exec_allowed" : "exec_audit_violation",
                                "execvpe", file, reason, !allowed);
    }
    return real_execvpe ? real_execvpe(file, argv, envp) : real_execve(file, argv, envp);
}

int execveat(int dirfd, const char *pathname, char *const argv[], char *const envp[], int flags) {
    resolve_real_symbols();
    maybe_install_seccomp_from_env(1);

    hgb_shim_mode_t mode = get_shim_mode();
    if (mode != SHIM_MODE_PASSTHROUGH) {
        char reason[128];
        int allowed = evaluate_exec_policy(pathname, argv, reason, sizeof(reason));
        if (!allowed && mode == SHIM_MODE_ENFORCE) {
            emit_security_telemetry("exec_denied", "execveat", pathname, reason, 1);
            errno = EPERM;
            return -1;
        }
        emit_security_telemetry(allowed ? "exec_allowed" : "exec_audit_violation",
                                "execveat", pathname, reason, !allowed);
    }
    return real_execveat(dirfd, pathname, argv, envp, flags);
}

int posix_spawn(pid_t *pid, const char *path,
                const posix_spawn_file_actions_t *file_actions,
                const posix_spawnattr_t *attrp,
                char *const argv[], char *const envp[]) {
    resolve_real_symbols();
    maybe_install_seccomp_from_env(1);

    hgb_shim_mode_t mode = get_shim_mode();
    if (mode != SHIM_MODE_PASSTHROUGH) {
        char reason[128];
        int allowed = evaluate_exec_policy(path, argv, reason, sizeof(reason));
        if (!allowed && mode == SHIM_MODE_ENFORCE) {
            emit_security_telemetry("exec_denied", "posix_spawn", path, reason, 1);
            return EPERM;
        }
        emit_security_telemetry(allowed ? "exec_allowed" : "exec_audit_violation",
                                "posix_spawn", path, reason, !allowed);
        if (mode == SHIM_MODE_ENFORCE) {
            int allocated = 0;
            char **clean_env = build_sanitized_env(envp, &allocated);
            int rc = real_posix_spawn(pid, path, file_actions, attrp, argv, clean_env ? clean_env : envp);
            if (allocated) free(clean_env);
            return rc;
        }
    }
    return real_posix_spawn(pid, path, file_actions, attrp, argv, envp);
}

int posix_spawnp(pid_t *pid, const char *file,
                 const posix_spawn_file_actions_t *file_actions,
                 const posix_spawnattr_t *attrp,
                 char *const argv[], char *const envp[]) {
    resolve_real_symbols();
    maybe_install_seccomp_from_env(1);

    hgb_shim_mode_t mode = get_shim_mode();
    if (mode != SHIM_MODE_PASSTHROUGH) {
        char reason[128];
        int allowed = evaluate_exec_policy(file, argv, reason, sizeof(reason));
        if (!allowed && mode == SHIM_MODE_ENFORCE) {
            emit_security_telemetry("exec_denied", "posix_spawnp", file, reason, 1);
            return EPERM;
        }
        emit_security_telemetry(allowed ? "exec_allowed" : "exec_audit_violation",
                                "posix_spawnp", file, reason, !allowed);
        if (mode == SHIM_MODE_ENFORCE) {
            int allocated = 0;
            char **clean_env = build_sanitized_env(envp, &allocated);
            int rc = real_posix_spawnp(pid, file, file_actions, attrp, argv, clean_env ? clean_env : envp);
            if (allocated) free(clean_env);
            return rc;
        }
    }
    return real_posix_spawnp(pid, file, file_actions, attrp, argv, envp);
}
