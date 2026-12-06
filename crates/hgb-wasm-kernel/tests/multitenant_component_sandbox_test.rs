use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use hgb_wasm_kernel::{
    resolve_jailed_path, AbiError, AllowedNetEndpoint, DynamicCapabilityManager,
    MultiTenantComponentSandbox, PathJailedMount, TenantSandboxPolicy, CAP_ERR_DENIED,
    CAP_ERR_QUOTA_EXCEEDED, CAP_OK, HGB_EVAL_OP_CONTROLLED_ALLOC, HGB_EVAL_OP_ENV_GET,
    HGB_EVAL_OP_FS_READ, HGB_EVAL_OP_FS_WRITE, HGB_EVAL_OP_NET_CONNECT, HGB_EVAL_OP_PING,
};

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("{}_{}_{}", prefix, std::process::id(), ts));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create isolated test temp dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn load_real_zig_kernel_wasm() -> Vec<u8> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let wasm_path = manifest_dir.join("zig-out/bin/hgb_kernel.wasm");
    assert!(
        wasm_path.exists(),
        "Compiled Zig kernel missing at {:?} — run `zig build --release=small` inside crates/hgb-wasm-kernel",
        wasm_path
    );
    let bytes = fs::read(&wasm_path).expect("read compiled hgb_kernel.wasm");
    assert!(bytes.starts_with(b"\0asm"), "hgb_kernel.wasm must have valid WASM binary magic");
    bytes
}

#[test]
fn real_zig_kernel_wasm_exists_and_executes_consolidated_eval() {
    let wasm_bytes = load_real_zig_kernel_wasm();
    let cap_mgr = Arc::new(DynamicCapabilityManager::new());
    let sandbox = MultiTenantComponentSandbox::new(cap_mgr).expect("init sandbox");

    let policy = TenantSandboxPolicy::new("tenant_zig_ping")
        .with_max_memory_bytes(32 * 1024 * 1024)
        .with_max_fuel(20_000_000);

    let audit = sandbox
        .execute_zig_kernel_eval(&policy, &wasm_bytes, HGB_EVAL_OP_PING, b"tenant_a")
        .expect("execute Zig hgb_tenant_sandbox_eval ping");

    assert!(audit.status_code > 0);
    assert_eq!(audit.output, b"eval:tenant_a");
    assert_eq!(audit.module_blake3, *blake3::hash(&wasm_bytes).as_bytes());
    assert!(audit.fuel_consumed > 0);
    assert!(audit.memory_peak_bytes >= 16 * 1024 * 1024);
    assert!(audit.denied_capabilities.is_empty());
    assert!(audit.verify_signature().is_ok());
}

#[test]
fn multi_tenant_isolated_memory_cannot_leak_across_tenants() {
    let isolation_wat = br#"
        (module
            (memory (export "memory") 1)
            (global $counter (mut i32) (i32.const 0))
            (func (export "write_secret") (result i32)
                (i32.store (i32.const 256) (i32.const 0x48474253))
                (global.set $counter (i32.const 777))
                (global.get $counter)
            )
            (func (export "read_secret") (result i32)
                (i32.add (i32.load (i32.const 256)) (global.get $counter))
            )
        )
    "#;

    let cap_mgr = Arc::new(DynamicCapabilityManager::new());
    let sandbox = MultiTenantComponentSandbox::new(cap_mgr).expect("init sandbox");

    let policy_a = TenantSandboxPolicy::new("tenant_a")
        .with_max_memory_bytes(2 * 1024 * 1024)
        .with_env("TENANT_SECRET", "alpha_only");
    let policy_b = TenantSandboxPolicy::new("tenant_b")
        .with_max_memory_bytes(2 * 1024 * 1024)
        .with_env("TENANT_SECRET", "beta_only");

    let mut inst_a = sandbox
        .instantiate_tenant_instance(&policy_a, isolation_wat)
        .expect("instantiate tenant_a");
    let mut inst_b = sandbox
        .instantiate_tenant_instance(&policy_b, isolation_wat)
        .expect("instantiate tenant_b");

    let a_write = inst_a.call_i32_unit("write_secret").expect("tenant_a write");
    assert_eq!(a_write.status_code, 777);
    let a_read = inst_a.call_i32_unit("read_secret").expect("tenant_a read");
    assert_eq!(a_read.status_code, 0x4847_4253 + 777);

    // Tenant B shares the exact same sandbox engine and compiled module shape but has clean isolated Store memory & globals.
    let b_read = inst_b.call_i32_unit("read_secret").expect("tenant_b read");
    assert_eq!(b_read.status_code, 0, "tenant_a linear memory or global leaked into tenant_b");

    // Also verify Zig kernel env isolation per tenant.
    let zig_wasm = load_real_zig_kernel_wasm();
    let policy_zig_a = TenantSandboxPolicy::new("zig_a")
        .with_max_memory_bytes(32 * 1024 * 1024)
        .with_env("TENANT_SECRET", "alpha_only");
    let policy_zig_b = TenantSandboxPolicy::new("zig_b")
        .with_max_memory_bytes(32 * 1024 * 1024)
        .with_env("TENANT_SECRET", "beta_only");

    let env_a = sandbox
        .execute_zig_kernel_eval(&policy_zig_a, &zig_wasm, HGB_EVAL_OP_ENV_GET, b"TENANT_SECRET")
        .expect("env lookup tenant A");
    let env_b = sandbox
        .execute_zig_kernel_eval(&policy_zig_b, &zig_wasm, HGB_EVAL_OP_ENV_GET, b"TENANT_SECRET")
        .expect("env lookup tenant B");
    assert_eq!(env_a.output, b"alpha_only");
    assert_eq!(env_b.output, b"beta_only");
}

#[test]
fn fs_path_jail_ro_rw_traversal_symlink_and_env_enforcement() {
    let tmp = TempDirGuard::new("hgb_mt_fs_jail");
    let ro_dir = tmp.path().join("tenant_a/ro");
    let rw_dir = tmp.path().join("tenant_a/rw");
    let outside_dir = tmp.path().join("outside");
    fs::create_dir_all(&ro_dir).unwrap();
    fs::create_dir_all(&rw_dir).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    let ro_file = ro_dir.join("config.txt");
    fs::write(&ro_file, b"ro_tenant_a_cfg").unwrap();
    let outside_secret = outside_dir.join("host_secret.txt");
    fs::write(&outside_secret, b"TOP_SECRET_HOST_DATA").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(&outside_secret, rw_dir.join("escape_file_link")).unwrap();
        symlink(&outside_dir, rw_dir.join("escape_dir_link")).unwrap();
        symlink(tmp.path().join("does_not_exist_target"), rw_dir.join("dangling_link")).unwrap();
    }

    // Verify canonical ancestor resolution on new files and strict traversal blocking.
    assert_eq!(
        resolve_jailed_path(&rw_dir, "../../outside/host_secret.txt"),
        Err(AbiError::PermissionDenied)
    );
    assert_eq!(
        resolve_jailed_path(&rw_dir, "/etc/passwd"),
        Err(AbiError::PermissionDenied)
    );
    let future_path = resolve_jailed_path(&rw_dir, "future_subdir/new_file.txt").unwrap();
    assert!(future_path.starts_with(fs::canonicalize(&rw_dir).unwrap()));

    #[cfg(unix)]
    {
        assert_eq!(
            resolve_jailed_path(&rw_dir, "escape_file_link"),
            Err(AbiError::PermissionDenied)
        );
        assert_eq!(
            resolve_jailed_path(&rw_dir, "escape_dir_link/host_secret.txt"),
            Err(AbiError::PermissionDenied)
        );
        assert_eq!(
            resolve_jailed_path(&rw_dir, "dangling_link"),
            Err(AbiError::PermissionDenied)
        );
    }

    let zig_wasm = load_real_zig_kernel_wasm();
    let cap_mgr = Arc::new(DynamicCapabilityManager::new());
    let sandbox = MultiTenantComponentSandbox::new(cap_mgr).expect("init sandbox");

    let policy = TenantSandboxPolicy::new("tenant_a_fs")
        .with_max_memory_bytes(32 * 1024 * 1024)
        .with_mount(PathJailedMount::read_only(&ro_dir).with_virtual_mount("tenant_a/ro"))
        .with_mount(PathJailedMount::read_write(&rw_dir, 48).with_virtual_mount("tenant_a/rw"))
        .with_env("HGB_MODE", "zero_trust");

    // 1. Permitted write & read inside RW mount (including creating new subdirectory).
    let write_ok = sandbox
        .execute_zig_kernel_eval(
            &policy,
            &zig_wasm,
            HGB_EVAL_OP_FS_WRITE,
            b"tenant_a/rw/sub/notes.txt\0hello_zig_jail",
        )
        .expect("permitted fs_write");
    assert_eq!(write_ok.status_code, 14);
    assert_eq!(fs::read(rw_dir.join("sub/notes.txt")).unwrap(), b"hello_zig_jail");

    let read_ok = sandbox
        .execute_zig_kernel_eval(&policy, &zig_wasm, HGB_EVAL_OP_FS_READ, b"tenant_a/rw/sub/notes.txt")
        .expect("permitted fs_read");
    assert_eq!(read_ok.status_code, 14);
    assert_eq!(read_ok.output, b"hello_zig_jail");

    // 2. Permitted read on RO mount, denied write on RO mount.
    let ro_read = sandbox
        .execute_zig_kernel_eval(&policy, &zig_wasm, HGB_EVAL_OP_FS_READ, b"tenant_a/ro/config.txt")
        .expect("permitted RO read");
    assert_eq!(ro_read.status_code, 15);
    assert_eq!(ro_read.output, b"ro_tenant_a_cfg");

    let ro_write_denied = sandbox
        .execute_zig_kernel_eval(
            &policy,
            &zig_wasm,
            HGB_EVAL_OP_FS_WRITE,
            b"tenant_a/ro/config.txt\0tamper",
        )
        .expect("RO write cleanly denied");
    assert_eq!(ro_write_denied.status_code, CAP_ERR_DENIED);
    assert!(!ro_write_denied.denied_capabilities.is_empty());
    assert_eq!(fs::read(&ro_file).unwrap(), b"ro_tenant_a_cfg");
    assert!(ro_write_denied.verify_signature().is_ok());

    // 3. Traversal, absolute path, and symlink escapes must all return CAP_ERR_DENIED.
    for escape_path in [
        "../../etc/passwd",
        "tenant_a/rw/../../outside/host_secret.txt",
        "/etc/passwd",
    ] {
        let audit = sandbox
            .execute_zig_kernel_eval(&policy, &zig_wasm, HGB_EVAL_OP_FS_READ, escape_path.as_bytes())
            .expect("traversal call completes with denied code");
        assert_eq!(audit.status_code, CAP_ERR_DENIED, "expected denial for {}", escape_path);
        assert!(!audit.denied_capabilities.is_empty());
    }

    #[cfg(unix)]
    for sym_path in [
        "tenant_a/rw/escape_file_link",
        "tenant_a/rw/escape_dir_link/host_secret.txt",
        "tenant_a/rw/dangling_link",
    ] {
        let audit = sandbox
            .execute_zig_kernel_eval(&policy, &zig_wasm, HGB_EVAL_OP_FS_READ, sym_path.as_bytes())
            .expect("symlink escape completes with denied code");
        assert_eq!(audit.status_code, CAP_ERR_DENIED, "expected symlink denial for {}", sym_path);
    }

    // 4. Write byte quota enforcement.
    let over_quota = sandbox
        .execute_zig_kernel_eval(
            &policy,
            &zig_wasm,
            HGB_EVAL_OP_FS_WRITE,
            b"tenant_a/rw/big.bin\0012345678901234567890123456789012345678901234567890123456789",
        )
        .expect("write quota enforced");
    assert_eq!(over_quota.status_code, CAP_ERR_QUOTA_EXCEEDED);

    // 5. Env allowlist enforcement.
    let env_ok = sandbox
        .execute_zig_kernel_eval(&policy, &zig_wasm, HGB_EVAL_OP_ENV_GET, b"HGB_MODE")
        .expect("allowed env");
    assert_eq!(env_ok.output, b"zero_trust");

    let env_denied = sandbox
        .execute_zig_kernel_eval(&policy, &zig_wasm, HGB_EVAL_OP_ENV_GET, b"AWS_SECRET_ACCESS_KEY")
        .expect("denied env");
    assert_eq!(env_denied.status_code, CAP_ERR_DENIED);
    assert!(env_denied
        .denied_capabilities
        .iter()
        .any(|d| d.capability == "env_get" && d.target == "AWS_SECRET_ACCESS_KEY"));
}

#[test]
fn ssrf_blocking_and_real_loopback_tcp_roundtrip() {
    let zig_wasm = load_real_zig_kernel_wasm();
    let cap_mgr = Arc::new(DynamicCapabilityManager::new());
    let sandbox = MultiTenantComponentSandbox::new(cap_mgr).expect("init sandbox");

    // 1. Even with wildcard '*' port 80, SSRF private CIDRs & link-local IMDS must be blocked when allow_private_loopback=false.
    let wildcard_no_ssrf_policy = TenantSandboxPolicy::new("tenant_ssrf")
        .with_max_memory_bytes(32 * 1024 * 1024)
        .with_net_endpoint(AllowedNetEndpoint::new("https", "api.tenant-a.internal", 443))
        .with_net_endpoint(AllowedNetEndpoint::new("http", "*", 80));

    let allowed_connect = sandbox
        .execute_zig_kernel_eval(
            &wildcard_no_ssrf_policy,
            &zig_wasm,
            HGB_EVAL_OP_NET_CONNECT,
            b"api.tenant-a.internal:443",
        )
        .expect("allowed endpoint");
    assert_eq!(allowed_connect.status_code, CAP_OK);

    for denied_target in [
        "api.tenant-a.internal:8080",
        "169.254.169.254:80",
        "127.0.0.1:80",
        "10.0.0.1:80",
        "192.168.1.50:80",
        "localhost:80",
        "[::ffff:169.254.169.254]:80",
    ] {
        let audit = sandbox
            .execute_zig_kernel_eval(
                &wildcard_no_ssrf_policy,
                &zig_wasm,
                HGB_EVAL_OP_NET_CONNECT,
                denied_target.as_bytes(),
            )
            .expect("ssrf check returns audit");
        assert_eq!(audit.status_code, CAP_ERR_DENIED, "target {} must be SSRF-blocked", denied_target);
        assert!(!audit.denied_capabilities.is_empty());
    }

    // Link-local 169.254.169.254 remains unconditionally blocked even when allow_private_loopback=true.
    let loopback_policy_imds = TenantSandboxPolicy::new("tenant_imds_guard")
        .with_max_memory_bytes(32 * 1024 * 1024)
        .with_allow_private_loopback(true)
        .with_net_endpoint(AllowedNetEndpoint::new("http", "*", 80));
    let imds_audit = sandbox
        .execute_zig_kernel_eval(
            &loopback_policy_imds,
            &zig_wasm,
            HGB_EVAL_OP_NET_CONNECT,
            b"169.254.169.254:80",
        )
        .expect("imds blocked even when loopback permitted");
    assert_eq!(imds_audit.status_code, CAP_ERR_DENIED);

    // 2. Real loopback TCP server roundtrip via env.hgb_cap_net_tcp_roundtrip.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback TcpListener");
    let port = listener.local_addr().unwrap().port();

    let server_handle = thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept guest loopback tcp");
        let mut req = Vec::new();
        sock.read_to_end(&mut req).expect("read request from guest");
        assert_eq!(&req, b"PING_HGB_TCP");
        sock.write_all(b"PONG_HGB_OK").expect("write response to guest");
    });

    let tcp_wat = format!(
        r#"
        (module
            (import "env" "hgb_cap_net_tcp_roundtrip"
                (func $tcp_rt (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (data (i32.const 0) "127.0.0.1")
            (data (i32.const 64) "PING_HGB_TCP")
            (func (export "roundtrip") (result i32)
                (local $rc i32)
                (local.set $rc
                    (call $tcp_rt
                        (i32.const 0) (i32.const 9)
                        (i32.const {port})
                        (i32.const 64) (i32.const 12)
                        (i32.const 256) (i32.const 256)))
                (if (i32.lt_s (local.get $rc) (i32.const 0))
                    (then (return (local.get $rc))))
                (if (i32.and
                        (i32.eq (local.get $rc) (i32.const 11))
                        (i32.eq (i32.load (i32.const 256)) (i32.const 0x474E4F50)))
                    (then (return (i32.const 11))))
                (i32.const -99)
            )
        )
        "#,
        port = port
    );

    // Without allow_private_loopback, loopback TCP connect is denied cleanly before socket I/O.
    let denied_tcp_policy = TenantSandboxPolicy::new("tenant_tcp_denied")
        .with_max_memory_bytes(2 * 1024 * 1024)
        .with_net_endpoint(AllowedNetEndpoint::new("tcp", "127.0.0.1", port));
    let denied_tcp = sandbox
        .execute_plugin_consolidated(&denied_tcp_policy, tcp_wat.as_bytes(), "roundtrip", b"")
        .expect("loopback denied without explicit opt-in");
    assert_eq!(denied_tcp.status_code, CAP_ERR_DENIED);

    // With explicit loopback permission + matching host & port, real TCP roundtrip succeeds!
    let allowed_tcp_policy = TenantSandboxPolicy::new("tenant_tcp_ok")
        .with_max_memory_bytes(2 * 1024 * 1024)
        .with_net_endpoint(AllowedNetEndpoint::tcp_loopback("127.0.0.1", port));
    let ok_tcp = sandbox
        .execute_plugin_consolidated(&allowed_tcp_policy, tcp_wat.as_bytes(), "roundtrip", b"")
        .expect("real loopback TCP roundtrip succeeds");
    assert_eq!(ok_tcp.status_code, 11);
    assert!(ok_tcp.denied_capabilities.is_empty());
    assert!(ok_tcp.verify_signature().is_ok());

    server_handle.join().expect("loopback TCP server completed");
}

#[test]
fn memory_bomb_and_fuel_and_epoch_quotas_trap_cleanly() {
    let cap_mgr = Arc::new(DynamicCapabilityManager::new());
    let sandbox = MultiTenantComponentSandbox::new(cap_mgr).expect("init sandbox");

    // 1. memory.grow bomb exceeds StoreLimits -> traps cleanly.
    let grow_bomb_wat = br#"
        (module
            (memory (export "memory") 1)
            (func (export "bomb") (result i32)
                (local $prev i32)
                (local.set $prev (memory.grow (i32.const 32)))
                (if (i32.lt_s (local.get $prev) (i32.const 0))
                    (then (unreachable)))
                (i32.store (i32.const 131072) (i32.const 1))
                (i32.const 0)
            )
        )
    "#;
    let strict_mem_policy = TenantSandboxPolicy::new("tenant_mem_bomb")
        .with_max_memory_bytes(2 * 65_536)
        .with_max_fuel(1_000_000);
    let bomb_err = sandbox
        .execute_plugin_consolidated(&strict_mem_policy, grow_bomb_wat, "bomb", b"")
        .expect_err("memory.grow bomb must trap under StoreLimits");
    assert!(matches!(
        bomb_err,
        AbiError::ExecutionTrapped { .. } | AbiError::LinearMemoryCapExceeded { .. }
    ));

    // 2. Oversized initial linear memory rejected at instantiation by StoreLimits.
    let initial_bomb_wat = br#"(module (memory (export "memory") 64) (func (export "noop") (result i32) (i32.const 0)))"#;
    let init_err = sandbox
        .execute_plugin_consolidated(&strict_mem_policy, initial_bomb_wat, "noop", b"")
        .expect_err("oversized initial memory must exceed StoreLimits");
    assert!(matches!(
        init_err,
        AbiError::LinearMemoryCapExceeded { .. } | AbiError::ExecutionTrapped { .. }
    ));

    // 3. Controlled Zig kernel linear allocation inside StoreLimits cap vs exceeding StoreLimits cap.
    let zig_wasm = load_real_zig_kernel_wasm();
    let zig_mem_policy = TenantSandboxPolicy::new("tenant_zig_mem")
        .with_max_memory_bytes(24 * 1024 * 1024)
        .with_max_fuel(20_000_000);
    let ok_alloc = sandbox
        .execute_zig_kernel_eval(&zig_mem_policy, &zig_wasm, HGB_EVAL_OP_CONTROLLED_ALLOC, b"4096")
        .expect("small controlled alloc");
    assert_eq!(ok_alloc.output, b"alloc_ok");
    let capped_alloc = sandbox
        .execute_zig_kernel_eval(
            &zig_mem_policy,
            &zig_wasm,
            HGB_EVAL_OP_CONTROLLED_ALLOC,
            b"33554432",
        )
        .expect("32 MiB alloc blocked cleanly by StoreLimits inside 24 MiB jail");
    assert_eq!(capped_alloc.status_code, CAP_ERR_QUOTA_EXCEEDED);

    // 4. Infinite loop traps deterministically via fuel exhaustion AND via wall-time epoch watchdog.
    let inf_loop_wat = br#"
        (module
            (memory (export "memory") 1)
            (func (export "spin") (result i32)
                (loop $forever
                    (br $forever))
                (i32.const 0)
            )
        )
    "#;
    let fuel_policy = TenantSandboxPolicy::new("tenant_fuel_loop")
        .with_max_memory_bytes(1024 * 1024)
        .with_max_fuel(5_000)
        .with_max_wall_time_ms(5_000);
    let fuel_err = sandbox
        .execute_plugin_consolidated(&fuel_policy, inf_loop_wat, "spin", b"")
        .expect_err("infinite loop must trap on OutOfFuel");
    assert!(matches!(fuel_err, AbiError::FuelExhausted { .. }), "unexpected: {:?}", fuel_err);

    let epoch_policy = TenantSandboxPolicy::new("tenant_epoch_loop")
        .with_max_memory_bytes(1024 * 1024)
        .with_max_fuel(100_000_000_000)
        .with_max_wall_time_ms(40);
    let epoch_err = sandbox
        .execute_plugin_consolidated(&epoch_policy, inf_loop_wat, "spin", b"")
        .expect_err("infinite loop must trap via background epoch watchdog");
    assert!(matches!(epoch_err, AbiError::EpochInterruption { .. }), "unexpected: {:?}", epoch_err);
}

#[test]
fn live_atomic_capability_revocation_denies_subsequent_calls_with_zero_restart() {
    let tmp = TempDirGuard::new("hgb_mt_revoke");
    fs::write(tmp.path().join("doc.txt"), b"live_secret_doc").unwrap();

    let zig_wasm = load_real_zig_kernel_wasm();
    let cap_mgr = Arc::new(DynamicCapabilityManager::new());
    let sandbox = MultiTenantComponentSandbox::new(cap_mgr.clone()).expect("init sandbox");

    let token_id = 42u64;
    let policy = TenantSandboxPolicy::new("tenant_live_revoke")
        .with_max_memory_bytes(32 * 1024 * 1024)
        .with_mount(PathJailedMount::read_only(tmp.path()))
        .with_env("HGB_MODE", "zero_trust")
        .with_token_id(token_id);

    let mut live_instance = sandbox
        .instantiate_tenant_instance(&policy, &zig_wasm)
        .expect("instantiate live tenant instance");

    // Step 1: Prior to revocation, capabilities succeed on the live instance.
    let env_before = live_instance
        .eval_zig_sandbox(HGB_EVAL_OP_ENV_GET, b"HGB_MODE", 256)
        .expect("env call before revocation");
    assert_eq!(env_before.output, b"zero_trust");

    let fs_before = live_instance
        .eval_zig_sandbox(HGB_EVAL_OP_FS_READ, b"doc.txt", 256)
        .expect("fs_read before revocation");
    assert_eq!(fs_before.output, b"live_secret_doc");

    // Step 2: Atomically revoke token_id via DynamicCapabilityManager::revoke_token — NO instance restart.
    let newly_revoked = cap_mgr
        .revoke_token(token_id, "runtime zero-trust incident revocation")
        .expect("revoke token");
    assert!(newly_revoked);

    // Step 3: Subsequent calls on the exact same live Wasmtime Store immediately deny with CAP_ERR_DENIED.
    let env_after = live_instance
        .eval_zig_sandbox(HGB_EVAL_OP_ENV_GET, b"HGB_MODE", 256)
        .expect("env call completes with denied status");
    assert_eq!(env_after.status_code, CAP_ERR_DENIED);

    let fs_after = live_instance
        .eval_zig_sandbox(HGB_EVAL_OP_FS_READ, b"doc.txt", 256)
        .expect("fs_read completes with denied status");
    assert_eq!(fs_after.status_code, CAP_ERR_DENIED);
    assert!(
        live_instance
            .denied_capabilities()
            .iter()
            .filter(|ev| ev.capability == "env_get" || ev.capability == "fs_read")
            .count()
            >= 2
    );
}

#[test]
fn wit_validation_capability_ambient_wasi_block_and_audit_signature_tamper_detection() {
    let cap_mgr = Arc::new(DynamicCapabilityManager::new());
    let sandbox = MultiTenantComponentSandbox::new(cap_mgr).expect("init sandbox");

    // 1. Ambient wasi_snapshot_preview1 modules must be refused at link time.
    let ambient_wasi_wat = br#"
        (module
            (import "wasi_snapshot_preview1" "environ_get" (func $eg (param i32 i32) (result i32)))
            (memory (export "memory") 1)
            (func (export "pwn") (result i32) (i32.const 0))
        )
    "#;
    let basic_policy = TenantSandboxPolicy::new("tenant_wasi_deny").with_max_memory_bytes(1024 * 1024);
    assert!(sandbox
        .execute_plugin_consolidated(&basic_policy, ambient_wasi_wat, "pwn", b"")
        .is_err());

    // 2. Real WIT validation host binding + tamper-evident Ed25519/BLAKE3 audit verification.
    let wit_wat = br#"
        (module
            (import "env" "hgb_cap_component_wit_validate"
                (func $wit_val (param i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 4)
            (global $bump (mut i32) (i32.const 1024))
            (func (export "wasm_alloc") (param $sz i32) (result i32)
                (local $p i32)
                (local.set $p (global.get $bump))
                (global.set $bump (i32.add (local.get $p) (local.get $sz)))
                (local.get $p)
            )
            (func (export "validate_wit") (param $in_p i32) (param $in_l i32) (param $out_p i32) (param $out_c i32) (result i32)
                (call $wit_val (local.get $in_p) (local.get $in_l) (local.get $out_p) (local.get $out_c))
            )
        )
    "#;
    let wit_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../wit/component-model.wit");
    let wit_src = if wit_path.exists() {
        fs::read_to_string(&wit_path).expect("read workspace component-model.wit")
    } else {
        "package hagibis:component-model@0.2.0;\ninterface state-sync { checkpoint: func(id: string) -> s32; }\nworld hagibis-component-runtime { export state-sync; }\n".to_string()
    };

    let mut audit = sandbox
        .execute_plugin_consolidated(&basic_policy, wit_wat, "validate_wit", wit_src.as_bytes())
        .expect("wit validation capability succeeds");
    assert!(audit.status_code > 0);
    let summary = std::str::from_utf8(&audit.output).unwrap();
    assert!(summary.contains("hagibis:component-model"), "unexpected summary: {}", summary);
    assert!(audit.verify_signature().is_ok());

    // Any tampering with output or fuel telemetry invalidates cryptographic verification.
    audit.fuel_consumed += 1;
    assert!(matches!(
        audit.verify_signature(),
        Err(AbiError::CryptographicValidationFailed { .. })
    ));
}
