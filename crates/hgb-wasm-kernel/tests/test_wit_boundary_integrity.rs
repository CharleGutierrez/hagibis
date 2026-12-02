//! # Shared Memory Boundary Integrity & WIT Contract Enforcement Integration Tests
//!
//! 100% real cryptographic, linear-memory redzone, WIT contract, and Wasmtime execution tests
//! covering Weakness B hardening in `canonical_abi_wit_component_mediator`:
//! 1. Valid guarded WASM linear memory allocation, authorized host read/write transition,
//!    live canary audit pass, Wasmtime in-bounds execution, and clean release.
//! 2. Adversarial guest allocation header forgery / corrupted magic / modified `byte_len`
//!    -> immediate keyed BLAKE3 MAC failure and component quarantine.
//! 3. Adversarial guest 1-byte buffer overflow/underflow into pre-redzone or post-redzone
//!    canary (including real Wasmtime `i32.store8` overflow) -> caught deterministically by
//!    `validate_guest_host_transition` and `verify_all_live_canaries`, component quarantined.
//! 4. Integer-overflow offset (`usize::MAX - 32, len = 64`) and unauthorized WIT method
//!    breach (`rm_rf_host` vs whitelisted `npu_tensor_route`) -> caught cleanly with zero panic.

use wasmtime::{Engine, Instance, Module, Store, Val};

use hgb_wasm_kernel::canonical_abi_wit_component_mediator::{
    BoundaryAuditIncident, CanaryRegion, GuardedLinearMemoryArena, GuardedShmAllocationHeader,
    MemoryAccessMode, WitBoundaryEnforcer, WitBoundaryError, WitBoundaryPolicy,
    WitBoundaryViolationKind, WitComponentMediator, WitContractViolation, WitInterfaceContract,
    GUARDED_HEADER_BYTES, GUARDED_POST_CANARY, GUARDED_PRE_CANARY, GUARDED_REDZONE_BYTES,
    GUARDED_SHM_HEADER_MAGIC,
};

const HOST_SECRET: [u8; 32] = *b"hagibis_prod_wit_boundary_key_32";
const NPU_WIT_INTERFACE: &str = "hagibis:wasm-kernel/wasm-npu-streaming-pipeline";

fn npu_contract(component_id: &str, mode: MemoryAccessMode) -> WitInterfaceContract {
    WitInterfaceContract::new(
        component_id,
        vec![NPU_WIT_INTERFACE.to_string()],
        vec!["npu_tensor_route".to_string(), "route-tensor".to_string()],
        4096,
        2,
        mode,
    )
}

fn compile_wasm_guest_memory_module() -> (Engine, Store<()>, Instance, wasmtime::Memory) {
    let wasm = wat::parse_str(
        r#"
        (module
            (memory (export "memory") 1 1)
            (func (export "guest_write_byte") (param $addr i32) (param $val i32)
                (i32.store8 (local.get $addr) (local.get $val))
            )
            (func (export "guest_read_byte") (param $addr i32) (result i32)
                (i32.load8_u (local.get $addr))
            )
        )
        "#,
    )
    .expect("compile WAT module");

    let engine = Engine::default();
    let module = Module::new(&engine, &wasm).expect("create wasmtime module");
    let mut store = Store::new(&engine, ());
    let instance = Instance::new(&mut store, &module, &[]).expect("instantiate guest");
    let memory = instance
        .get_memory(&mut store, "memory")
        .expect("exported linear memory");
    (engine, store, instance, memory)
}

#[test]
fn test_01_valid_guarded_allocation_transition_canary_audit_and_clean_release() {
    let mediator = WitComponentMediator::new(64 * 1024, HOST_SECRET).expect("mediator");
    let comp = "npu-router-component-01";
    mediator.register_contract(npu_contract(comp, MemoryAccessMode::ReadWrite));

    // 1. Allocate 256-byte guarded slice
    let alloc = mediator
        .allocate_guarded(comp, 256, MemoryAccessMode::ReadWrite)
        .expect("guarded allocation");

    assert_eq!(alloc.header_offset, 0);
    assert_eq!(alloc.pre_redzone_offset, GUARDED_HEADER_BYTES);
    assert_eq!(
        alloc.payload_offset,
        GUARDED_HEADER_BYTES + GUARDED_REDZONE_BYTES
    );
    assert_eq!(alloc.payload_offset % 64, 0, "payload must be 64B aligned");
    assert_eq!(alloc.post_redzone_offset, alloc.payload_offset + 256);
    assert_eq!(alloc.seal.header_magic, GUARDED_SHM_HEADER_MAGIC);
    assert_eq!(alloc.seal.pre_canary, GUARDED_PRE_CANARY);
    assert_eq!(alloc.seal.post_canary, GUARDED_POST_CANARY);
    assert_eq!(alloc.seal.blake3_mac_hex.len(), 32);

    // 2. Host write transition under authorized WIT method
    let tensor_bytes: Vec<u8> = (0..256u32).map(|i| (i & 0xFF) as u8).collect();
    let write_verdict = mediator
        .write_validated_guest_slice(
            comp,
            NPU_WIT_INTERFACE,
            "npu_tensor_route",
            alloc.payload_offset,
            &tensor_bytes,
        )
        .expect("authorized write transition");
    assert!(write_verdict.allowed);
    assert!(!write_verdict.quarantined);
    assert_eq!(write_verdict.violation_count, 0);
    assert_eq!(write_verdict.seal, alloc.seal);

    // 3. Execute real Wasmtime guest read/write inside the exact guarded payload window
    let (_engine, mut store, instance, wasm_mem) = compile_wasm_guest_memory_module();
    let snapshot = mediator
        .arena()
        .raw_linear_memory_read(0, 64 * 1024)
        .expect("snapshot arena");
    wasm_mem
        .write(&mut store, 0, &snapshot)
        .expect("seed wasmtime linear memory");

    let guest_write = instance
        .get_func(&mut store, "guest_write_byte")
        .expect("guest_write_byte");
    let guest_read = instance
        .get_func(&mut store, "guest_read_byte")
        .expect("guest_read_byte");

    // In-bounds write to the last byte of payload (offset + 255)
    let in_bounds_addr = (alloc.payload_offset + 255) as i32;
    guest_write
        .call(&mut store, &[Val::I32(in_bounds_addr), Val::I32(0x7F)], &mut [])
        .expect("guest in-bounds store8");

    let mut read_out = [Val::I32(0)];
    guest_read
        .call(&mut store, &[Val::I32(in_bounds_addr)], &mut read_out)
        .expect("guest in-bounds load8");
    assert_eq!(read_out[0].i32(), Some(0x7F));

    mediator
        .arena()
        .sync_from_linear_memory(wasm_mem.data(&store))
        .expect("sync back from wasmtime memory");

    // 4. Host read transition verifies modified in-bounds byte and zero canary corruption
    let read_back = mediator
        .read_validated_guest_slice(
            comp,
            NPU_WIT_INTERFACE,
            "route-tensor",
            alloc.payload_offset,
            256,
        )
        .expect("authorized read transition");
    assert_eq!(read_back[255], 0x7F);
    assert_eq!(&read_back[..255], &tensor_bytes[..255]);

    // 5. Live canary audit scan passes
    let verified = mediator
        .verify_all_live_canaries()
        .expect("live canary audit must pass");
    assert_eq!(verified, 1);

    // 6. Clean release succeeds with zero violations and no quarantine
    mediator
        .release_guarded(comp, alloc.payload_offset)
        .expect("clean release");
    assert_eq!(mediator.arena().active_borrows_for_component(comp), 0);
    assert!(!mediator.is_component_quarantined(comp));
    assert!(mediator.inspect_boundary_audit(None).is_empty());
}

#[test]
fn test_02_adversarial_header_forgery_corrupted_magic_and_modified_byte_len() {
    let mediator = WitComponentMediator::new(64 * 1024, HOST_SECRET).expect("mediator");

    // 2a. Corrupted header magic -> CorruptedHeaderMagic + immediate quarantine
    let comp_magic = "comp_magic_attacker";
    mediator.register_contract(npu_contract(comp_magic, MemoryAccessMode::ReadWrite));
    let alloc_a = mediator
        .allocate_guarded(comp_magic, 128, MemoryAccessMode::ReadWrite)
        .expect("alloc_a");

    // Corrupt byte 0 of the 64B GuardedShmAllocationHeader (magic field)
    mediator
        .arena()
        .raw_linear_memory_write(alloc_a.header_offset, &[0x00])
        .expect("corrupt magic byte");

    let magic_err = mediator
        .validate_guest_host_transition(
            comp_magic,
            NPU_WIT_INTERFACE,
            "npu_tensor_route",
            alloc_a.payload_offset,
            128,
            MemoryAccessMode::ReadOnly,
        )
        .unwrap_err();
    assert!(matches!(
        magic_err,
        WitBoundaryError::CorruptedHeaderMagic {
            expected: GUARDED_SHM_HEADER_MAGIC,
            ..
        }
    ));
    assert!(mediator.is_component_quarantined(comp_magic));
    assert_eq!(mediator.violation_count(comp_magic), 1);

    let audit_a: Vec<BoundaryAuditIncident> = mediator.inspect_boundary_audit(Some(comp_magic));
    assert_eq!(audit_a.len(), 1);
    assert_eq!(
        audit_a[0].violation_kind,
        WitBoundaryViolationKind::CorruptedHeaderMagic
    );
    assert!(audit_a[0].quarantined);
    assert_eq!(audit_a[0].evidence_blake3_hex.len(), 64);

    // Follow-up calls from quarantined component must be immediately rejected
    let post_quarantine = mediator
        .validate_guest_host_transition(
            comp_magic,
            NPU_WIT_INTERFACE,
            "npu_tensor_route",
            alloc_a.payload_offset,
            128,
            MemoryAccessMode::ReadOnly,
        )
        .unwrap_err();
    assert!(matches!(
        post_quarantine,
        WitBoundaryError::ComponentQuarantined { .. }
    ));

    // 2b. Modified `byte_len` inside header (bytes 28..32) without touching magic -> BLAKE3 MAC failure!
    let comp_len = "comp_len_forger";
    mediator.register_contract(npu_contract(comp_len, MemoryAccessMode::ReadWrite));
    let alloc_b = mediator
        .allocate_guarded(comp_len, 64, MemoryAccessMode::ReadWrite)
        .expect("alloc_b");

    let forged_len_le = 2048u32.to_le_bytes();
    mediator
        .arena()
        .raw_linear_memory_write(alloc_b.header_offset + 28, &forged_len_le)
        .expect("forge byte_len in header");

    let mac_err = mediator
        .validate_guest_host_transition(
            comp_len,
            NPU_WIT_INTERFACE,
            "npu_tensor_route",
            alloc_b.payload_offset,
            2048,
            MemoryAccessMode::ReadOnly,
        )
        .unwrap_err();
    assert!(matches!(
        mac_err,
        WitBoundaryError::HeaderMacMismatch { .. }
    ));
    assert!(mediator.is_component_quarantined(comp_len));

    let audit_b = mediator.inspect_boundary_audit(Some(comp_len));
    assert_eq!(audit_b.len(), 1);
    assert_eq!(
        audit_b[0].violation_kind,
        WitBoundaryViolationKind::HeaderMacMismatch
    );
    assert!(audit_b[0].quarantined);

    // 2c. Guest-crafted header from scratch with bogus MAC at an aligned offset -> BLAKE3 MAC failure!
    let comp_forger = "comp_raw_header_forger";
    mediator.register_contract(npu_contract(comp_forger, MemoryAccessMode::ReadWrite));
    let fake_payload_offset = 4096usize;
    let fake_header_offset = fake_payload_offset - (GUARDED_HEADER_BYTES + GUARDED_REDZONE_BYTES);
    let mut forged_hdr = GuardedShmAllocationHeader::new_signed(
        &[0x13u8; 32], // wrong key!
        comp_forger,
        fake_payload_offset as u32,
        64,
        1,
        MemoryAccessMode::ReadWrite,
    );
    forged_hdr.blake3_mac = [0xAA; 16];
    mediator
        .arena()
        .raw_linear_memory_write(fake_header_offset, &forged_hdr.to_bytes())
        .expect("write forged header");

    let forged_err = mediator
        .validate_guest_host_transition(
            comp_forger,
            NPU_WIT_INTERFACE,
            "npu_tensor_route",
            fake_payload_offset,
            64,
            MemoryAccessMode::ReadOnly,
        )
        .unwrap_err();
    assert!(matches!(
        forged_err,
        WitBoundaryError::HeaderMacMismatch { .. }
    ));
    assert!(mediator.is_component_quarantined(comp_forger));
}

#[test]
fn test_03_adversarial_one_byte_redzone_overflow_and_underflow_quarantines() {
    let mediator = WitComponentMediator::new(64 * 1024, HOST_SECRET).expect("mediator");

    // Healthy component remains unaffected when another component overruns its canary
    let comp_healthy = "comp_healthy_neighbor";
    mediator.register_contract(npu_contract(comp_healthy, MemoryAccessMode::ReadWrite));
    let healthy_alloc = mediator
        .allocate_guarded(comp_healthy, 64, MemoryAccessMode::ReadWrite)
        .expect("healthy alloc");

    // 3a. 1-byte post-redzone buffer overflow caught by `validate_guest_host_transition`
    let comp_overflow = "comp_post_redzone_overflow";
    mediator.register_contract(npu_contract(comp_overflow, MemoryAccessMode::ReadWrite));
    let alloc_over = mediator
        .allocate_guarded(comp_overflow, 100, MemoryAccessMode::ReadWrite)
        .expect("alloc 100 bytes");

    // Overwrite 1 single byte at `payload_offset + 100` (exact start of post-redzone canary)
    mediator
        .arena()
        .raw_linear_memory_write(alloc_over.payload_offset + 100, &[0x41])
        .expect("1-byte overflow into post-redzone");

    let transition_err = mediator
        .validate_guest_host_transition(
            comp_overflow,
            NPU_WIT_INTERFACE,
            "npu_tensor_route",
            alloc_over.payload_offset,
            100,
            MemoryAccessMode::ReadWrite,
        )
        .unwrap_err();
    assert!(matches!(
        transition_err,
        WitBoundaryError::CanaryOverrun {
            region: CanaryRegion::PostRedzone,
            corrupted_byte_index: 0,
            ..
        }
    ));
    assert!(mediator.is_component_quarantined(comp_overflow));
    assert!(!mediator.is_component_quarantined(comp_healthy));

    // 3b. 1-byte pre-redzone buffer underflow executed by real Wasmtime guest bytecode
    //     and caught BEFORE deallocation by `verify_all_live_canaries`!
    let comp_underflow = "comp_wasm_pre_redzone_underflow";
    mediator.register_contract(npu_contract(comp_underflow, MemoryAccessMode::ReadWrite));
    let alloc_under = mediator
        .allocate_guarded(comp_underflow, 64, MemoryAccessMode::ReadWrite)
        .expect("alloc 64 bytes");

    let (_engine, mut store, instance, wasm_mem) = compile_wasm_guest_memory_module();
    let arena_snapshot = mediator
        .arena()
        .raw_linear_memory_read(0, 64 * 1024)
        .expect("snapshot");
    wasm_mem
        .write(&mut store, 0, &arena_snapshot)
        .expect("seed wasmtime memory");

    let guest_write = instance
        .get_func(&mut store, "guest_write_byte")
        .expect("guest_write_byte");
    // Real WASM `i32.store8` writes 1 byte at `payload_offset - 1` (last byte of pre-redzone)
    let underflow_addr = (alloc_under.payload_offset - 1) as i32;
    guest_write
        .call(&mut store, &[Val::I32(underflow_addr), Val::I32(0xEE)], &mut [])
        .expect("execute wasm i32.store8 underflow");

    mediator
        .arena()
        .sync_from_linear_memory(wasm_mem.data(&store))
        .expect("sync corrupted wasm memory");

    // Verify `verify_all_live_canaries` scans and catches both tampered live allocations
    let scan_err = mediator.verify_all_live_canaries().unwrap_err();
    assert!(matches!(
        scan_err,
        WitBoundaryError::CanaryOverrun {
            region: CanaryRegion::PostRedzone | CanaryRegion::PreRedzone,
            ..
        }
    ));
    assert!(mediator.is_component_quarantined(comp_underflow));
    assert!(!mediator.is_component_quarantined(comp_healthy));

    let underflow_incidents = mediator.inspect_boundary_audit(Some(comp_underflow));
    assert_eq!(underflow_incidents.len(), 1);
    assert_eq!(
        underflow_incidents[0].violation_kind,
        WitBoundaryViolationKind::CanaryOverrun
    );
    assert!(underflow_incidents[0].quarantined);
    assert!(underflow_incidents[0]
        .diagnostic
        .contains("pre-redzone"));

    // Quarantined component cannot mask the overrun via `release_guarded`
    let release_err = mediator
        .release_guarded(comp_underflow, alloc_under.payload_offset)
        .unwrap_err();
    assert!(matches!(
        release_err,
        WitBoundaryError::ComponentQuarantined { .. }
    ));

    // Healthy neighbor can still validate and cleanly release its guarded slice
    mediator
        .validate_guest_host_transition(
            comp_healthy,
            NPU_WIT_INTERFACE,
            "npu_tensor_route",
            healthy_alloc.payload_offset,
            64,
            MemoryAccessMode::ReadOnly,
        )
        .expect("healthy neighbor unaffected");
    mediator
        .release_guarded(comp_healthy, healthy_alloc.payload_offset)
        .expect("healthy neighbor clean release");
}

#[test]
fn test_04_integer_overflow_offset_and_unauthorized_wit_method_breach() {
    let policy = WitBoundaryPolicy {
        max_violations: 1,
        max_contract_violations: 1,
    };
    let enforcer = WitBoundaryEnforcer::with_policy(HOST_SECRET, policy);
    let arena = GuardedLinearMemoryArena::new(64 * 1024, HOST_SECRET).expect("arena");

    // 4a. Integer-overflow offset (`offset = usize::MAX - 32, len = 64`)
    let comp_overflow = "comp_int_overflow";
    enforcer.register_contract(npu_contract(comp_overflow, MemoryAccessMode::ReadWrite));

    let overflow_err = enforcer
        .validate_guest_host_transition(
            comp_overflow,
            NPU_WIT_INTERFACE,
            "npu_tensor_route",
            usize::MAX - 32,
            64,
            MemoryAccessMode::ReadOnly,
            &arena,
        )
        .unwrap_err();
    assert_eq!(
        overflow_err,
        WitBoundaryError::IntegerOverflowOffset {
            offset: usize::MAX - 32,
            len: 64,
        }
    );
    assert!(enforcer.is_quarantined(comp_overflow));
    let overflow_audit = enforcer.inspect_boundary_audit(Some(comp_overflow));
    assert_eq!(overflow_audit.len(), 1);
    assert_eq!(
        overflow_audit[0].violation_kind,
        WitBoundaryViolationKind::IntegerOverflowOffset
    );

    // 4b. Unauthorized WIT method breach (`rm_rf_host` vs whitelisted `npu_tensor_route`)
    let comp_method = "comp_method_breach";
    enforcer.register_contract(WitInterfaceContract::new(
        comp_method,
        vec![NPU_WIT_INTERFACE.to_string()],
        vec!["npu_tensor_route".to_string()],
        1024,
        1,
        MemoryAccessMode::ReadOnly,
    ));
    let valid_slice = arena
        .allocate_guarded(comp_method, 64, MemoryAccessMode::ReadOnly)
        .expect("allocate read-only slice");

    let method_err = enforcer
        .validate_guest_host_transition(
            comp_method,
            NPU_WIT_INTERFACE,
            "rm_rf_host",
            valid_slice.payload_offset,
            64,
            MemoryAccessMode::ReadOnly,
            &arena,
        )
        .unwrap_err();
    assert!(matches!(
        method_err,
        WitBoundaryError::ContractViolation(WitContractViolation::MethodNotAllowed {
            ref method_name,
            ..
        }) if method_name == "rm_rf_host"
    ));
    assert!(enforcer.is_quarantined(comp_method));

    let method_audit = enforcer.inspect_boundary_audit(Some(comp_method));
    assert_eq!(method_audit.len(), 1);
    assert_eq!(
        method_audit[0].violation_kind,
        WitBoundaryViolationKind::ContractMethodDenied
    );
    assert!(method_audit[0].quarantined);

    // Subsequent call even with valid whitelisted method is blocked by quarantine
    let blocked_after_breach = enforcer
        .validate_guest_host_transition(
            comp_method,
            NPU_WIT_INTERFACE,
            "npu_tensor_route",
            valid_slice.payload_offset,
            64,
            MemoryAccessMode::ReadOnly,
            &arena,
        )
        .unwrap_err();
    assert!(matches!(
        blocked_after_breach,
        WitBoundaryError::ComponentQuarantined { .. }
    ));

    // 4c. Unauthorized interface + slice size limit + ReadWrite escalation checks
    let comp_limits = "comp_contract_limits";
    enforcer.register_contract(WitInterfaceContract::new(
        comp_limits,
        vec![NPU_WIT_INTERFACE.to_string()],
        vec!["npu_tensor_route".to_string()],
        256,
        1,
        MemoryAccessMode::ReadOnly,
    ));
    let limits_slice = arena
        .allocate_guarded(comp_limits, 128, MemoryAccessMode::ReadOnly)
        .expect("alloc limits slice");

    // Interface breach on a multi-violation policy instance
    let multi_enforcer = WitBoundaryEnforcer::with_policy(
        HOST_SECRET,
        WitBoundaryPolicy {
            max_violations: 1,
            max_contract_violations: 5,
        },
    );
    multi_enforcer.register_contract(WitInterfaceContract::new(
        comp_limits,
        vec![NPU_WIT_INTERFACE.to_string()],
        vec!["npu_tensor_route".to_string()],
        256,
        1,
        MemoryAccessMode::ReadOnly,
    ));

    let iface_err = multi_enforcer
        .validate_guest_host_transition(
            comp_limits,
            "wasi:filesystem/preopens",
            "npu_tensor_route",
            limits_slice.payload_offset,
            128,
            MemoryAccessMode::ReadOnly,
            &arena,
        )
        .unwrap_err();
    assert!(matches!(
        iface_err,
        WitBoundaryError::ContractViolation(WitContractViolation::InterfaceNotAllowed { .. })
    ));

    let size_err = multi_enforcer
        .validate_guest_host_transition(
            comp_limits,
            NPU_WIT_INTERFACE,
            "npu_tensor_route",
            limits_slice.payload_offset,
            512,
            MemoryAccessMode::ReadOnly,
            &arena,
        )
        .unwrap_err();
    assert!(matches!(
        size_err,
        WitBoundaryError::ContractViolation(WitContractViolation::SliceSizeExceedsLimit {
            requested_bytes: 512,
            max_slice_bytes: 256,
            ..
        })
    ));

    let mode_err = multi_enforcer
        .validate_guest_host_transition(
            comp_limits,
            NPU_WIT_INTERFACE,
            "npu_tensor_route",
            limits_slice.payload_offset,
            128,
            MemoryAccessMode::ReadWrite,
            &arena,
        )
        .unwrap_err();
    assert!(matches!(
        mode_err,
        WitBoundaryError::ContractViolation(WitContractViolation::AccessModeDenied {
            allowed_mode: MemoryAccessMode::ReadOnly,
            requested_mode: MemoryAccessMode::ReadWrite,
            ..
        })
    ));

    // Alignment fault check (offset = 129 -> unaligned)
    let align_err = multi_enforcer
        .validate_guest_host_transition(
            comp_limits,
            NPU_WIT_INTERFACE,
            "npu_tensor_route",
            limits_slice.payload_offset + 1,
            64,
            MemoryAccessMode::ReadOnly,
            &arena,
        )
        .unwrap_err();
    assert!(matches!(
        align_err,
        WitBoundaryError::AlignmentFault {
            required_alignment: 64,
            ..
        }
    ));
    assert!(multi_enforcer.is_quarantined(comp_limits));
}
