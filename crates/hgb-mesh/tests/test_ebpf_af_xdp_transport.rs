//! Zero-mock Integration & Benchmark Suite for eBPF / AF_XDP Kernel-Bypass MicroVM Mesh.
//!
//! Validates:
//! 1. Page-aligned `mmap` UMEM arena allocation and lock-free free-frame slab allocator.
//! 2. Lock-free SPSC Fill / Completion / RX / TX descriptor rings (`XdpDesc`, `u64`),
//!    including concurrent cross-thread producer/consumer validation.
//! 3. Authentic 64-bit eBPF ISA (`BPF_PROG_TYPE_XDP`) bytecode generation, static DAG
//!    verifier (both acceptance and rejection of unsafe programs), and eBPF VM classifier
//!    execution on raw Ethernet / IPv4 / UDP / L2-bypass frames.
//! 4. Host Linux `AF_XDP` & `sys_bpf` capability probe and multi-MicroVM zero-copy routing
//!    with Castagnoli CRC32C + BLAKE3 integrity verification.
//! 5. High-throughput benchmark (20,000 frames) reporting Mpps and microsecond latency.

use std::sync::Arc;
use std::thread;
use std::time::Instant;

use hgb_mesh::ebpf_af_xdp_transport::{
    BPF_ADD, BPF_ALU64, BPF_DIV, BPF_EXIT, BPF_JA, BPF_JMP, BPF_K, BPF_MOV, BPF_REG_0,
    BPF_REG_10, BPF_REG_2, BPF_REG_3, ETHERTYPE_IPV4, IPPROTO_UDP,
};
use hgb_mesh::{
    probe_kernel_af_xdp_support, BpfInsn, EbpfVerifier, EbpfVmExecutor, EbpfXdpProgram,
    HagibisMeshFrame, MeshFrameKind, MicroVmEndpointConfig, MicroVmXdpMeshRouter, SpscRing,
    UmemArena, UmemConfig, XdpAction, XdpDesc, XdpTransportMode, DEFAULT_MESH_UDP_PORT,
    HAGIBIS_CUSTOM_ETHERTYPE,
};

fn build_raw_ipv4_packet(proto: u8, ihl_words: u8, src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let ihl_bytes = (ihl_words as usize) * 4;
    let l4_len = 8 + payload.len();
    let total_len = 14 + ihl_bytes + l4_len;
    let mut pkt = vec![0u8; total_len];

    // Ethernet header
    pkt[0..6].copy_from_slice(&[0x02, 0x48, 0x47, 0x42, 0x00, 0x02]);
    pkt[6..12].copy_from_slice(&[0x02, 0x48, 0x47, 0x42, 0x00, 0x01]);
    pkt[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());

    // IPv4 header
    pkt[14] = (4 << 4) | (ihl_words & 0x0f);
    pkt[16..18].copy_from_slice(&((ihl_bytes + l4_len) as u16).to_be_bytes());
    pkt[22] = 64; // TTL
    pkt[23] = proto;
    pkt[26..30].copy_from_slice(&[10, 42, 0, 1]);
    pkt[30..34].copy_from_slice(&[10, 42, 0, 2]);

    // L4 header (UDP/TCP ports at bytes 0..4)
    let l4 = 14 + ihl_bytes;
    pkt[l4..l4 + 2].copy_from_slice(&src_port.to_be_bytes());
    pkt[l4 + 2..l4 + 4].copy_from_slice(&dst_port.to_be_bytes());
    pkt[l4 + 4..l4 + 6].copy_from_slice(&(l4_len as u16).to_be_bytes());
    pkt[l4 + 8..].copy_from_slice(payload);
    pkt
}

#[test]
fn test_umem_page_aligned_mmap_and_lockfree_slab() {
    let cfg = UmemConfig {
        frame_size: 4096,
        headroom: 256,
        frame_count: 128,
    };
    let arena = UmemArena::new(cfg).expect("Allocate page-aligned UMEM arena");

    // Verify 4096-byte page alignment from libc::mmap
    assert_eq!(arena.base_addr() % 4096, 0, "UMEM base must be page aligned");
    assert_eq!(arena.total_bytes(), 128 * 4096);
    assert_eq!(arena.free_frames(), 128);

    let reg = arena.as_umem_reg();
    assert_eq!(reg.addr, arena.base_addr() as u64);
    assert_eq!(reg.len, (128 * 4096) as u64);
    assert_eq!(reg.chunk_size, 4096);
    assert_eq!(reg.headroom, 256);

    // Exhaust all 128 frames
    let mut allocated = Vec::with_capacity(128);
    for _ in 0..128 {
        allocated.push(arena.alloc_frame().expect("Alloc frame"));
    }
    assert_eq!(arena.free_frames(), 0);
    assert!(arena.alloc_frame().is_err(), "Exhausted UMEM must error");

    // Verify zero-copy write and read within allocated frame
    let f0 = allocated[0];
    let addr0 = arena.frame_data_offset(f0).unwrap();
    let sample = b"HAGIBIS_ZERO_COPY_UMEM_PAYLOAD_VERIFY";
    arena.write_frame_at(addr0, sample).unwrap();
    let read_ok = arena
        .read_frame_with(addr0, sample.len(), |slice| Ok(slice == sample))
        .unwrap();
    assert!(read_ok);

    // Frame boundary crossing must be rejected
    assert!(arena.write_frame_at(addr0, &vec![0xAA; 4000]).is_err());

    // Free in reverse order and ensure double-free is rejected
    for &idx in allocated.iter().rev() {
        arena.free_frame(idx).expect("Free UMEM frame");
    }
    assert_eq!(arena.free_frames(), 128);
    assert!(
        arena.free_frame(allocated[0]).is_err(),
        "Double free must be rejected"
    );
}

#[test]
fn test_lockfree_spsc_rings_tx_rx_fill_completion() {
    // 1. Single-owner ring basic verification
    let mut ring = SpscRing::<XdpDesc>::new(16).unwrap();
    assert!(ring.is_empty());
    for i in 0..16 {
        assert!(ring.push(XdpDesc {
            addr: (i * 4096) as u64,
            len: 128,
            options: 0,
        }));
    }
    assert!(!ring.push(XdpDesc::default()), "Full SPSC ring must return false");
    for i in 0..16 {
        let d = ring.pop().expect("Pop XdpDesc");
        assert_eq!(d.addr, (i * 4096) as u64);
        assert_eq!(d.len, 128);
    }
    assert!(ring.is_empty());

    // 2. Concurrent multi-thread lock-free SPSC stress test (10,000 descriptors)
    let (mut prod, mut cons) = SpscRing::<XdpDesc>::channel(256).unwrap();
    prod.set_need_wakeup(true);
    assert!(prod.needs_wakeup());
    prod.set_need_wakeup(false);
    assert!(!prod.needs_wakeup());

    const TOTAL: u64 = 10_000;
    let producer_thread = thread::spawn(move || {
        for seq in 0..TOTAL {
            let desc = XdpDesc {
                addr: seq * 4096,
                len: ((seq % 1024) + 64) as u32,
                options: 0,
            };
            while !prod.push(desc) {
                std::hint::spin_loop();
            }
        }
    });

    let consumer_thread = thread::spawn(move || {
        let mut received = 0u64;
        while received < TOTAL {
            if let Some(desc) = cons.pop() {
                assert_eq!(desc.addr, received * 4096);
                assert_eq!(desc.len, ((received % 1024) + 64) as u32);
                received += 1;
            } else {
                std::hint::spin_loop();
            }
        }
        received
    });

    producer_thread.join().expect("Producer thread join");
    let total_rx = consumer_thread.join().expect("Consumer thread join");
    assert_eq!(total_rx, TOTAL);
}

#[test]
fn test_ebpf_xdp_program_verification_and_classifier_execution() {
    let prog = EbpfXdpProgram::build_microvm_xdp_classifier(
        DEFAULT_MESH_UDP_PORT,
        HAGIBIS_CUSTOM_ETHERTYPE,
    )
    .expect("Compile & verify eBPF XDP classifier");

    assert!(prog.verification.verified_dag);
    assert_eq!(prog.verification.insn_count, prog.insns.len());
    assert!(prog.verification.reachable_xdp_actions.contains(&(XdpAction::XdpPass as u32)));
    assert!(prog.verification.reachable_xdp_actions.contains(&(XdpAction::XdpRedirect as u32)));

    // 1. Standard IPv4 + UDP port 9443 packet -> XDP_REDIRECT (4)
    let mesh_udp_pkt = build_raw_ipv4_packet(IPPROTO_UDP, 5, 45000, 9443, b"HGBX_TEST");
    assert_eq!(
        EbpfVmExecutor::execute(&prog, &mesh_udp_pkt).unwrap(),
        XdpAction::XdpRedirect
    );

    // 2. IPv4 with options (IHL = 6 -> 24 bytes) + UDP port 9443 -> XDP_REDIRECT (4)
    let mesh_opts_pkt = build_raw_ipv4_packet(IPPROTO_UDP, 6, 45000, 9443, b"OPTS");
    assert_eq!(
        EbpfVmExecutor::execute(&prog, &mesh_opts_pkt).unwrap(),
        XdpAction::XdpRedirect
    );

    // 3. Direct L2 bypass frame (EtherType 0x88B5) -> XDP_REDIRECT (4)
    let mut l2_pkt = vec![0u8; 64];
    l2_pkt[12..14].copy_from_slice(&HAGIBIS_CUSTOM_ETHERTYPE.to_be_bytes());
    assert_eq!(
        EbpfVmExecutor::execute(&prog, &l2_pkt).unwrap(),
        XdpAction::XdpRedirect
    );

    // 4. Non-mesh UDP port 443 -> XDP_PASS (2)
    let quic_pkt = build_raw_ipv4_packet(IPPROTO_UDP, 5, 51234, 443, b"NON_MESH");
    assert_eq!(
        EbpfVmExecutor::execute(&prog, &quic_pkt).unwrap(),
        XdpAction::XdpPass
    );

    // 5. TCP packet on port 9443 (proto = 6 != 17) -> XDP_PASS (2)
    let tcp_pkt = build_raw_ipv4_packet(6, 5, 51234, 9443, b"TCP_TRAFFIC");
    assert_eq!(
        EbpfVmExecutor::execute(&prog, &tcp_pkt).unwrap(),
        XdpAction::XdpPass
    );

    // 6. ARP packet (EtherType 0x0806) -> XDP_PASS (2)
    let mut arp_pkt = vec![0u8; 42];
    arp_pkt[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    assert_eq!(
        EbpfVmExecutor::execute(&prog, &arp_pkt).unwrap(),
        XdpAction::XdpPass
    );

    // 7. Runt frame shorter than 14 bytes -> XDP_PASS (2)
    assert_eq!(
        EbpfVmExecutor::execute(&prog, &[0u8; 10]).unwrap(),
        XdpAction::XdpPass
    );

    // 8. Static eBPF verifier negative tests (must reject unsafe bytecode)
    // 8a. Backward loop jump
    let loop_prog = vec![
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 2),
        BpfInsn::new(BPF_JMP | BPF_JA, 0, 0, -1, 0),
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
    ];
    assert!(EbpfVerifier::verify(&loop_prog).is_err());

    // 8b. Uninitialized R0 at EXIT
    let uninit_r0 = vec![
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_2, 0, 0, 1),
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
    ];
    assert!(EbpfVerifier::verify(&uninit_r0).is_err());

    // 8c. Writing read-only R10
    let mut_r10 = vec![
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_10, 0, 0, 0),
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 2),
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
    ];
    assert!(EbpfVerifier::verify(&mut_r10).is_err());

    // 8d. Division by immediate 0
    let div_zero = vec![
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_3, 0, 0, 42),
        BpfInsn::new(BPF_ALU64 | BPF_DIV | BPF_K, BPF_REG_3, 0, 0, 0),
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 2),
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
    ];
    assert!(EbpfVerifier::verify(&div_zero).is_err());

    // 8e. Uninitialized source register read
    let uninit_src = vec![
        BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, BPF_REG_3, 0, 0, 1),
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 2),
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
    ];
    assert!(EbpfVerifier::verify(&uninit_src).is_err());
}

#[test]
fn test_kernel_af_xdp_probe_and_multi_vm_zero_copy_routing() {
    let probe = probe_kernel_af_xdp_support();
    println!(
        "[AF_XDP Probe] mode={:?} af_xdp_ok={} ({}) bpf_ok={} ({})",
        probe.selected_mode,
        probe.af_xdp_socket_supported,
        probe.af_xdp_detail,
        probe.bpf_syscall_supported,
        probe.bpf_detail
    );
    assert!(matches!(
        probe.selected_mode,
        XdpTransportMode::NativeKernelAfXdp | XdpTransportMode::UserspaceUmemZeroCopyBypass
    ));

    let router = Arc::new(
        MicroVmXdpMeshRouter::new(
            UmemConfig {
                frame_size: 4096,
                headroom: 256,
                frame_count: 512,
            },
            DEFAULT_MESH_UDP_PORT,
            HAGIBIS_CUSTOM_ETHERTYPE,
        )
        .expect("Create MicroVmXdpMeshRouter"),
    );

    let k1 = router
        .register_vm(MicroVmEndpointConfig {
            vm_id: 101,
            vm_name: "microvm-alpha".to_string(),
            ifindex: 2,
            queue_id: 0,
            mac_addr: [0x02, 0x48, 0x47, 0x00, 0x01, 0x01],
            ipv4_addr: [10, 88, 0, 1],
            udp_port: DEFAULT_MESH_UDP_PORT,
            ring_capacity: 256,
        })
        .unwrap();
    let k2 = router
        .register_vm(MicroVmEndpointConfig {
            vm_id: 102,
            vm_name: "microvm-beta".to_string(),
            ifindex: 2,
            queue_id: 1,
            mac_addr: [0x02, 0x48, 0x47, 0x00, 0x01, 0x02],
            ipv4_addr: [10, 88, 0, 2],
            udp_port: DEFAULT_MESH_UDP_PORT,
            ring_capacity: 256,
        })
        .unwrap();
    let k3 = router
        .register_vm(MicroVmEndpointConfig {
            vm_id: 103,
            vm_name: "microvm-gamma".to_string(),
            ifindex: 2,
            queue_id: 2,
            mac_addr: [0x02, 0x48, 0x47, 0x00, 0x01, 0x03],
            ipv4_addr: [10, 88, 0, 3],
            udp_port: DEFAULT_MESH_UDP_PORT,
            ring_capacity: 256,
        })
        .unwrap();
    assert_eq!((k1, k2, k3), (0, 1, 2));

    let free_before = router.umem().free_frames();

    // Route IPv4+UDP frame from VM 101 -> VM 102
    let payload_a = b"{\"op\":\"raft_append_entries\",\"term\":42,\"leader\":101}";
    let act1 = router
        .send_mesh_payload(101, 102, MeshFrameKind::RaftConsensus, payload_a, false)
        .unwrap();
    assert_eq!(act1, XdpAction::XdpRedirect);

    // Route custom L2 bypass frame from VM 102 -> VM 103
    let payload_b = b"HGB_TENSOR_SHARD_ZERO_COPY_PAYLOAD";
    let act2 = router
        .send_mesh_payload(102, 103, MeshFrameKind::StateMigration, payload_b, true)
        .unwrap();
    assert_eq!(act2, XdpAction::XdpRedirect);

    // Inject non-mesh HTTP/TCP frame -> must classify as XDP_PASS and not enter VM RX rings
    let http_pkt = build_raw_ipv4_packet(6, 5, 55555, 80, b"GET / HTTP/1.1\r\n");
    let act_http = router.inject_raw_ethernet_frame(101, &http_pkt).unwrap();
    assert_eq!(act_http, XdpAction::XdpPass);

    // Receive and verify frames on destination VMs
    let rx_102 = router
        .recv_mesh_frame(102)
        .unwrap()
        .expect("VM 102 must receive redirected frame");
    assert_eq!(rx_102.src_vm_id, 101);
    assert_eq!(rx_102.dst_vm_id, 102);
    assert_eq!(rx_102.ethertype, ETHERTYPE_IPV4);
    assert_eq!(rx_102.kind, MeshFrameKind::RaftConsensus);
    assert_eq!(rx_102.payload, payload_a);

    let rx_103 = router
        .recv_mesh_frame(103)
        .unwrap()
        .expect("VM 103 must receive L2-bypass frame");
    assert_eq!(rx_103.src_vm_id, 102);
    assert_eq!(rx_103.dst_vm_id, 103);
    assert_eq!(rx_103.ethertype, HAGIBIS_CUSTOM_ETHERTYPE);
    assert_eq!(rx_103.kind, MeshFrameKind::StateMigration);
    assert_eq!(rx_103.payload, payload_b);

    // Check TX completion ring entries and Fill ring replenish/pop lifecycle
    let ep101 = router.endpoint_for_vm(101).unwrap();
    assert_eq!(ep101.completion_queued(), 2);
    let comps = ep101.drain_completions().unwrap();
    assert_eq!(comps.len(), 2);

    let fill_before = ep101.fill_queued();
    let added_fill = ep101.replenish_fill_ring(4).unwrap();
    assert_eq!(added_fill, 4);
    assert_eq!(ep101.fill_queued(), fill_before + 4);
    for _ in 0..4 {
        let addr = ep101.pop_fill_frame().unwrap().expect("Pop replenished fill frame");
        let idx = router.umem().frame_idx_from_addr(addr).unwrap();
        router.umem().free_frame(idx).unwrap();
    }

    // Verify zero UMEM frame leaks after consuming all RX frames
    assert_eq!(router.umem().free_frames(), free_before);

    // Tamper detection test: corrupt 1 byte in wire frame -> CRC32C/BLAKE3 must fail
    let mut wire = rx_102.encode().unwrap();
    let last_payload_idx = wire.len() - HagibisMeshFrame::TRAILER_LEN - 1;
    wire[last_payload_idx] ^= 0x01;
    assert!(HagibisMeshFrame::decode_and_verify(&wire).is_err());

    let snap = router.telemetry();
    assert_eq!(snap.packets_tx, 3);
    assert_eq!(snap.packets_rx, 2);
    assert_eq!(snap.packets_redirected, 2);
    assert_eq!(snap.packets_passed, 1);
    assert_eq!(snap.packets_dropped, 0);
}

#[test]
fn test_high_throughput_umem_ebpf_mesh_benchmark() {
    const PACKET_COUNT: usize = 20_000;
    const PAYLOAD_BYTES: usize = 256;

    let router = MicroVmXdpMeshRouter::new(
        UmemConfig {
            frame_size: 4096,
            headroom: 256,
            frame_count: 1024,
        },
        DEFAULT_MESH_UDP_PORT,
        HAGIBIS_CUSTOM_ETHERTYPE,
    )
    .expect("Create benchmark router");

    router
        .register_vm(MicroVmEndpointConfig {
            vm_id: 1,
            vm_name: "bench-vm-tx".to_string(),
            ifindex: 3,
            queue_id: 0,
            mac_addr: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            ipv4_addr: [10, 99, 0, 1],
            udp_port: DEFAULT_MESH_UDP_PORT,
            ring_capacity: 512,
        })
        .unwrap();
    router
        .register_vm(MicroVmEndpointConfig {
            vm_id: 2,
            vm_name: "bench-vm-rx".to_string(),
            ifindex: 3,
            queue_id: 1,
            mac_addr: [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
            ipv4_addr: [10, 99, 0, 2],
            udp_port: DEFAULT_MESH_UDP_PORT,
            ring_capacity: 512,
        })
        .unwrap();

    let payload = vec![0x5A_u8; PAYLOAD_BYTES];
    let ep_tx = router.endpoint_for_vm(1).unwrap();
    let ep_rx = router.endpoint_for_vm(2).unwrap();

    // Benchmark 1: Full end-to-end UMEM + Ethernet/IPv4/UDP/HGBX + BLAKE3/CRC32C + eBPF VM + SPSC RX
    let t_start = Instant::now();
    for i in 0..PACKET_COUNT {
        let use_l2_bypass = (i & 1) == 1;
        let action = router
            .send_mesh_payload(1, 2, MeshFrameKind::Data, &payload, use_l2_bypass)
            .unwrap();
        debug_assert_eq!(action, XdpAction::XdpRedirect);

        let rx = router
            .recv_mesh_frame(2)
            .unwrap()
            .expect("Expected benchmark RX frame");
        debug_assert_eq!(rx.payload.len(), PAYLOAD_BYTES);
        if (i & 127) == 127 {
            let _ = ep_tx.drain_completions().unwrap();
        }
    }
    let _ = ep_tx.drain_completions().unwrap();
    let elapsed = t_start.elapsed();
    let secs = elapsed.as_secs_f64();
    let mpps = (PACKET_COUNT as f64) / secs / 1_000_000.0;
    let avg_us = (elapsed.as_secs_f64() * 1_000_000.0) / (PACKET_COUNT as f64);

    let snap = router.telemetry();
    println!(
        "[eBPF/AF_XDP Full-Mesh Benchmark] packets={} payload={}B elapsed={:.2}ms throughput={:.4} Mpps avg_rtt={:.3} µs router_avg_route={}ns (min={}ns max={}ns)",
        PACKET_COUNT,
        PAYLOAD_BYTES,
        secs * 1000.0,
        mpps,
        avg_us,
        snap.avg_route_ns,
        snap.min_route_ns,
        snap.max_route_ns
    );

    assert_eq!(snap.packets_tx, PACKET_COUNT as u64);
    assert_eq!(snap.packets_rx, PACKET_COUNT as u64);
    assert_eq!(snap.packets_redirected, PACKET_COUNT as u64);
    assert_eq!(snap.packets_dropped, 0);

    // Benchmark 2: Raw Zero-Copy UMEM + eBPF Classifier + SPSC Descriptor Switch (without per-packet crypto re-hash)
    let raw_frame = HagibisMeshFrame {
        src_mac: ep_tx.config.mac_addr,
        dst_mac: ep_rx.config.mac_addr,
        ethertype: ETHERTYPE_IPV4,
        src_ip: ep_tx.config.ipv4_addr,
        dst_ip: ep_rx.config.ipv4_addr,
        src_port: DEFAULT_MESH_UDP_PORT,
        dst_port: DEFAULT_MESH_UDP_PORT,
        kind: MeshFrameKind::Data,
        flags: 0,
        src_vm_id: 1,
        dst_vm_id: 2,
        sequence: 1,
        payload: vec![0x77; PAYLOAD_BYTES],
    }
    .encode()
    .unwrap();

    let t_raw = Instant::now();
    for i in 0..PACKET_COUNT {
        let act = router.inject_raw_ethernet_frame(1, &raw_frame).unwrap();
        debug_assert_eq!(act, XdpAction::XdpRedirect);
        let len_seen = router
            .recv_zero_copy(2, |bytes, _desc| Ok(bytes.len()))
            .unwrap()
            .unwrap();
        debug_assert_eq!(len_seen, raw_frame.len());
        if (i & 127) == 127 {
            let _ = ep_tx.drain_completions().unwrap();
        }
    }
    let _ = ep_tx.drain_completions().unwrap();
    let raw_elapsed = t_raw.elapsed();
    let raw_secs = raw_elapsed.as_secs_f64();
    let raw_mpps = (PACKET_COUNT as f64) / raw_secs / 1_000_000.0;
    let raw_us = (raw_secs * 1_000_000.0) / (PACKET_COUNT as f64);

    println!(
        "[eBPF/AF_XDP Zero-Copy FastPath Benchmark] packets={} wire_len={}B elapsed={:.2}ms throughput={:.4} Mpps avg_rtt={:.3} µs",
        PACKET_COUNT,
        raw_frame.len(),
        raw_secs * 1000.0,
        raw_mpps,
        raw_us
    );
}
