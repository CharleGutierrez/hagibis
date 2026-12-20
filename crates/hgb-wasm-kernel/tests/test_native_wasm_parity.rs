//! Property-based cross-validation test suite comparing Native SIMD-equivalent
//! `mojo/kernels/ast_vector_compact.mojo` execution against Wasmtime linear-memory
//! WebAssembly execution.
//!
//! Verifies:
//! 1. Exact error-code parity on invalid dimensions/factors (`-1`, `-2`).
//! 2. Numerical parity (`max_abs_err <= 1e-5`) across randomized dimensions,
//!    non-SIMD-aligned tails, dead-band noise, zero vectors, and scaling factors.
//! 3. Linear-memory boundary safety using guard sentinels immediately after the slab.

use wasmtime::{Engine, Instance, Memory, Store};

const NORM_EPSILON: f32 = 1e-12;

/// Native reference implementation matching `mojo/kernels/ast_vector_compact.mojo` line-for-line.
fn native_compact_ast_vectors(data: &mut [f32], size: i32, width: i32, factor: f32) -> i32 {
    if size <= 0 || width <= 0 || !factor.is_finite() || factor <= 0.0 {
        return -1;
    }
    let num_vectors = size / width;
    if num_vectors <= 0 {
        return -2;
    }
    let deadband = 0.01_f32 * factor;
    let w = width as usize;

    for v in 0..(num_vectors as usize) {
        let base = v * w;
        // Pass 1: dead-band filter + scale
        for i in 0..w {
            let val = data[base + i];
            if val.abs() < deadband {
                data[base + i] = 0.0;
            } else {
                data[base + i] = val * factor;
            }
        }
        // Pass 2: L2 normalize with epsilon stability
        let mut sum_sq: f32 = 0.0;
        for i in 0..w {
            let val = data[base + i];
            sum_sq += val * val;
        }
        let inv_norm = 1.0_f32 / (sum_sq + NORM_EPSILON).sqrt();
        for i in 0..w {
            data[base + i] *= inv_norm;
        }
    }
    num_vectors
}

/// WebAssembly linear-memory implementation of the exact `ast_vector_compact.mojo` contract.
const AST_COMPACT_WAT: &str = r#"
(module
  (memory (export "memory") 4)
  (func (export "compact_ast_vectors")
        (param $ptr i32) (param $size i32) (param $width i32) (param $factor f32)
        (result i32)
    (local $num_vecs i32)
    (local $v i32)
    (local $i i32)
    (local $base i32)
    (local $addr i32)
    (local $deadband f32)
    (local $val f32)
    (local $sum_sq f32)
    (local $inv_norm f32)

    ;; Bounds & finiteness checks matching native contract
    (if (i32.or
          (i32.or (i32.le_s (local.get $size) (i32.const 0))
                  (i32.le_s (local.get $width) (i32.const 0)))
          (i32.or (f32.le (local.get $factor) (f32.const 0.0))
                  (f32.ne (local.get $factor) (local.get $factor))))
      (then (return (i32.const -1))))

    (local.set $num_vecs (i32.div_s (local.get $size) (local.get $width)))
    (if (i32.le_s (local.get $num_vecs) (i32.const 0))
      (then (return (i32.const -2))))

    (local.set $deadband (f32.mul (f32.const 0.01) (local.get $factor)))
    (local.set $v (i32.const 0))

    (block $done_vecs
      (loop $loop_vecs
        (br_if $done_vecs (i32.ge_s (local.get $v) (local.get $num_vecs)))
        (local.set $base
          (i32.add (local.get $ptr)
                   (i32.mul (i32.mul (local.get $v) (local.get $width)) (i32.const 4))))

        ;; Pass 1: dead-band + scale
        (local.set $i (i32.const 0))
        (block $p1_done
          (loop $p1
            (br_if $p1_done (i32.ge_s (local.get $i) (local.get $width)))
            (local.set $addr (i32.add (local.get $base) (i32.mul (local.get $i) (i32.const 4))))
            (local.set $val (f32.load (local.get $addr)))
            (if (f32.lt (f32.abs (local.get $val)) (local.get $deadband))
              (then (f32.store (local.get $addr) (f32.const 0.0)))
              (else (f32.store (local.get $addr) (f32.mul (local.get $val) (local.get $factor)))))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $p1)))

        ;; Pass 2: sum of squares
        (local.set $sum_sq (f32.const 0.0))
        (local.set $i (i32.const 0))
        (block $p2_done
          (loop $p2
            (br_if $p2_done (i32.ge_s (local.get $i) (local.get $width)))
            (local.set $addr (i32.add (local.get $base) (i32.mul (local.get $i) (i32.const 4))))
            (local.set $val (f32.load (local.get $addr)))
            (local.set $sum_sq (f32.add (local.get $sum_sq) (f32.mul (local.get $val) (local.get $val))))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $p2)))

        (local.set $inv_norm
          (f32.div (f32.const 1.0)
                   (f32.sqrt (f32.add (local.get $sum_sq) (f32.const 1e-12)))))

        ;; Pass 3: normalize in-place
        (local.set $i (i32.const 0))
        (block $p3_done
          (loop $p3
            (br_if $p3_done (i32.ge_s (local.get $i) (local.get $width)))
            (local.set $addr (i32.add (local.get $base) (i32.mul (local.get $i) (i32.const 4))))
            (f32.store (local.get $addr) (f32.mul (f32.load (local.get $addr)) (local.get $inv_norm)))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $p3)))

        (local.set $v (i32.add (local.get $v) (i32.const 1)))
        (br $loop_vecs)))

    (local.get $num_vecs)
  )
)
"#;

/// Deterministic xorshift64 PRNG for reproducible property-based fuzzing.
struct XorShift64(u64);
impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn next_f32_range(&mut self, lo: f32, hi: f32) -> f32 {
        let u = (self.next_u64() as f64) / (u64::MAX as f64);
        (lo as f64 + u * (hi - lo) as f64) as f32
    }
}

fn instantiate_wasm_kernel() -> (Store<()>, Memory, wasmtime::TypedFunc<(i32, i32, i32, f32), i32>) {
    let wasm = wat::parse_str(AST_COMPACT_WAT).expect("valid WAT module");
    let engine = Engine::default();
    let module = wasmtime::Module::new(&engine, &wasm).expect("compile wasm module");
    let mut store = Store::new(&engine, ());
    let instance = Instance::new(&mut store, &module, &[]).expect("instantiate wasm");
    let memory = instance.get_memory(&mut store, "memory").expect("memory export");
    let func = instance
        .get_typed_func::<(i32, i32, i32, f32), i32>(&mut store, "compact_ast_vectors")
        .expect("compact_ast_vectors export");
    (store, memory, func)
}

#[test]
fn test_property_based_native_vs_wasm_ast_compaction_parity() {
    let (mut store, memory, wasm_fn) = instantiate_wasm_kernel();
    let mut rng = XorShift64(0x4841_4749_4249_5331 ^ 0x9E37_79B9_7F4A_7C15);

    let widths = [1, 7, 8, 9, 15, 16, 31, 64, 128];
    let factors = [0.1_f32, 0.5, 0.85, 1.0, 2.5];
    let base_offset: usize = 64;
    let guard_word: u32 = 0xDEAD_BEEF;

    let mut max_global_err: f32 = 0.0;
    let mut cases_checked = 0usize;

    for (case_idx, &width) in widths.iter().enumerate() {
        for &factor in &factors {
            let num_vecs = (case_idx % 4) + 1;
            let tail = case_idx % width; // intentionally test non-multiple trailing elements
            let size = num_vecs * width + tail;
            let mut input: Vec<f32> = (0..size)
                .map(|i| {
                    if i % 11 == 0 {
                        0.0
                    } else if i % 7 == 0 {
                        rng.next_f32_range(-0.005, 0.005) // sub-deadband noise
                    } else {
                        rng.next_f32_range(-12.0, 12.0)
                    }
                })
                .collect();

            let mut native_buf = input.clone();
            let native_rc = native_compact_ast_vectors(&mut native_buf, size as i32, width as i32, factor);

            // Copy into Wasm linear memory with guard sentinel immediately after `size * 4` bytes.
            let byte_len = size * 4;
            let mut raw = Vec::with_capacity(byte_len);
            for v in &input {
                raw.extend_from_slice(&v.to_le_bytes());
            }
            memory.write(&mut store, base_offset, &raw).unwrap();
            memory.write(&mut store, base_offset + byte_len, &guard_word.to_le_bytes()).unwrap();

            let wasm_rc = wasm_fn
                .call(&mut store, (base_offset as i32, size as i32, width as i32, factor))
                .expect("wasm execution succeeded");

            assert_eq!(native_rc, wasm_rc, "return code mismatch width={width} factor={factor}");

            // Guard sentinel must never be overwritten (boundary safety).
            let mut guard_after = [0u8; 4];
            memory.read(&store, base_offset + byte_len, &mut guard_after).unwrap();
            assert_eq!(u32::from_le_bytes(guard_after), guard_word, "Wasm wrote past slab boundary!");

            let mut wasm_out_bytes = vec![0u8; byte_len];
            memory.read(&store, base_offset, &mut wasm_out_bytes).unwrap();
            for i in 0..size {
                let wv = f32::from_le_bytes(wasm_out_bytes[i * 4..i * 4 + 4].try_into().unwrap());
                let nv = native_buf[i];
                let err = (wv - nv).abs();
                if err > max_global_err {
                    max_global_err = err;
                }
                assert!(
                    err <= 1e-5,
                    "parity breach case={case_idx} width={width} factor={factor} idx={i}: native={nv} wasm={wv} err={err}"
                );
            }
            cases_checked += 1;
        }
    }
    assert!(cases_checked >= 45);
    assert!(max_global_err <= 1e-5);
}

#[test]
fn test_native_and_wasm_invalid_input_and_zero_vector_parity() {
    let (mut store, memory, wasm_fn) = instantiate_wasm_kernel();
    let invalid_cases = [
        (0, 8, 1.0_f32, -1),
        (-4, 8, 1.0, -1),
        (16, 0, 1.0, -1),
        (16, -2, 1.0, -1),
        (16, 8, 0.0, -1),
        (16, 8, -0.5, -1),
        (16, 8, f32::NAN, -1),
        (3, 8, 1.0, -2),
    ];

    for (size, width, factor, expected) in invalid_cases {
        let mut dummy = vec![0.0_f32; 16];
        let n_rc = native_compact_ast_vectors(&mut dummy, size, width, factor);
        let w_rc = wasm_fn.call(&mut store, (64, size, width, factor)).unwrap();
        assert_eq!(n_rc, expected);
        assert_eq!(w_rc, expected);
    }

    // All-zero vector must stay finite (zero, no NaN) in both native and Wasm.
    let zeros = [0u8; 32];
    memory.write(&mut store, 64, &zeros).unwrap();
    let mut native_zeros = vec![0.0_f32; 8];
    assert_eq!(native_compact_ast_vectors(&mut native_zeros, 8, 8, 1.0), 1);
    assert_eq!(wasm_fn.call(&mut store, (64, 8, 8, 1.0)).unwrap(), 1);
    let mut out = [0u8; 32];
    memory.read(&store, 64, &mut out).unwrap();
    for i in 0..8 {
        let wv = f32::from_le_bytes(out[i * 4..i * 4 + 4].try_into().unwrap());
        assert!(wv.is_finite());
        assert_eq!(wv, native_zeros[i]);
    }
}
