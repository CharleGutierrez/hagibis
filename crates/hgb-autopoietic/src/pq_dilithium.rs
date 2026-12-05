//! # Post-Quantum Cryptographic Signatures: NIST FIPS 204 ML-DSA-44 & Hybrid PQ-Ed25519
//!
//! Pure-Rust, specification-faithful implementation of **NIST FIPS 204 ML-DSA-44**
//! (CRYSTALS-Dilithium, security category 2) together with a domain-separated hybrid
//! signature scheme combining **ML-DSA-44 + Ed25519** (`HybridPqSigningKey`,
//! `HybridPqVerifyingKey`, `HybridPqSignature`).
//!
//! Exact FIPS 204 ML-DSA-44 parameters:
//! - $q = 8380417 = 2^{23} - 2^{13} + 1$, $n = 256$
//! - $(k, \ell) = (4, 4)$, $d = 13$, $\tau = 39$, $\eta = 2$, $\beta = \tau \eta = 78$
//! - $\gamma_1 = 2^{17} = 131072$, $\gamma_2 = (q - 1)/88 = 95232$, $\omega = 80$
//! - $\tilde{c}$ length = $\lambda / 4 = 32$ bytes
//! - Public key: `1312` bytes, Secret key: `2560` bytes, Signature: `2420` bytes
//!
//! Includes an embedded pure-Rust **FIPS 202 Keccak-f[1600]** sponge implementing
//! `SHAKE-128` and `SHAKE-256` with streaming absorb/squeeze.

use std::fmt;
use std::fs::File;
use std::io::Read;

use blake3::Hasher as Blake3Hasher;
use ed25519_dalek::{Signature as Ed25519Signature, Signer as _, SigningKey as Ed25519SigningKey, VerifyingKey as Ed25519VerifyingKey};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

// ==============================================================================
// 1. FIPS 204 ML-DSA-44 Constants & Error Types
// ==============================================================================

pub const MLDSA44_Q: i32 = 8_380_417;
const MLDSA44_Q_I64: i64 = MLDSA44_Q as i64;
const MLDSA44_Q_U64: u64 = MLDSA44_Q as u64;
pub const MLDSA44_N: usize = 256;
pub const MLDSA44_K: usize = 4;
pub const MLDSA44_L: usize = 4;
pub const MLDSA44_D: u32 = 13;
pub const MLDSA44_TAU: usize = 39;
pub const MLDSA44_ETA: i32 = 2;
pub const MLDSA44_BETA: i32 = 78; // TAU * ETA
pub const MLDSA44_GAMMA1: i32 = 1 << 17; // 131072
pub const MLDSA44_GAMMA2: i32 = (MLDSA44_Q - 1) / 88; // 95232
pub const MLDSA44_OMEGA: usize = 80;
pub const MLDSA44_C_TILDE_BYTES: usize = 32;

pub const MLDSA44_PUBLIC_KEY_BYTES: usize = 1312; // 32 + 4 * 320
pub const MLDSA44_SECRET_KEY_BYTES: usize = 2560; // 32 + 32 + 64 + 4*96 + 4*96 + 4*416
pub const MLDSA44_SIGNATURE_BYTES: usize = 2420; // 32 + 4 * 576 + 80 + 4

const POLY_T1_PACKED_BYTES: usize = 320; // 256 * 10 / 8
const POLY_T0_PACKED_BYTES: usize = 416; // 256 * 13 / 8
const POLY_ETA_PACKED_BYTES: usize = 96; // 256 * 3 / 8
const POLY_Z_PACKED_BYTES: usize = 576; // 256 * 18 / 8
const POLY_W1_PACKED_BYTES: usize = 192; // 256 * 6 / 8

/// Primitive 512-th root of unity modulo q = 8380417
const MLDSA_ZETA: u64 = 1753;
/// 256^{-1} mod 8380417
const MLDSA_INV_N: i64 = 8_347_681;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PqCryptoError {
    #[error("Invalid ML-DSA-44 public key length: expected {expected} bytes, got {got}")]
    InvalidPublicKeyLength { expected: usize, got: usize },

    #[error("Invalid ML-DSA-44 secret key length: expected {expected} bytes, got {got}")]
    InvalidSecretKeyLength { expected: usize, got: usize },

    #[error("Invalid ML-DSA-44 signature length: expected {expected} bytes, got {got}")]
    InvalidSignatureLength { expected: usize, got: usize },

    #[error("Invalid Ed25519 key or signature length: expected {expected} bytes, got {got}")]
    InvalidEd25519Length { expected: usize, got: usize },

    #[error("Malformed ML-DSA-44 encoding: {0}")]
    MalformedEncoding(&'static str),

    #[error("ML-DSA-44 context length {0} exceeds FIPS 204 maximum of 255 bytes")]
    ContextTooLong(usize),

    #[error("ML-DSA-44 signature verification failed: {0}")]
    MlDsaVerificationFailed(&'static str),

    #[error("Ed25519 signature verification failed: {0}")]
    Ed25519VerificationFailed(String),

    #[error("ML-DSA-44 signing failure: {0}")]
    SigningFailure(&'static str),
}

// ==============================================================================
// 2. FIPS 202 Keccak-f[1600], SHAKE-128 & SHAKE-256
// ==============================================================================

const KECCAK_RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

const KECCAK_ROTC: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const KECCAK_PILN: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(st: &mut [u64; 25]) {
    let mut bc = [0u64; 5];
    for &rc in &KECCAK_RC {
        // Theta
        for i in 0..5 {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for i in 0..5 {
            let t = bc[(i + 4) % 5] ^ bc[(i + 1) % 5].rotate_left(1);
            for j in (0..25).step_by(5) {
                st[j + i] ^= t;
            }
        }

        // Rho and Pi
        let mut t = st[1];
        for i in 0..24 {
            let j = KECCAK_PILN[i];
            bc[0] = st[j];
            st[j] = t.rotate_left(KECCAK_ROTC[i]);
            t = bc[0];
        }

        // Chi
        for j in (0..25).step_by(5) {
            bc.copy_from_slice(&st[j..j + 5]);
            for i in 0..5 {
                st[j + i] ^= (!bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }

        // Iota
        st[0] ^= rc;
    }
}

/// Streaming FIPS 202 SHAKE-128 / SHAKE-256 extendable-output function (XOF).
#[derive(Clone)]
pub struct ShakeXof {
    state: [u64; 25],
    rate: usize,
    pos: usize,
    finalized: bool,
    squeeze_buf: [u8; 168],
}

impl Drop for ShakeXof {
    fn drop(&mut self) {
        self.state.zeroize();
        self.squeeze_buf.zeroize();
        self.pos = 0;
    }
}

impl ShakeXof {
    pub fn shake128() -> Self {
        Self {
            state: [0u64; 25],
            rate: 168,
            pos: 0,
            finalized: false,
            squeeze_buf: [0u8; 168],
        }
    }

    pub fn shake256() -> Self {
        Self {
            state: [0u64; 25],
            rate: 136,
            pos: 0,
            finalized: false,
            squeeze_buf: [0u8; 168],
        }
    }

    #[inline]
    fn xor_byte(&mut self, idx: usize, byte: u8) {
        let lane = idx >> 3;
        let shift = (idx & 7) << 3;
        self.state[lane] ^= (byte as u64) << shift;
    }

    pub fn absorb(&mut self, input: &[u8]) {
        debug_assert!(!self.finalized);
        for &b in input {
            self.xor_byte(self.pos, b);
            self.pos += 1;
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
        }
    }

    pub fn finalize_xof(&mut self) {
        if self.finalized {
            return;
        }
        // FIPS 202 SHAKE domain separator 0x1F + pad10*1 final bit 0x80
        self.xor_byte(self.pos, 0x1F);
        self.xor_byte(self.rate - 1, 0x80);
        keccak_f1600(&mut self.state);
        self.extract_block();
        self.pos = 0;
        self.finalized = true;
    }

    fn extract_block(&mut self) {
        let lanes = self.rate / 8;
        for i in 0..lanes {
            let bytes = self.state[i].to_le_bytes();
            self.squeeze_buf[i * 8..(i + 1) * 8].copy_from_slice(&bytes);
        }
    }

    pub fn squeeze(&mut self, out: &mut [u8]) {
        if !self.finalized {
            self.finalize_xof();
        }
        let mut offset = 0usize;
        while offset < out.len() {
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.extract_block();
                self.pos = 0;
            }
            let take = (out.len() - offset).min(self.rate - self.pos);
            out[offset..offset + take].copy_from_slice(&self.squeeze_buf[self.pos..self.pos + take]);
            self.pos += take;
            offset += take;
        }
    }
}

pub fn shake128(input: &[u8], out_len: usize) -> Vec<u8> {
    let mut xof = ShakeXof::shake128();
    xof.absorb(input);
    let mut out = vec![0u8; out_len];
    xof.squeeze(&mut out);
    out
}

pub fn shake256(input: &[u8], out_len: usize) -> Vec<u8> {
    let mut xof = ShakeXof::shake256();
    xof.absorb(input);
    let mut out = vec![0u8; out_len];
    xof.squeeze(&mut out);
    out
}

// ==============================================================================
// 3. Modular Arithmetic, NTT & Polynomial Operations mod q = 8380417
// ==============================================================================

const fn bit_rev_8(mut x: usize) -> u64 {
    let mut r = 0usize;
    let mut i = 0;
    while i < 8 {
        r = (r << 1) | (x & 1);
        x >>= 1;
        i += 1;
    }
    r as u64
}

const fn pow_mod_u64(mut base: u64, mut exp: u64, modulus: u64) -> u64 {
    let mut res = 1u64;
    base %= modulus;
    while exp > 0 {
        if (exp & 1) == 1 {
            res = (res * base) % modulus;
        }
        base = (base * base) % modulus;
        exp >>= 1;
    }
    res
}

const fn build_zetas() -> [i32; 256] {
    let mut table = [0i32; 256];
    let mut k = 0usize;
    while k < 256 {
        table[k] = pow_mod_u64(MLDSA_ZETA, bit_rev_8(k), MLDSA44_Q_U64) as i32;
        k += 1;
    }
    table
}

const ZETAS: [i32; 256] = build_zetas();

#[inline]
fn mod_q(x: i64) -> i32 {
    let mut r = x % MLDSA44_Q_I64;
    if r < 0 {
        r += MLDSA44_Q_I64;
    }
    r as i32
}

#[inline]
fn add_q(a: i32, b: i32) -> i32 {
    let s = a + b;
    if s >= MLDSA44_Q {
        s - MLDSA44_Q
    } else {
        s
    }
}

#[inline]
fn sub_q(a: i32, b: i32) -> i32 {
    let d = a - b;
    if d < 0 {
        d + MLDSA44_Q
    } else {
        d
    }
}

#[inline]
fn mul_q(a: i32, b: i32) -> i32 {
    mod_q((a as i64) * (b as i64))
}

#[inline]
fn centered_mod_q(a: i32) -> i32 {
    let r = mod_q(a as i64);
    if r > (MLDSA44_Q - 1) / 2 {
        r - MLDSA44_Q
    } else {
        r
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Poly {
    coeffs: [i32; MLDSA44_N],
}

impl Default for Poly {
    fn default() -> Self {
        Self {
            coeffs: [0i32; MLDSA44_N],
        }
    }
}

impl Zeroize for Poly {
    fn zeroize(&mut self) {
        self.coeffs.zeroize();
    }
}

impl Poly {
    fn zero() -> Self {
        Self::default()
    }

    fn to_standard_domain(&mut self) {
        for c in &mut self.coeffs {
            *c = mod_q(*c as i64);
        }
    }

    /// FIPS 204 Algorithm 41: Forward Number-Theoretic Transform in Z_q[X]/(X^256 + 1)
    fn ntt(&mut self) {
        self.to_standard_domain();
        let mut m = 0usize;
        let mut len = 128usize;
        while len >= 1 {
            let mut start = 0usize;
            while start < MLDSA44_N {
                m += 1;
                let z = ZETAS[m] as i64;
                for j in start..(start + len) {
                    let t = ((z * (self.coeffs[j + len] as i64)) % MLDSA44_Q_I64) as i32;
                    self.coeffs[j + len] = sub_q(self.coeffs[j], t);
                    self.coeffs[j] = add_q(self.coeffs[j], t);
                }
                start += 2 * len;
            }
            len >>= 1;
        }
    }

    /// FIPS 204 Algorithm 42: Inverse Number-Theoretic Transform
    fn inv_ntt(&mut self) {
        self.to_standard_domain();
        let mut m = MLDSA44_N;
        let mut len = 1usize;
        while len < MLDSA44_N {
            let mut start = 0usize;
            while start < MLDSA44_N {
                m -= 1;
                let z = sub_q(0, ZETAS[m]) as i64;
                for j in start..(start + len) {
                    let t = self.coeffs[j];
                    self.coeffs[j] = add_q(t, self.coeffs[j + len]);
                    let diff = sub_q(t, self.coeffs[j + len]) as i64;
                    self.coeffs[j + len] = ((z * diff) % MLDSA44_Q_I64) as i32;
                }
                start += 2 * len;
            }
            len <<= 1;
        }
        for c in &mut self.coeffs {
            *c = (((*c as i64) * MLDSA_INV_N) % MLDSA44_Q_I64) as i32;
        }
    }

    fn pointwise_mul(a: &Self, b: &Self) -> Self {
        let mut out = Self::zero();
        for i in 0..MLDSA44_N {
            out.coeffs[i] = mul_q(a.coeffs[i], b.coeffs[i]);
        }
        out
    }

    fn add_mod(&self, other: &Self) -> Self {
        let mut out = Self::zero();
        for i in 0..MLDSA44_N {
            out.coeffs[i] = add_q(mod_q(self.coeffs[i] as i64), mod_q(other.coeffs[i] as i64));
        }
        out
    }

    fn sub_mod(&self, other: &Self) -> Self {
        let mut out = Self::zero();
        for i in 0..MLDSA44_N {
            out.coeffs[i] = sub_q(mod_q(self.coeffs[i] as i64), mod_q(other.coeffs[i] as i64));
        }
        out
    }

    fn shift_left_d(&self) -> Self {
        let mut out = Self::zero();
        for i in 0..MLDSA44_N {
            out.coeffs[i] = mod_q((self.coeffs[i] as i64) << MLDSA44_D);
        }
        out
    }

    fn inf_norm_mod_q(&self) -> i32 {
        let mut max_val = 0i32;
        for &c in &self.coeffs {
            let v = centered_mod_q(c).abs();
            if v > max_val {
                max_val = v;
            }
        }
        max_val
    }
}

// ==============================================================================
// 4. FIPS 204 Rounding, Decomposition & Hints (Algorithms 35-40)
// ==============================================================================

#[inline]
fn mod_pm_even(r_plus: i32, alpha: i32) -> i32 {
    let half = alpha >> 1;
    let r = r_plus.rem_euclid(alpha);
    if r > half {
        r - alpha
    } else {
        r
    }
}

/// FIPS 204 Algorithm 35: Power2Round(r) -> (r1, r0)
#[inline]
fn power2round(r: i32) -> (i32, i32) {
    let r_plus = mod_q(r as i64);
    let two_d = 1i32 << MLDSA44_D;
    let r0 = mod_pm_even(r_plus, two_d);
    let r1 = (r_plus - r0) >> MLDSA44_D;
    (r1, r0)
}

/// FIPS 204 Algorithm 36: Decompose(r) -> (r1, r0)
#[inline]
fn decompose(r: i32) -> (i32, i32) {
    let r_plus = mod_q(r as i64);
    let two_gamma2 = 2 * MLDSA44_GAMMA2;
    let mut r0 = mod_pm_even(r_plus, two_gamma2);
    let r1 = if r_plus - r0 == MLDSA44_Q - 1 {
        r0 -= 1;
        0
    } else {
        (r_plus - r0) / two_gamma2
    };
    (r1, r0)
}

#[inline]
fn high_bits(r: i32) -> i32 {
    decompose(r).0
}

#[inline]
fn low_bits(r: i32) -> i32 {
    decompose(r).1
}

/// FIPS 204 Algorithm 39: MakeHint(z, r) -> {0, 1}
#[inline]
fn make_hint(z: i32, r: i32) -> u8 {
    let r1 = high_bits(r);
    let v1 = high_bits(add_q(mod_q(r as i64), mod_q(z as i64)));
    u8::from(r1 != v1)
}

/// FIPS 204 Algorithm 40: UseHint(h, r) -> r1'
#[inline]
fn use_hint(h: u8, r: i32) -> i32 {
    const M: i32 = (MLDSA44_Q - 1) / (2 * MLDSA44_GAMMA2); // 44
    let (r1, r0) = decompose(r);
    if h == 1 {
        if r0 > 0 {
            (r1 + 1).rem_euclid(M)
        } else {
            (r1 - 1).rem_euclid(M)
        }
    } else {
        r1
    }
}

// ==============================================================================
// 5. Sampling & Bit-Packing Primitives (FIPS 204 Algorithms 14-34)
// ==============================================================================

fn rej_ntt_poly(seed_34: &[u8]) -> Poly {
    let mut xof = ShakeXof::shake128();
    xof.absorb(seed_34);
    xof.finalize_xof();

    let mut poly = Poly::zero();
    let mut j = 0usize;
    let mut buf = [0u8; 3];
    while j < MLDSA44_N {
        xof.squeeze(&mut buf);
        let val = ((buf[0] as u32) | ((buf[1] as u32) << 8) | ((buf[2] as u32) << 16)) & 0x7F_FFFF;
        if (val as i32) < MLDSA44_Q {
            poly.coeffs[j] = val as i32;
            j += 1;
        }
    }
    poly
}

fn rej_bounded_poly(seed_66: &[u8]) -> Poly {
    let mut xof = ShakeXof::shake256();
    xof.absorb(seed_66);
    xof.finalize_xof();

    let mut poly = Poly::zero();
    let mut j = 0usize;
    let mut byte = [0u8; 1];
    while j < MLDSA44_N {
        xof.squeeze(&mut byte);
        let z0 = (byte[0] & 0x0F) as i32;
        let z1 = (byte[0] >> 4) as i32;
        if z0 < 15 {
            poly.coeffs[j] = MLDSA44_ETA - (z0 % 5);
            j += 1;
        }
        if z1 < 15 && j < MLDSA44_N {
            poly.coeffs[j] = MLDSA44_ETA - (z1 % 5);
            j += 1;
        }
    }
    poly
}

fn expand_a(rho: &[u8; 32]) -> [[Poly; MLDSA44_L]; MLDSA44_K] {
    let mut mat = [[Poly::zero(); MLDSA44_L]; MLDSA44_K];
    let mut seed = [0u8; 34];
    seed[..32].copy_from_slice(rho);
    for (i, row) in mat.iter_mut().enumerate() {
        for (j, cell) in row.iter_mut().enumerate() {
            seed[32] = j as u8;
            seed[33] = i as u8;
            *cell = rej_ntt_poly(&seed);
        }
    }
    mat
}

fn expand_s(rho_prime: &[u8; 64]) -> ([Poly; MLDSA44_L], [Poly; MLDSA44_K]) {
    let mut s1 = [Poly::zero(); MLDSA44_L];
    let mut s2 = [Poly::zero(); MLDSA44_K];
    let mut seed = [0u8; 66];
    seed[..64].copy_from_slice(rho_prime);

    for (i, poly) in s1.iter_mut().enumerate() {
        let idx = (i as u16).to_le_bytes();
        seed[64] = idx[0];
        seed[65] = idx[1];
        *poly = rej_bounded_poly(&seed);
    }
    for (i, poly) in s2.iter_mut().enumerate() {
        let idx = ((MLDSA44_L + i) as u16).to_le_bytes();
        seed[64] = idx[0];
        seed[65] = idx[1];
        *poly = rej_bounded_poly(&seed);
    }
    seed.zeroize();
    (s1, s2)
}

fn expand_mask(rho_prime_prime: &[u8; 64], mu: u16) -> [Poly; MLDSA44_L] {
    let mut y = [Poly::zero(); MLDSA44_L];
    let mut seed = [0u8; 66];
    seed[..64].copy_from_slice(rho_prime_prime);
    let mut buf = [0u8; POLY_Z_PACKED_BYTES];

    for (r, poly) in y.iter_mut().enumerate() {
        let idx = (mu + r as u16).to_le_bytes();
        seed[64] = idx[0];
        seed[65] = idx[1];
        let mut xof = ShakeXof::shake256();
        xof.absorb(&seed);
        xof.squeeze(&mut buf);
        unpack_poly_bits(&buf, 18, &mut poly.coeffs, |v| MLDSA44_GAMMA1 - (v as i32));
    }
    seed.zeroize();
    buf.zeroize();
    y
}

/// FIPS 204 Algorithm 29: SampleInBall(c_tilde) -> c with exactly tau entries in {-1, +1}
fn sample_in_ball(c_tilde: &[u8; MLDSA44_C_TILDE_BYTES]) -> Poly {
    let mut xof = ShakeXof::shake256();
    xof.absorb(c_tilde);
    xof.finalize_xof();

    let mut sign_bytes = [0u8; 8];
    xof.squeeze(&mut sign_bytes);
    let mut signs = u64::from_le_bytes(sign_bytes);

    let mut c = Poly::zero();
    let mut b = [0u8; 1];
    for i in (MLDSA44_N - MLDSA44_TAU)..MLDSA44_N {
        loop {
            xof.squeeze(&mut b);
            if (b[0] as usize) <= i {
                break;
            }
        }
        let j = b[0] as usize;
        c.coeffs[i] = c.coeffs[j];
        let sign_bit = (signs & 1) as i32;
        signs >>= 1;
        c.coeffs[j] = if sign_bit == 1 { MLDSA44_Q - 1 } else { 1 };
    }
    c
}

fn pack_poly_bits<F>(coeffs: &[i32; MLDSA44_N], bits: usize, out: &mut [u8], map: F)
where
    F: Fn(i32) -> u32,
{
    out.fill(0);
    let mut bit_pos = 0usize;
    for &c in coeffs {
        let mut val = map(c);
        for b in 0..bits {
            if ((val >> b) & 1) != 0 {
                out[bit_pos >> 3] |= 1u8 << (bit_pos & 7);
            }
            bit_pos += 1;
        }
        let _ = &mut val;
    }
}

fn unpack_poly_bits<F>(bytes: &[u8], bits: usize, out: &mut [i32; MLDSA44_N], mut map: F)
where
    F: FnMut(u32) -> i32,
{
    let mut bit_pos = 0usize;
    for slot in out.iter_mut() {
        let mut val = 0u32;
        for b in 0..bits {
            let bit = (bytes[bit_pos >> 3] >> (bit_pos & 7)) & 1;
            val |= (bit as u32) << b;
            bit_pos += 1;
        }
        *slot = map(val);
    }
}

fn pack_pk(rho: &[u8; 32], t1: &[Poly; MLDSA44_K]) -> [u8; MLDSA44_PUBLIC_KEY_BYTES] {
    let mut pk = [0u8; MLDSA44_PUBLIC_KEY_BYTES];
    pk[..32].copy_from_slice(rho);
    for (i, poly) in t1.iter().enumerate() {
        let start = 32 + i * POLY_T1_PACKED_BYTES;
        pack_poly_bits(&poly.coeffs, 10, &mut pk[start..start + POLY_T1_PACKED_BYTES], |c| c as u32);
    }
    pk
}

fn unpack_pk(pk: &[u8; MLDSA44_PUBLIC_KEY_BYTES]) -> ([u8; 32], [Poly; MLDSA44_K]) {
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&pk[..32]);
    let mut t1 = [Poly::zero(); MLDSA44_K];
    for (i, poly) in t1.iter_mut().enumerate() {
        let start = 32 + i * POLY_T1_PACKED_BYTES;
        unpack_poly_bits(&pk[start..start + POLY_T1_PACKED_BYTES], 10, &mut poly.coeffs, |v| {
            v as i32
        });
    }
    (rho, t1)
}

fn pack_sk(
    rho: &[u8; 32],
    key_k: &[u8; 32],
    tr: &[u8; 64],
    s1: &[Poly; MLDSA44_L],
    s2: &[Poly; MLDSA44_K],
    t0: &[Poly; MLDSA44_K],
) -> [u8; MLDSA44_SECRET_KEY_BYTES] {
    let mut sk = [0u8; MLDSA44_SECRET_KEY_BYTES];
    let mut offset = 0usize;
    sk[offset..offset + 32].copy_from_slice(rho);
    offset += 32;
    sk[offset..offset + 32].copy_from_slice(key_k);
    offset += 32;
    sk[offset..offset + 64].copy_from_slice(tr);
    offset += 64;

    for poly in s1 {
        pack_poly_bits(&poly.coeffs, 3, &mut sk[offset..offset + POLY_ETA_PACKED_BYTES], |c| {
            (MLDSA44_ETA - c) as u32
        });
        offset += POLY_ETA_PACKED_BYTES;
    }
    for poly in s2 {
        pack_poly_bits(&poly.coeffs, 3, &mut sk[offset..offset + POLY_ETA_PACKED_BYTES], |c| {
            (MLDSA44_ETA - c) as u32
        });
        offset += POLY_ETA_PACKED_BYTES;
    }
    let half_t0 = 1i32 << (MLDSA44_D - 1);
    for poly in t0 {
        pack_poly_bits(&poly.coeffs, 13, &mut sk[offset..offset + POLY_T0_PACKED_BYTES], |c| {
            (half_t0 - c) as u32
        });
        offset += POLY_T0_PACKED_BYTES;
    }
    debug_assert_eq!(offset, MLDSA44_SECRET_KEY_BYTES);
    sk
}

struct UnpackedSk {
    rho: [u8; 32],
    key_k: [u8; 32],
    tr: [u8; 64],
    s1: [Poly; MLDSA44_L],
    s2: [Poly; MLDSA44_K],
    t0: [Poly; MLDSA44_K],
}

impl Drop for UnpackedSk {
    fn drop(&mut self) {
        self.rho.zeroize();
        self.key_k.zeroize();
        self.tr.zeroize();
        for p in &mut self.s1 {
            p.zeroize();
        }
        for p in &mut self.s2 {
            p.zeroize();
        }
        for p in &mut self.t0 {
            p.zeroize();
        }
    }
}

fn unpack_sk(sk: &[u8; MLDSA44_SECRET_KEY_BYTES]) -> Result<UnpackedSk, PqCryptoError> {
    let mut offset = 0usize;
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&sk[offset..offset + 32]);
    offset += 32;

    let mut key_k = [0u8; 32];
    key_k.copy_from_slice(&sk[offset..offset + 32]);
    offset += 32;

    let mut tr = [0u8; 64];
    tr.copy_from_slice(&sk[offset..offset + 64]);
    offset += 64;

    let mut s1 = [Poly::zero(); MLDSA44_L];
    for poly in &mut s1 {
        let mut bad = false;
        unpack_poly_bits(&sk[offset..offset + POLY_ETA_PACKED_BYTES], 3, &mut poly.coeffs, |v| {
            if v > 4 {
                bad = true;
                0
            } else {
                MLDSA44_ETA - (v as i32)
            }
        });
        if bad {
            return Err(PqCryptoError::MalformedEncoding("s1 coefficient out of bounds [0, 4]"));
        }
        offset += POLY_ETA_PACKED_BYTES;
    }

    let mut s2 = [Poly::zero(); MLDSA44_K];
    for poly in &mut s2 {
        let mut bad = false;
        unpack_poly_bits(&sk[offset..offset + POLY_ETA_PACKED_BYTES], 3, &mut poly.coeffs, |v| {
            if v > 4 {
                bad = true;
                0
            } else {
                MLDSA44_ETA - (v as i32)
            }
        });
        if bad {
            return Err(PqCryptoError::MalformedEncoding("s2 coefficient out of bounds [0, 4]"));
        }
        offset += POLY_ETA_PACKED_BYTES;
    }

    let half_t0 = 1i32 << (MLDSA44_D - 1);
    let mut t0 = [Poly::zero(); MLDSA44_K];
    for poly in &mut t0 {
        unpack_poly_bits(&sk[offset..offset + POLY_T0_PACKED_BYTES], 13, &mut poly.coeffs, |v| {
            half_t0 - (v as i32)
        });
        offset += POLY_T0_PACKED_BYTES;
    }

    Ok(UnpackedSk {
        rho,
        key_k,
        tr,
        s1,
        s2,
        t0,
    })
}

fn pack_w1(w1: &[Poly; MLDSA44_K]) -> [u8; MLDSA44_K * POLY_W1_PACKED_BYTES] {
    let mut out = [0u8; MLDSA44_K * POLY_W1_PACKED_BYTES];
    for (i, poly) in w1.iter().enumerate() {
        let start = i * POLY_W1_PACKED_BYTES;
        pack_poly_bits(&poly.coeffs, 6, &mut out[start..start + POLY_W1_PACKED_BYTES], |c| c as u32);
    }
    out
}

fn pack_sig(
    c_tilde: &[u8; MLDSA44_C_TILDE_BYTES],
    z: &[Poly; MLDSA44_L],
    h: &[[u8; MLDSA44_N]; MLDSA44_K],
) -> [u8; MLDSA44_SIGNATURE_BYTES] {
    let mut sig = [0u8; MLDSA44_SIGNATURE_BYTES];
    let mut offset = 0usize;
    sig[offset..offset + MLDSA44_C_TILDE_BYTES].copy_from_slice(c_tilde);
    offset += MLDSA44_C_TILDE_BYTES;

    for poly in z {
        pack_poly_bits(&poly.coeffs, 18, &mut sig[offset..offset + POLY_Z_PACKED_BYTES], |c| {
            (MLDSA44_GAMMA1 - c) as u32
        });
        offset += POLY_Z_PACKED_BYTES;
    }

    let mut hint_idx = 0usize;
    for i in 0..MLDSA44_K {
        for j in 0..MLDSA44_N {
            if h[i][j] != 0 {
                sig[offset + hint_idx] = j as u8;
                hint_idx += 1;
            }
        }
        sig[offset + MLDSA44_OMEGA + i] = hint_idx as u8;
    }
    sig
}

fn unpack_sig(
    sig: &[u8; MLDSA44_SIGNATURE_BYTES],
) -> Result<([u8; MLDSA44_C_TILDE_BYTES], [Poly; MLDSA44_L], [[u8; MLDSA44_N]; MLDSA44_K]), PqCryptoError> {
    let mut offset = 0usize;
    let mut c_tilde = [0u8; MLDSA44_C_TILDE_BYTES];
    c_tilde.copy_from_slice(&sig[offset..offset + MLDSA44_C_TILDE_BYTES]);
    offset += MLDSA44_C_TILDE_BYTES;

    let mut z = [Poly::zero(); MLDSA44_L];
    for poly in &mut z {
        unpack_poly_bits(&sig[offset..offset + POLY_Z_PACKED_BYTES], 18, &mut poly.coeffs, |v| {
            MLDSA44_GAMMA1 - (v as i32)
        });
        offset += POLY_Z_PACKED_BYTES;
    }

    // FIPS 204 Algorithm 21: HintBitUnpack (reject non-canonical or over-weight hints)
    let y = &sig[offset..offset + MLDSA44_OMEGA + MLDSA44_K];
    let mut h = [[0u8; MLDSA44_N]; MLDSA44_K];
    let mut index = 0usize;
    for i in 0..MLDSA44_K {
        let limit = y[MLDSA44_OMEGA + i] as usize;
        if limit < index || limit > MLDSA44_OMEGA {
            return Err(PqCryptoError::MalformedEncoding("hint limit out of monotonic bounds"));
        }
        let first = index;
        while index < limit {
            if index > first && y[index - 1] >= y[index] {
                return Err(PqCryptoError::MalformedEncoding("hint indices not strictly increasing"));
            }
            h[i][y[index] as usize] = 1;
            index += 1;
        }
    }
    while index < MLDSA44_OMEGA {
        if y[index] != 0 {
            return Err(PqCryptoError::MalformedEncoding("non-zero trailing hint padding byte"));
        }
        index += 1;
    }

    Ok((c_tilde, z, h))
}

// ==============================================================================
// 6. Core FIPS 204 Internal KeyGen / Sign / Verify
// ==============================================================================

fn os_random_32() -> [u8; 32] {
    let mut buf = [0u8; 32];
    if let Ok(mut f) = File::open("/dev/urandom") {
        if f.read_exact(&mut buf).is_ok() {
            return buf;
        }
    }
    let mut hasher = Blake3Hasher::new();
    hasher.update(b"HAGIBIS_FALLBACK_ENTROPY_V1:");
    hasher.update(&rand::random::<[u8; 32]>());
    *hasher.finalize().as_bytes()
}

fn mldsa44_keygen_internal(xi: &[u8; 32]) -> ([u8; MLDSA44_PUBLIC_KEY_BYTES], [u8; MLDSA44_SECRET_KEY_BYTES]) {
    let mut xof = ShakeXof::shake256();
    xof.absorb(xi);
    xof.absorb(&[MLDSA44_K as u8, MLDSA44_L as u8]);
    let mut expanded = [0u8; 128];
    xof.squeeze(&mut expanded);

    let mut rho = [0u8; 32];
    let mut rho_prime = [0u8; 64];
    let mut key_k = [0u8; 32];
    rho.copy_from_slice(&expanded[0..32]);
    rho_prime.copy_from_slice(&expanded[32..96]);
    key_k.copy_from_slice(&expanded[96..128]);
    expanded.zeroize();

    let a_hat = expand_a(&rho);
    let (s1, s2) = expand_s(&rho_prime);

    let mut s1_hat = s1;
    for p in &mut s1_hat {
        p.ntt();
    }

    // t = InvNTT(A_hat * s1_hat) + s2
    let mut t = [Poly::zero(); MLDSA44_K];
    for i in 0..MLDSA44_K {
        let mut acc = Poly::zero();
        for j in 0..MLDSA44_L {
            let prod = Poly::pointwise_mul(&a_hat[i][j], &s1_hat[j]);
            acc = acc.add_mod(&prod);
        }
        acc.inv_ntt();
        t[i] = acc.add_mod(&s2[i]);
    }

    let mut t1 = [Poly::zero(); MLDSA44_K];
    let mut t0 = [Poly::zero(); MLDSA44_K];
    for i in 0..MLDSA44_K {
        for j in 0..MLDSA44_N {
            let (hi, lo) = power2round(t[i].coeffs[j]);
            t1[i].coeffs[j] = hi;
            t0[i].coeffs[j] = lo;
        }
    }

    let pk = pack_pk(&rho, &t1);
    let mut tr = [0u8; 64];
    let mut h_pk = ShakeXof::shake256();
    h_pk.absorb(&pk);
    h_pk.squeeze(&mut tr);

    let sk = pack_sk(&rho, &key_k, &tr, &s1, &s2, &t0);

    rho_prime.zeroize();
    key_k.zeroize();
    for p in &mut s1_hat {
        p.zeroize();
    }
    for p in &mut t0 {
        p.zeroize();
    }

    (pk, sk)
}

fn mldsa44_sign_internal(
    sk_bytes: &[u8; MLDSA44_SECRET_KEY_BYTES],
    ctx: &[u8],
    msg: &[u8],
    rnd: &[u8; 32],
) -> Result<[u8; MLDSA44_SIGNATURE_BYTES], PqCryptoError> {
    if ctx.len() > 255 {
        return Err(PqCryptoError::ContextTooLong(ctx.len()));
    }
    let sk = unpack_sk(sk_bytes)?;
    let a_hat = expand_a(&sk.rho);

    let mut s1_hat = sk.s1;
    for p in &mut s1_hat {
        p.ntt();
    }
    let mut s2_hat = sk.s2;
    for p in &mut s2_hat {
        p.ntt();
    }
    let mut t0_hat = sk.t0;
    for p in &mut t0_hat {
        p.ntt();
    }

    // mu = H(tr || 0x00 || len(ctx) || ctx || msg, 64)
    let mut mu = [0u8; 64];
    {
        let mut xof = ShakeXof::shake256();
        xof.absorb(&sk.tr);
        xof.absorb(&[0u8, ctx.len() as u8]);
        xof.absorb(ctx);
        xof.absorb(msg);
        xof.squeeze(&mut mu);
    }

    // rho'' = H(K || rnd || mu, 64)
    let mut rho_pp = [0u8; 64];
    {
        let mut xof = ShakeXof::shake256();
        xof.absorb(&sk.key_k);
        xof.absorb(rnd);
        xof.absorb(&mu);
        xof.squeeze(&mut rho_pp);
    }

    let mut kappa = 0u16;
    let res = loop {
        let y = expand_mask(&rho_pp, kappa);
        let mut y_hat = y;
        for p in &mut y_hat {
            p.ntt();
        }

        // w = InvNTT(A_hat * y_hat)
        let mut w = [Poly::zero(); MLDSA44_K];
        for i in 0..MLDSA44_K {
            let mut acc = Poly::zero();
            for j in 0..MLDSA44_L {
                let prod = Poly::pointwise_mul(&a_hat[i][j], &y_hat[j]);
                acc = acc.add_mod(&prod);
            }
            acc.inv_ntt();
            w[i] = acc;
        }

        let mut w1 = [Poly::zero(); MLDSA44_K];
        for i in 0..MLDSA44_K {
            for j in 0..MLDSA44_N {
                w1[i].coeffs[j] = high_bits(w[i].coeffs[j]);
            }
        }
        let w1_packed = pack_w1(&w1);

        let mut c_tilde = [0u8; MLDSA44_C_TILDE_BYTES];
        {
            let mut xof = ShakeXof::shake256();
            xof.absorb(&mu);
            xof.absorb(&w1_packed);
            xof.squeeze(&mut c_tilde);
        }

        let mut c_hat = sample_in_ball(&c_tilde);
        c_hat.ntt();

        // z = y + InvNTT(c_hat * s1_hat)
        let mut z = [Poly::zero(); MLDSA44_L];
        let mut z_reject = false;
        for j in 0..MLDSA44_L {
            let mut cs1 = Poly::pointwise_mul(&c_hat, &s1_hat[j]);
            cs1.inv_ntt();
            for n in 0..MLDSA44_N {
                let centered_cs1 = centered_mod_q(cs1.coeffs[n]);
                let val = y[j].coeffs[n] + centered_cs1;
                if val.abs() >= MLDSA44_GAMMA1 - MLDSA44_BETA {
                    z_reject = true;
                }
                z[j].coeffs[n] = val;
            }
        }

        if z_reject {
            kappa = kappa.checked_add(MLDSA44_L as u16).ok_or(PqCryptoError::SigningFailure("kappa overflow"))?;
            continue;
        }

        // r0 = LowBits(w - cs2), check ||r0||_inf < gamma2 - beta
        let mut w_minus_cs2 = [Poly::zero(); MLDSA44_K];
        let mut r0_reject = false;
        for i in 0..MLDSA44_K {
            let mut cs2 = Poly::pointwise_mul(&c_hat, &s2_hat[i]);
            cs2.inv_ntt();
            w_minus_cs2[i] = w[i].sub_mod(&cs2);
            for n in 0..MLDSA44_N {
                let r0 = low_bits(w_minus_cs2[i].coeffs[n]);
                if r0.abs() >= MLDSA44_GAMMA2 - MLDSA44_BETA {
                    r0_reject = true;
                    break;
                }
            }
            if r0_reject {
                break;
            }
        }

        if r0_reject {
            kappa = kappa.checked_add(MLDSA44_L as u16).ok_or(PqCryptoError::SigningFailure("kappa overflow"))?;
            continue;
        }

        // ct0 = InvNTT(c_hat * t0_hat), check ||ct0||_inf < gamma2
        let mut ct0 = [Poly::zero(); MLDSA44_K];
        let mut ct0_reject = false;
        for i in 0..MLDSA44_K {
            let mut prod = Poly::pointwise_mul(&c_hat, &t0_hat[i]);
            prod.inv_ntt();
            if prod.inf_norm_mod_q() >= MLDSA44_GAMMA2 {
                ct0_reject = true;
                break;
            }
            ct0[i] = prod;
        }

        if ct0_reject {
            kappa = kappa.checked_add(MLDSA44_L as u16).ok_or(PqCryptoError::SigningFailure("kappa overflow"))?;
            continue;
        }

        // h = MakeHint(-ct0, w - cs2 + ct0)
        let mut h = [[0u8; MLDSA44_N]; MLDSA44_K];
        let mut hint_ones = 0usize;
        for i in 0..MLDSA44_K {
            let w_approx = w_minus_cs2[i].add_mod(&ct0[i]);
            for n in 0..MLDSA44_N {
                let neg_ct0 = sub_q(0, mod_q(ct0[i].coeffs[n] as i64));
                let bit = make_hint(neg_ct0, w_approx.coeffs[n]);
                h[i][n] = bit;
                hint_ones += bit as usize;
            }
        }

        if hint_ones > MLDSA44_OMEGA {
            kappa = kappa.checked_add(MLDSA44_L as u16).ok_or(PqCryptoError::SigningFailure("kappa overflow"))?;
            continue;
        }

        break Ok(pack_sig(&c_tilde, &z, &h));
    };

    rho_pp.zeroize();
    mu.zeroize();
    for p in &mut s1_hat {
        p.zeroize();
    }
    for p in &mut s2_hat {
        p.zeroize();
    }
    for p in &mut t0_hat {
        p.zeroize();
    }
    res
}

fn mldsa44_verify_internal(
    pk_bytes: &[u8; MLDSA44_PUBLIC_KEY_BYTES],
    ctx: &[u8],
    msg: &[u8],
    sig_bytes: &[u8; MLDSA44_SIGNATURE_BYTES],
) -> Result<(), PqCryptoError> {
    if ctx.len() > 255 {
        return Err(PqCryptoError::ContextTooLong(ctx.len()));
    }

    let (rho, t1) = unpack_pk(pk_bytes);
    let (c_tilde, mut z, h) = unpack_sig(sig_bytes)?;

    // Check ||z||_inf < gamma1 - beta
    for poly in &z {
        for &coeff in &poly.coeffs {
            if coeff.abs() >= MLDSA44_GAMMA1 - MLDSA44_BETA {
                return Err(PqCryptoError::MlDsaVerificationFailed("z infinity norm bound violated"));
            }
        }
    }

    // tr = H(pk, 64), mu = H(tr || 0x00 || len(ctx) || ctx || msg, 64)
    let mut tr = [0u8; 64];
    {
        let mut xof = ShakeXof::shake256();
        xof.absorb(pk_bytes);
        xof.squeeze(&mut tr);
    }
    let mut mu = [0u8; 64];
    {
        let mut xof = ShakeXof::shake256();
        xof.absorb(&tr);
        xof.absorb(&[0u8, ctx.len() as u8]);
        xof.absorb(ctx);
        xof.absorb(msg);
        xof.squeeze(&mut mu);
    }

    let a_hat = expand_a(&rho);
    let mut c_hat = sample_in_ball(&c_tilde);
    c_hat.ntt();

    for p in &mut z {
        p.to_standard_domain();
        p.ntt();
    }

    let mut t1_d_hat = [Poly::zero(); MLDSA44_K];
    for i in 0..MLDSA44_K {
        t1_d_hat[i] = t1[i].shift_left_d();
        t1_d_hat[i].ntt();
    }

    // w'_approx = InvNTT(A_hat * z_hat - c_hat * (t1 * 2^d)_hat)
    let mut w1_prime = [Poly::zero(); MLDSA44_K];
    for i in 0..MLDSA44_K {
        let mut az = Poly::zero();
        for j in 0..MLDSA44_L {
            let prod = Poly::pointwise_mul(&a_hat[i][j], &z[j]);
            az = az.add_mod(&prod);
        }
        let ct1 = Poly::pointwise_mul(&c_hat, &t1_d_hat[i]);
        let mut w_approx = az.sub_mod(&ct1);
        w_approx.inv_ntt();
        for n in 0..MLDSA44_N {
            w1_prime[i].coeffs[n] = use_hint(h[i][n], w_approx.coeffs[n]);
        }
    }

    let w1_packed = pack_w1(&w1_prime);
    let mut c_tilde_prime = [0u8; MLDSA44_C_TILDE_BYTES];
    {
        let mut xof = ShakeXof::shake256();
        xof.absorb(&mu);
        xof.absorb(&w1_packed);
        xof.squeeze(&mut c_tilde_prime);
    }

    if bool::from(c_tilde.ct_eq(&c_tilde_prime)) {
        Ok(())
    } else {
        Err(PqCryptoError::MlDsaVerificationFailed("challenge digest c_tilde mismatch"))
    }
}

// ==============================================================================
// 7. Serde Helpers & Public ML-DSA-44 Types
// ==============================================================================

fn serialize_bytes_vec<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    bytes.to_vec().serialize(serializer)
}

fn deserialize_exact_bytes<'de, const N: usize, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<u8>, D::Error> {
    let v = Vec::<u8>::deserialize(deserializer)?;
    if v.len() != N {
        return Err(serde::de::Error::custom(format!(
            "expected {} bytes, got {}",
            N,
            v.len()
        )));
    }
    Ok(v)
}

/// NIST FIPS 204 ML-DSA-44 public verifying key (1312 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct MlDsa44PublicKey {
    bytes: Vec<u8>,
}

impl fmt::Debug for MlDsa44PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa44PublicKey")
            .field("len", &self.bytes.len())
            .field("fingerprint_blake3", &self.fingerprint_blake3())
            .finish()
    }
}

impl Serialize for MlDsa44PublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_bytes_vec(&self.bytes, serializer)
    }
}

impl<'de> Deserialize<'de> for MlDsa44PublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = deserialize_exact_bytes::<'de, MLDSA44_PUBLIC_KEY_BYTES, D>(deserializer)?;
        Ok(Self { bytes })
    }
}

impl MlDsa44PublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqCryptoError> {
        if bytes.len() != MLDSA44_PUBLIC_KEY_BYTES {
            return Err(PqCryptoError::InvalidPublicKeyLength {
                expected: MLDSA44_PUBLIC_KEY_BYTES,
                got: bytes.len(),
            });
        }
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    pub fn fingerprint_blake3(&self) -> String {
        let mut h = Blake3Hasher::new();
        h.update(b"HAGIBIS_ML_DSA_44_PK_V1:");
        h.update(&self.bytes);
        h.finalize().to_hex().to_string()
    }

    pub fn verify(&self, msg: &[u8], signature: &MlDsa44Signature) -> Result<(), PqCryptoError> {
        self.verify_with_context(msg, b"", signature)
    }

    pub fn verify_with_context(
        &self,
        msg: &[u8],
        ctx: &[u8],
        signature: &MlDsa44Signature,
    ) -> Result<(), PqCryptoError> {
        let pk_arr: &[u8; MLDSA44_PUBLIC_KEY_BYTES] =
            self.bytes.as_slice().try_into().map_err(|_| PqCryptoError::InvalidPublicKeyLength {
                expected: MLDSA44_PUBLIC_KEY_BYTES,
                got: self.bytes.len(),
            })?;
        let sig_arr: &[u8; MLDSA44_SIGNATURE_BYTES] =
            signature.bytes.as_slice().try_into().map_err(|_| PqCryptoError::InvalidSignatureLength {
                expected: MLDSA44_SIGNATURE_BYTES,
                got: signature.bytes.len(),
            })?;
        mldsa44_verify_internal(pk_arr, ctx, msg, sig_arr)
    }
}

/// NIST FIPS 204 ML-DSA-44 signature (2420 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct MlDsa44Signature {
    bytes: Vec<u8>,
}

impl fmt::Debug for MlDsa44Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa44Signature")
            .field("len", &self.bytes.len())
            .field("c_tilde_hex", &hex::encode(&self.bytes[..8.min(self.bytes.len())]))
            .finish()
    }
}

impl Serialize for MlDsa44Signature {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_bytes_vec(&self.bytes, serializer)
    }
}

impl<'de> Deserialize<'de> for MlDsa44Signature {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = deserialize_exact_bytes::<'de, MLDSA44_SIGNATURE_BYTES, D>(deserializer)?;
        Ok(Self { bytes })
    }
}

impl MlDsa44Signature {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqCryptoError> {
        if bytes.len() != MLDSA44_SIGNATURE_BYTES {
            return Err(PqCryptoError::InvalidSignatureLength {
                expected: MLDSA44_SIGNATURE_BYTES,
                got: bytes.len(),
            });
        }
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }
}

/// NIST FIPS 204 ML-DSA-44 key pair (zeroizes secret key on drop).
#[derive(Clone)]
pub struct MlDsa44KeyPair {
    public_key: MlDsa44PublicKey,
    secret_key_bytes: Vec<u8>,
}

impl Drop for MlDsa44KeyPair {
    fn drop(&mut self) {
        self.secret_key_bytes.zeroize();
    }
}

impl fmt::Debug for MlDsa44KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa44KeyPair")
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

impl MlDsa44KeyPair {
    pub fn generate() -> Self {
        let mut xi = os_random_32();
        let kp = Self::from_seed(&xi);
        xi.zeroize();
        kp
    }

    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let (pk, mut sk) = mldsa44_keygen_internal(seed);
        let kp = Self {
            public_key: MlDsa44PublicKey { bytes: pk.to_vec() },
            secret_key_bytes: sk.to_vec(),
        };
        sk.zeroize();
        kp
    }

    pub fn from_keypair_bytes(pk_bytes: &[u8], sk_bytes: &[u8]) -> Result<Self, PqCryptoError> {
        let pk = MlDsa44PublicKey::from_bytes(pk_bytes)?;
        if sk_bytes.len() != MLDSA44_SECRET_KEY_BYTES {
            return Err(PqCryptoError::InvalidSecretKeyLength {
                expected: MLDSA44_SECRET_KEY_BYTES,
                got: sk_bytes.len(),
            });
        }
        let sk_arr: &[u8; MLDSA44_SECRET_KEY_BYTES] = sk_bytes.try_into().unwrap();
        let _ = unpack_sk(sk_arr)?;
        Ok(Self {
            public_key: pk,
            secret_key_bytes: sk_bytes.to_vec(),
        })
    }

    pub fn public_key(&self) -> &MlDsa44PublicKey {
        &self.public_key
    }

    pub fn secret_key_bytes(&self) -> &[u8] {
        &self.secret_key_bytes
    }

    pub fn sign(&self, msg: &[u8]) -> Result<MlDsa44Signature, PqCryptoError> {
        let mut rnd = os_random_32();
        let res = self.sign_with_context_and_rnd(msg, b"", &rnd);
        rnd.zeroize();
        res
    }

    pub fn sign_deterministic(&self, msg: &[u8]) -> Result<MlDsa44Signature, PqCryptoError> {
        self.sign_with_context_and_rnd(msg, b"", &[0u8; 32])
    }

    pub fn sign_with_context(&self, msg: &[u8], ctx: &[u8]) -> Result<MlDsa44Signature, PqCryptoError> {
        let mut rnd = os_random_32();
        let res = self.sign_with_context_and_rnd(msg, ctx, &rnd);
        rnd.zeroize();
        res
    }

    pub fn sign_with_context_and_rnd(
        &self,
        msg: &[u8],
        ctx: &[u8],
        rnd: &[u8; 32],
    ) -> Result<MlDsa44Signature, PqCryptoError> {
        let sk_arr: &[u8; MLDSA44_SECRET_KEY_BYTES] =
            self.secret_key_bytes.as_slice().try_into().map_err(|_| {
                PqCryptoError::InvalidSecretKeyLength {
                    expected: MLDSA44_SECRET_KEY_BYTES,
                    got: self.secret_key_bytes.len(),
                }
            })?;
        let sig_bytes = mldsa44_sign_internal(sk_arr, ctx, msg, rnd)?;
        Ok(MlDsa44Signature {
            bytes: sig_bytes.to_vec(),
        })
    }

    pub fn verify(&self, msg: &[u8], sig: &MlDsa44Signature) -> Result<(), PqCryptoError> {
        self.public_key.verify(msg, sig)
    }
}

// ==============================================================================
// 8. Hybrid Post-Quantum + Classical Signature (ML-DSA-44 + Ed25519)
// ==============================================================================

pub const DEFAULT_HYBRID_PQ_DOMAIN: &str = "HAGIBIS_AUTOPOIETIC_HYBRID_PQ_V1";

fn hybrid_domain_separated_digests(domain: &str, msg: &[u8]) -> ([u8; 64], [u8; 64]) {
    let domain_bytes = domain.as_bytes();
    let msg_len = (msg.len() as u64).to_le_bytes();

    // Ed25519 digest via BLAKE3 XOF (64 bytes)
    let mut ed_hasher = Blake3Hasher::new();
    ed_hasher.update(b"HAGIBIS_HYBRID_DOMAIN_ED25519_V1:");
    ed_hasher.update(&(domain_bytes.len() as u64).to_le_bytes());
    ed_hasher.update(domain_bytes);
    ed_hasher.update(&msg_len);
    ed_hasher.update(msg);
    let mut ed_digest = [0u8; 64];
    ed_hasher.finalize_xof().fill(&mut ed_digest);

    // ML-DSA-44 digest via SHAKE-256 (64 bytes)
    let mut pq_xof = ShakeXof::shake256();
    pq_xof.absorb(b"HAGIBIS_HYBRID_DOMAIN_MLDSA44_V1:");
    pq_xof.absorb(&(domain_bytes.len() as u64).to_le_bytes());
    pq_xof.absorb(domain_bytes);
    pq_xof.absorb(&msg_len);
    pq_xof.absorb(msg);
    let mut pq_digest = [0u8; 64];
    pq_xof.squeeze(&mut pq_digest);

    (ed_digest, pq_digest)
}

/// Hybrid verifying key binding NIST FIPS 204 ML-DSA-44 and Ed25519 public keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridPqVerifyingKey {
    pub ml_dsa_44: MlDsa44PublicKey,
    pub ed25519_pk: Vec<u8>,
}

impl HybridPqVerifyingKey {
    pub fn from_parts(ml_dsa_44: MlDsa44PublicKey, ed25519_pk: [u8; 32]) -> Self {
        Self {
            ml_dsa_44,
            ed25519_pk: ed25519_pk.to_vec(),
        }
    }

    pub fn fingerprint_blake3(&self) -> String {
        let mut h = Blake3Hasher::new();
        h.update(b"HAGIBIS_HYBRID_VK_V1:");
        h.update(self.ml_dsa_44.as_bytes());
        h.update(&self.ed25519_pk);
        h.finalize().to_hex().to_string()
    }

    pub fn verify(&self, msg: &[u8], signature: &HybridPqSignature) -> Result<(), PqCryptoError> {
        let ed_pk_arr: [u8; 32] =
            self.ed25519_pk.as_slice().try_into().map_err(|_| PqCryptoError::InvalidEd25519Length {
                expected: 32,
                got: self.ed25519_pk.len(),
            })?;
        let ed_vk = Ed25519VerifyingKey::from_bytes(&ed_pk_arr)
            .map_err(|e| PqCryptoError::Ed25519VerificationFailed(e.to_string()))?;
        let ed_sig_arr: [u8; 64] =
            signature.ed25519_sig.as_slice().try_into().map_err(|_| {
                PqCryptoError::InvalidEd25519Length {
                    expected: 64,
                    got: signature.ed25519_sig.len(),
                }
            })?;
        let ed_sig = Ed25519Signature::from_bytes(&ed_sig_arr);

        let (ed_digest, pq_digest) = hybrid_domain_separated_digests(&signature.domain, msg);

        ed_vk
            .verify_strict(&ed_digest, &ed_sig)
            .map_err(|e| PqCryptoError::Ed25519VerificationFailed(e.to_string()))?;

        let ctx = signature.domain.as_bytes();
        let ctx_slice = if ctx.len() <= 255 {
            ctx
        } else {
            &ctx[..255]
        };
        self.ml_dsa_44
            .verify_with_context(&pq_digest, ctx_slice, &signature.ml_dsa_44)?;

        Ok(())
    }
}

/// Hybrid signature carrying both ML-DSA-44 (2420 bytes) and Ed25519 (64 bytes) over domain-separated digests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridPqSignature {
    pub domain: String,
    pub ml_dsa_44: MlDsa44Signature,
    pub ed25519_sig: Vec<u8>,
}

/// Hybrid signing key pair combining ML-DSA-44 and Ed25519.
#[derive(Clone)]
pub struct HybridPqSigningKey {
    ml_dsa_44: MlDsa44KeyPair,
    ed25519_sk: Ed25519SigningKey,
}

impl fmt::Debug for HybridPqSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridPqSigningKey")
            .field("verifying_key", &self.verifying_key())
            .finish_non_exhaustive()
    }
}

impl HybridPqSigningKey {
    pub fn generate() -> Self {
        let mut ed_seed = os_random_32();
        let ed25519_sk = Ed25519SigningKey::from_bytes(&ed_seed);
        ed_seed.zeroize();
        let ml_dsa_44 = MlDsa44KeyPair::generate();
        Self {
            ml_dsa_44,
            ed25519_sk,
        }
    }

    pub fn from_ed25519_and_ml_dsa_seed(ed25519_sk: Ed25519SigningKey, ml_dsa_seed: &[u8; 32]) -> Self {
        Self {
            ml_dsa_44: MlDsa44KeyPair::from_seed(ml_dsa_seed),
            ed25519_sk,
        }
    }

    pub fn from_ed25519_signing_key(ed25519_sk: Ed25519SigningKey) -> Self {
        let mut h = Blake3Hasher::new();
        h.update(b"HAGIBIS_DERIVE_MLDSA44_SEED_FROM_ED25519_V1:");
        h.update(&ed25519_sk.to_bytes());
        let mut seed = *h.finalize().as_bytes();
        let kp = MlDsa44KeyPair::from_seed(&seed);
        seed.zeroize();
        Self {
            ml_dsa_44: kp,
            ed25519_sk,
        }
    }

    pub fn verifying_key(&self) -> HybridPqVerifyingKey {
        HybridPqVerifyingKey::from_parts(
            self.ml_dsa_44.public_key().clone(),
            self.ed25519_sk.verifying_key().to_bytes(),
        )
    }

    pub fn ml_dsa_keypair(&self) -> &MlDsa44KeyPair {
        &self.ml_dsa_44
    }

    pub fn ed25519_signing_key(&self) -> &Ed25519SigningKey {
        &self.ed25519_sk
    }

    pub fn sign(&self, msg: &[u8]) -> Result<HybridPqSignature, PqCryptoError> {
        self.sign_with_domain(DEFAULT_HYBRID_PQ_DOMAIN, msg)
    }

    pub fn sign_with_domain(&self, domain: &str, msg: &[u8]) -> Result<HybridPqSignature, PqCryptoError> {
        let (ed_digest, pq_digest) = hybrid_domain_separated_digests(domain, msg);
        let ed_sig = self.ed25519_sk.sign(&ed_digest);

        let ctx = domain.as_bytes();
        let ctx_slice = if ctx.len() <= 255 {
            ctx
        } else {
            &ctx[..255]
        };
        let ml_dsa_44 = self.ml_dsa_44.sign_with_context(&pq_digest, ctx_slice)?;

        Ok(HybridPqSignature {
            domain: domain.to_string(),
            ml_dsa_44,
            ed25519_sig: ed_sig.to_bytes().to_vec(),
        })
    }

    pub fn verify(&self, msg: &[u8], sig: &HybridPqSignature) -> Result<(), PqCryptoError> {
        self.verifying_key().verify(msg, sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fips202_shake_kats() {
        // NIST FIPS 202 official SHAKE-128 & SHAKE-256 KATs
        assert_eq!(
            hex::encode(shake128(b"", 32)),
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
        );
        assert_eq!(
            hex::encode(shake256(b"", 32)),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
        );
        assert_eq!(
            hex::encode(shake128(b"abc", 32)),
            "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"
        );
        assert_eq!(
            hex::encode(shake256(b"abc", 32)),
            "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
        );
    }

    #[test]
    fn test_ntt_roundtrip_and_negacyclic_mul() {
        let mut a = Poly::zero();
        let mut b = Poly::zero();
        for i in 0..MLDSA44_N {
            a.coeffs[i] = ((i as i32 * 137 + 19) % MLDSA44_Q).abs();
            b.coeffs[i] = ((i as i32 * 53 + 7) % MLDSA44_Q).abs();
        }

        // Schoolbook negacyclic multiplication mod (X^256 + 1, Q)
        let mut expected = Poly::zero();
        for i in 0..MLDSA44_N {
            for j in 0..MLDSA44_N {
                let prod = ((a.coeffs[i] as i64) * (b.coeffs[j] as i64)) % MLDSA44_Q_I64;
                if i + j < MLDSA44_N {
                    expected.coeffs[i + j] = mod_q(expected.coeffs[i + j] as i64 + prod);
                } else {
                    expected.coeffs[i + j - MLDSA44_N] =
                        mod_q(expected.coeffs[i + j - MLDSA44_N] as i64 - prod);
                }
            }
        }

        let mut a_ntt = a;
        a_ntt.ntt();
        let mut a_roundtrip = a_ntt;
        a_roundtrip.inv_ntt();
        assert_eq!(a_roundtrip, a);

        let mut b_ntt = b;
        b_ntt.ntt();
        let mut c_ntt = Poly::pointwise_mul(&a_ntt, &b_ntt);
        c_ntt.inv_ntt();
        assert_eq!(c_ntt, expected);
    }

    #[test]
    fn test_mldsa44_sign_verify_and_bit_tamper() {
        let seed = [0x42u8; 32];
        let kp = MlDsa44KeyPair::from_seed(&seed);
        assert_eq!(kp.public_key().as_bytes().len(), 1312);
        assert_eq!(kp.secret_key_bytes().len(), 2560);

        let msg = b"hagibis-autopoietic-quantum-provenance-test";
        let sig = kp.sign(msg).unwrap();
        assert_eq!(sig.as_bytes().len(), 2420);
        assert!(kp.public_key().verify(msg, &sig).is_ok());

        // Single-bit flip in message
        let mut bad_msg = msg.to_vec();
        bad_msg[10] ^= 0x01;
        assert!(kp.public_key().verify(&bad_msg, &sig).is_err());

        // Single-bit flip in signature
        let mut bad_sig_bytes = sig.to_bytes();
        bad_sig_bytes[100] ^= 0x80;
        let bad_sig = MlDsa44Signature::from_bytes(&bad_sig_bytes).unwrap();
        assert!(kp.public_key().verify(msg, &bad_sig).is_err());

        // Single-bit flip in public key
        let mut bad_pk_bytes = kp.public_key().to_bytes();
        bad_pk_bytes[50] ^= 0x04;
        let bad_pk = MlDsa44PublicKey::from_bytes(&bad_pk_bytes).unwrap();
        assert!(bad_pk.verify(msg, &sig).is_err());
    }

    #[test]
    fn test_hybrid_pq_sign_verify_and_tamper() {
        let sk = HybridPqSigningKey::generate();
        let vk = sk.verifying_key();
        let msg = b"hybrid-ml-dsa-44-ed25519-payload";
        let sig = sk.sign(msg).unwrap();
        assert!(vk.verify(msg, &sig).is_ok());

        let mut bad_ed = sig.clone();
        bad_ed.ed25519_sig[0] ^= 0x01;
        assert!(vk.verify(msg, &bad_ed).is_err());

        let mut bad_pq_bytes = sig.ml_dsa_44.to_bytes();
        bad_pq_bytes[0] ^= 0x01;
        let mut bad_pq = sig.clone();
        bad_pq.ml_dsa_44 = MlDsa44Signature::from_bytes(&bad_pq_bytes).unwrap();
        assert!(vk.verify(msg, &bad_pq).is_err());
    }
}
