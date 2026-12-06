//! # Federated Learning Privacy & Secure Multi-Party Computation (`federated_privacy`)
//!
//! Production cryptographic privacy layer for the Hagibis distributed mesh:
//! - **Differential Privacy Engine**:
//!   - Strict L2/L1 sensitivity bounding (`l2_clip_vector`, `l1_clip_vector`).
//!   - Calibrated Gaussian mechanism (`sigma = sensitivity * sqrt(2 * ln(1.25 / delta)) / epsilon`)
//!     and Laplace mechanism (`b = l1_sensitivity / epsilon`) backed directly by OS CSPRNG
//!     (`/dev/urandom`) Box-Muller and inverse-CDF sampling.
//!   - Rényi Differential Privacy (RDP) Moments Accountant (`RdpPrivacyAccountant`) over
//!     discrete orders `alpha in 2..=128` with subsampling-safe SGM amplification, optimal
//!     `(epsilon, delta)` conversion, and transactional budget enforcement
//!     (`Err(PrivacyBudgetExhausted)`).
//! - **Secure Multi-Party Computation (SMPC) Engine**:
//!   - Overflow-free constant-width modular arithmetic over Mersenne prime `GF(2^61 - 1)`
//!     (`u128` products with Mersenne fold reduction).
//!   - Signed fixed-point tensor encoding/decoding (`FIXED_POINT_SCALE = 1_000_000.0`).
//!   - `t`-of-`n` Shamir Secret Sharing over `GF(2^61 - 1)` for field scalars and 32-byte
//!     CSPRNG seeds via random degree-`(t - 1)` polynomials and Lagrange interpolation at `x = 0`.
//!   - Bonawitz-style Pairwise + Self Masking SMPC (`SmpcParticipantState`, `SmpcRoundCoordinator`)
//!     with SHA-256 counter-mode PRG expansion, Ed25519 (`NodeIdentity`) authentication on every
//!     seed share, masked submission, and unmask release, non-equivocation enforcement, and
//!     dropout-resilient aggregation down to threshold `t`.
//! - **Mesh Integration**:
//!   - `privatize_telemetry_and_weights_for_mesh` bridging `GrpcRaftVectorNode`,
//!     `proto::AstVectorPayload`, and `NodeTelemetryState` into DP-protected signed bundles
//!     ready for SMPC aggregation or Raft vector consensus.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::Read;
use std::time::{SystemTime, UNIX_EPOCH};

use libp2p::identity::PublicKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::agent_reach::NodeTelemetryState;
use crate::error::{MeshError, Result};
use crate::grpc_raft_vector_stream::{proto, GrpcNodeStatus, GrpcRaftVectorNode};
use crate::lancedb_raft_swarm::AstOptimizationProposal;
use crate::secure_transport::NodeIdentity;

/// 9th Mersenne prime `2^61 - 1 = 2305843009213693951`.
pub const MERSENNE_P: u64 = (1u64 << 61) - 1;

/// Half-range `(P - 1) / 2 = 2^60 - 1` separating non-negative and negative signed elements.
pub const GF_HALF_P: u64 = (MERSENNE_P - 1) / 2;

/// Fixed-point scaling factor (`10^6`) mapping signed floats into `GF(2^61 - 1)`.
pub const FIXED_POINT_SCALE: f64 = 1_000_000.0;

/// Minimum discrete Rényi divergence order `alpha`.
pub const MIN_RDP_ORDER: u32 = 2;

/// Maximum discrete Rényi divergence order `alpha`.
pub const MAX_RDP_ORDER: u32 = 128;

/// Binary wire magic header ("HGBP" = Hagibis Privacy Frame) for Rust/Python interoperability.
pub const HGB_PRIVACY_BINARY_MAGIC: [u8; 4] = *b"HGBP";

/// Binary wire schema version.
pub const HGB_PRIVACY_BINARY_VERSION: u8 = 1;

const DOMAIN_MASKED_SUBMISSION: &[u8] = b"HGB_SMPC_SUB_V1:";
const DOMAIN_PAIRWISE_OFFER: &[u8] = b"HGB_SMPC_PAIR_OFFER_V1:";
const DOMAIN_SEED_SHARE: &[u8] = b"HGB_SMPC_SEED_SHARE_V1:";
const DOMAIN_UNMASK_RELEASE: &[u8] = b"HGB_SMPC_UNMASK_V1:";
const DOMAIN_TELEMETRY_BUNDLE: &[u8] = b"HGB_DP_TELEMETRY_V1:";
const PRG_PREFIX: &[u8] = b"HGB_SMPC_PRG_V1|";

#[inline]
fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

// ============================================================================
// Error Types
// ============================================================================

/// Error type for differential privacy, RDP accounting, and SMPC operations.
#[derive(Error, Debug, Clone, PartialEq)]
pub enum FederatedPrivacyError {
    #[error(
        "Differential privacy budget exhausted: projected epsilon {projected_epsilon:.6} exceeds ceiling {max_epsilon:.6} at delta={delta:.3e}"
    )]
    PrivacyBudgetExhausted {
        projected_epsilon: f64,
        max_epsilon: f64,
        delta: f64,
    },

    #[error("Invalid privacy or cryptographic parameter: {0}")]
    InvalidParameter(String),

    #[error("OS CSPRNG (/dev/urandom) entropy failure: {0}")]
    EntropyFailure(String),

    #[error("Division by zero in GF(2^61 - 1)")]
    DivisionByZero,

    #[error("Fixed-point value overflows GF(2^61 - 1) representable range: {0}")]
    FixedPointOverflow(String),

    #[error("Insufficient Shamir shares: required {required}, provided {provided}")]
    InsufficientShares { required: usize, provided: usize },

    #[error("Invalid or corrupted Shamir share: {0}")]
    InvalidShare(String),

    #[error("Ed25519 signature verification failed: {0}")]
    SignatureVerificationFailed(String),

    #[error("SMPC protocol violation: {0}")]
    ProtocolViolation(String),

    #[error("SMPC equivocation detected for peer {peer_id}: {detail}")]
    EquivocationDetected { peer_id: String, detail: String },

    #[error("Serialization or framing error: {0}")]
    Serialization(String),
}

pub use FederatedPrivacyError::PrivacyBudgetExhausted;

/// Result alias for federated privacy and SMPC operations.
pub type PrivacyResult<T> = std::result::Result<T, FederatedPrivacyError>;

impl From<FederatedPrivacyError> for MeshError {
    fn from(err: FederatedPrivacyError) -> Self {
        match &err {
            FederatedPrivacyError::SignatureVerificationFailed(msg) => {
                MeshError::SignatureVerificationFailed(msg.clone())
            }
            FederatedPrivacyError::EntropyFailure(msg) => {
                MeshError::CryptographicFailure(msg.clone())
            }
            FederatedPrivacyError::Serialization(msg) => MeshError::Serialization(msg.clone()),
            _ => MeshError::InvalidState(err.to_string()),
        }
    }
}

// ============================================================================
// OS CSPRNG Helpers (/dev/urandom)
// ============================================================================

/// Reads cryptographically secure random bytes directly from OS `/dev/urandom`.
pub fn csprng_fill_bytes(buf: &mut [u8]) -> PrivacyResult<()> {
    if buf.is_empty() {
        return Ok(());
    }
    let mut f = File::open("/dev/urandom")
        .map_err(|e| FederatedPrivacyError::EntropyFailure(format!("open /dev/urandom: {e}")))?;
    f.read_exact(buf)
        .map_err(|e| FederatedPrivacyError::EntropyFailure(format!("read /dev/urandom: {e}")))?;
    Ok(())
}

/// Samples a fresh 32-byte cryptographically random seed from `/dev/urandom`.
pub fn csprng_seed32() -> PrivacyResult<[u8; 32]> {
    let mut seed = [0u8; 32];
    csprng_fill_bytes(&mut seed)?;
    Ok(seed)
}

fn csprng_u64_vec(count: usize) -> PrivacyResult<Vec<u64>> {
    if count == 0 {
        return Ok(Vec::new());
    }
    let mut buf = vec![0u8; count * 8];
    csprng_fill_bytes(&mut buf)?;
    let mut out = Vec::with_capacity(count);
    for chunk in buf.chunks_exact(8) {
        out.push(u64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]));
    }
    Ok(out)
}

/// Rejection-samples `count` uniform field elements in `[0, MERSENNE_P)` from `/dev/urandom`.
fn csprng_gf_vec(count: usize) -> PrivacyResult<Vec<u64>> {
    let mut out = Vec::with_capacity(count);
    if count == 0 {
        return Ok(out);
    }
    let raw = csprng_u64_vec(count)?;
    for word in raw {
        let candidate = word & MERSENNE_P;
        if candidate < MERSENNE_P {
            out.push(candidate);
        } else {
            loop {
                let extra = csprng_u64_vec(1)?[0] & MERSENNE_P;
                if extra < MERSENNE_P {
                    out.push(extra);
                    break;
                }
            }
        }
    }
    Ok(out)
}

// ============================================================================
// Differential Privacy Engine (Clipping, Gaussian, Laplace, RDP Accountant)
// ============================================================================

/// Computes the Euclidean L2 norm `||v||_2` using max-magnitude scaling to prevent overflow.
pub fn l2_norm(v: &[f64]) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    let mut max_abs = 0.0_f64;
    for &x in v {
        if !x.is_finite() {
            return f64::NAN;
        }
        let a = x.abs();
        if a > max_abs {
            max_abs = a;
        }
    }
    if max_abs == 0.0 {
        return 0.0;
    }
    let scaled_sq: f64 = v
        .iter()
        .map(|&x| {
            let r = x / max_abs;
            r * r
        })
        .sum();
    max_abs * scaled_sq.sqrt()
}

/// Computes the Manhattan L1 norm `||v||_1`.
pub fn l1_norm(v: &[f64]) -> f64 {
    let mut sum = 0.0_f64;
    for &x in v {
        if !x.is_finite() {
            return f64::NAN;
        }
        sum += x.abs();
    }
    sum
}

/// Strictly bounds a vector's L2 sensitivity to `max_l2_norm` (`||clipped||_2 <= max_l2_norm`).
///
/// If `max_l2_norm <= 0.0`, non-finite, or any input coordinate is non-finite, fails closed
/// by returning an all-zero vector of matching length.
pub fn l2_clip_vector(v: &[f64], max_l2_norm: f64) -> Vec<f64> {
    if !max_l2_norm.is_finite() || max_l2_norm <= 0.0 || v.iter().any(|x| !x.is_finite()) {
        return vec![0.0; v.len()];
    }
    let norm = l2_norm(v);
    if norm <= max_l2_norm {
        return v.to_vec();
    }
    let scale = max_l2_norm / norm;
    let mut clipped: Vec<f64> = v.iter().map(|&x| x * scale).collect();
    // Guard against IEEE-754 rounding pushing norm 1 ULP past max_l2_norm.
    for _ in 0..4 {
        let recomputed = l2_norm(&clipped);
        if recomputed <= max_l2_norm {
            break;
        }
        let tighten = 1.0 - 4.0 * f64::EPSILON;
        for c in &mut clipped {
            *c *= tighten;
        }
    }
    clipped
}

/// Checked variant of `l2_clip_vector` returning an error on invalid bounds or non-finite inputs.
pub fn try_l2_clip_vector(v: &[f64], max_l2_norm: f64) -> PrivacyResult<Vec<f64>> {
    if !max_l2_norm.is_finite() || max_l2_norm <= 0.0 {
        return Err(FederatedPrivacyError::InvalidParameter(format!(
            "max_l2_norm must be finite and > 0, got {max_l2_norm}"
        )));
    }
    if v.iter().any(|x| !x.is_finite()) {
        return Err(FederatedPrivacyError::InvalidParameter(
            "Input vector contains NaN or Inf".to_string(),
        ));
    }
    Ok(l2_clip_vector(v, max_l2_norm))
}

/// Strictly bounds a vector's L1 sensitivity to `max_l1_norm` (`||clipped||_1 <= max_l1_norm`).
pub fn l1_clip_vector(v: &[f64], max_l1_norm: f64) -> Vec<f64> {
    if !max_l1_norm.is_finite() || max_l1_norm <= 0.0 || v.iter().any(|x| !x.is_finite()) {
        return vec![0.0; v.len()];
    }
    let norm = l1_norm(v);
    if norm <= max_l1_norm {
        return v.to_vec();
    }
    let scale = max_l1_norm / norm;
    let mut clipped: Vec<f64> = v.iter().map(|&x| x * scale).collect();
    for _ in 0..4 {
        let recomputed = l1_norm(&clipped);
        if recomputed <= max_l1_norm {
            break;
        }
        let tighten = 1.0 - 4.0 * f64::EPSILON;
        for c in &mut clipped {
            *c *= tighten;
        }
    }
    clipped
}

/// Calibrates Gaussian noise standard deviation:
/// `sigma = sensitivity * sqrt(2.0 * ln(1.25 / delta)) / epsilon`.
pub fn calibrate_gaussian_sigma(
    sensitivity: f64,
    epsilon: f64,
    delta: f64,
) -> PrivacyResult<f64> {
    if !sensitivity.is_finite() || sensitivity < 0.0 {
        return Err(FederatedPrivacyError::InvalidParameter(format!(
            "sensitivity must be finite and >= 0, got {sensitivity}"
        )));
    }
    if !epsilon.is_finite() || epsilon <= 0.0 {
        return Err(FederatedPrivacyError::InvalidParameter(format!(
            "epsilon must be finite and > 0, got {epsilon}"
        )));
    }
    if !delta.is_finite() || delta <= 0.0 || delta >= 1.0 {
        return Err(FederatedPrivacyError::InvalidParameter(format!(
            "delta must be in (0, 1), got {delta}"
        )));
    }
    Ok(sensitivity * (2.0 * (1.25_f64 / delta).ln()).sqrt() / epsilon)
}

/// Calibrates Laplace noise scale `b = l1_sensitivity / epsilon`.
pub fn calibrate_laplace_scale(l1_sensitivity: f64, epsilon: f64) -> PrivacyResult<f64> {
    if !l1_sensitivity.is_finite() || l1_sensitivity < 0.0 {
        return Err(FederatedPrivacyError::InvalidParameter(format!(
            "l1_sensitivity must be finite and >= 0, got {l1_sensitivity}"
        )));
    }
    if !epsilon.is_finite() || epsilon <= 0.0 {
        return Err(FederatedPrivacyError::InvalidParameter(format!(
            "epsilon must be finite and > 0, got {epsilon}"
        )));
    }
    Ok(l1_sensitivity / epsilon)
}

/// Samples a `dim`-dimensional i.i.d. `N(0, sigma^2)` vector via OS `/dev/urandom` Box-Muller.
pub fn sample_gaussian_noise_vec(dim: usize, sigma: f64) -> PrivacyResult<Vec<f64>> {
    if !sigma.is_finite() || sigma < 0.0 {
        return Err(FederatedPrivacyError::InvalidParameter(format!(
            "sigma must be finite and >= 0, got {sigma}"
        )));
    }
    if dim == 0 {
        return Ok(Vec::new());
    }
    if sigma == 0.0 {
        return Ok(vec![0.0; dim]);
    }
    let pair_count = dim.div_ceil(2);
    let words = csprng_u64_vec(pair_count * 2)?;
    let mut noise = Vec::with_capacity(dim);
    let denom = (1u64 << 53) as f64;
    for pair in words.chunks_exact(2) {
        let u1 = (((pair[0] >> 11) as f64) + 0.5) / denom;
        let u2 = (((pair[1] >> 11) as f64) + 0.5) / denom;
        let r = (-2.0 * u1.ln()).sqrt();
        let theta = 2.0 * std::f64::consts::PI * u2;
        noise.push(sigma * r * theta.cos());
        if noise.len() < dim {
            noise.push(sigma * r * theta.sin());
        }
    }
    Ok(noise)
}

/// Samples a `dim`-dimensional i.i.d. `Laplace(0, scale_b)` vector via inverse-CDF over `/dev/urandom`.
pub fn sample_laplace_noise_vec(dim: usize, scale_b: f64) -> PrivacyResult<Vec<f64>> {
    if !scale_b.is_finite() || scale_b < 0.0 {
        return Err(FederatedPrivacyError::InvalidParameter(format!(
            "scale_b must be finite and >= 0, got {scale_b}"
        )));
    }
    if dim == 0 {
        return Ok(Vec::new());
    }
    if scale_b == 0.0 {
        return Ok(vec![0.0; dim]);
    }
    let words = csprng_u64_vec(dim)?;
    let mut noise = Vec::with_capacity(dim);
    let denom = (1u64 << 53) as f64;
    for w in words {
        let u = (((w >> 11) as f64) + 0.5) / denom - 0.5;
        let sign = if u < 0.0 { -1.0 } else { 1.0 };
        let arg = (1.0 - 2.0 * u.abs()).max(f64::MIN_POSITIVE);
        noise.push(-scale_b * sign * arg.ln());
    }
    Ok(noise)
}

/// Perturbs a vector with independent `N(0, sigma^2)` Gaussian noise.
pub fn add_gaussian_noise(v: &[f64], sigma: f64) -> PrivacyResult<Vec<f64>> {
    if v.iter().any(|x| !x.is_finite()) {
        return Err(FederatedPrivacyError::InvalidParameter(
            "Input vector contains NaN or Inf".to_string(),
        ));
    }
    let noise = sample_gaussian_noise_vec(v.len(), sigma)?;
    Ok(v.iter().zip(noise.iter()).map(|(&a, &b)| a + b).collect())
}

/// Perturbs a vector with independent `Laplace(0, scale_b)` noise.
pub fn add_laplace_noise(v: &[f64], scale_b: f64) -> PrivacyResult<Vec<f64>> {
    if v.iter().any(|x| !x.is_finite()) {
        return Err(FederatedPrivacyError::InvalidParameter(
            "Input vector contains NaN or Inf".to_string(),
        ));
    }
    let noise = sample_laplace_noise_vec(v.len(), scale_b)?;
    Ok(v.iter().zip(noise.iter()).map(|(&a, &b)| a + b).collect())
}

/// Calibrated Gaussian Differential Privacy mechanism with strict L2 clipping.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GaussianMechanism {
    pub max_l2_norm: f64,
    pub epsilon: f64,
    pub delta: f64,
    pub sigma: f64,
}

impl GaussianMechanism {
    /// Constructs a calibrated `(epsilon, delta)`-DP Gaussian mechanism for L2 sensitivity `max_l2_norm`.
    pub fn new(max_l2_norm: f64, epsilon: f64, delta: f64) -> PrivacyResult<Self> {
        if !max_l2_norm.is_finite() || max_l2_norm <= 0.0 {
            return Err(FederatedPrivacyError::InvalidParameter(format!(
                "max_l2_norm must be > 0, got {max_l2_norm}"
            )));
        }
        let sigma = calibrate_gaussian_sigma(max_l2_norm, epsilon, delta)?;
        Ok(Self {
            max_l2_norm,
            epsilon,
            delta,
            sigma,
        })
    }

    /// Constructs a Gaussian mechanism directly from a chosen `sigma` and `max_l2_norm`.
    pub fn from_sigma(max_l2_norm: f64, sigma: f64, delta: f64) -> PrivacyResult<Self> {
        if !max_l2_norm.is_finite() || max_l2_norm <= 0.0 {
            return Err(FederatedPrivacyError::InvalidParameter(format!(
                "max_l2_norm must be > 0, got {max_l2_norm}"
            )));
        }
        if !sigma.is_finite() || sigma <= 0.0 {
            return Err(FederatedPrivacyError::InvalidParameter(format!(
                "sigma must be > 0, got {sigma}"
            )));
        }
        if !delta.is_finite() || delta <= 0.0 || delta >= 1.0 {
            return Err(FederatedPrivacyError::InvalidParameter(format!(
                "delta must be in (0, 1), got {delta}"
            )));
        }
        let epsilon = max_l2_norm * (2.0 * (1.25_f64 / delta).ln()).sqrt() / sigma;
        Ok(Self {
            max_l2_norm,
            epsilon,
            delta,
            sigma,
        })
    }

    /// L2-clips `v` to `self.max_l2_norm` and adds `N(0, self.sigma^2)` noise.
    pub fn perturb_vector(&self, v: &[f64]) -> PrivacyResult<Vec<f64>> {
        let clipped = try_l2_clip_vector(v, self.max_l2_norm)?;
        add_gaussian_noise(&clipped, self.sigma)
    }

    /// Charges the RDP accountant atomically, then clips and perturbs `v`.
    pub fn perturb_and_account(
        &self,
        v: &[f64],
        accountant: &mut RdpPrivacyAccountant,
        sampling_rate_q: f64,
    ) -> PrivacyResult<(Vec<f64>, f64)> {
        let eps_after =
            accountant.record_gaussian_step(self.max_l2_norm, self.sigma, sampling_rate_q)?;
        let noisy = self.perturb_vector(v)?;
        Ok((noisy, eps_after))
    }
}

/// Calibrated Laplace Differential Privacy mechanism with strict L1 clipping.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LaplaceMechanism {
    pub max_l1_norm: f64,
    pub epsilon: f64,
    pub scale_b: f64,
}

impl LaplaceMechanism {
    /// Constructs a calibrated `epsilon`-DP Laplace mechanism for L1 sensitivity `max_l1_norm`.
    pub fn new(max_l1_norm: f64, epsilon: f64) -> PrivacyResult<Self> {
        if !max_l1_norm.is_finite() || max_l1_norm <= 0.0 {
            return Err(FederatedPrivacyError::InvalidParameter(format!(
                "max_l1_norm must be > 0, got {max_l1_norm}"
            )));
        }
        let scale_b = calibrate_laplace_scale(max_l1_norm, epsilon)?;
        Ok(Self {
            max_l1_norm,
            epsilon,
            scale_b,
        })
    }

    /// L1-clips `v` to `self.max_l1_norm` and adds `Laplace(0, self.scale_b)` noise.
    pub fn perturb_vector(&self, v: &[f64]) -> PrivacyResult<Vec<f64>> {
        if v.iter().any(|x| !x.is_finite()) {
            return Err(FederatedPrivacyError::InvalidParameter(
                "Input vector contains NaN or Inf".to_string(),
            ));
        }
        let clipped = l1_clip_vector(v, self.max_l1_norm);
        add_laplace_noise(&clipped, self.scale_b)
    }

    /// Charges the RDP accountant atomically, then L1-clips and perturbs `v`.
    pub fn perturb_and_account(
        &self,
        v: &[f64],
        accountant: &mut RdpPrivacyAccountant,
    ) -> PrivacyResult<(Vec<f64>, f64)> {
        let eps_after = accountant.record_laplace_step(self.max_l1_norm, self.scale_b)?;
        let noisy = self.perturb_vector(v)?;
        Ok((noisy, eps_after))
    }
}

// ============================================================================
// Rényi Differential Privacy (RDP) Moments Accountant
// ============================================================================

/// Computes exact continuous-Gaussian RDP at order `alpha >= 2` with subsampling-safe amplification.
///
/// - When `sampling_rate_q == 1.0`, evaluates `alpha * sensitivity^2 / (2.0 * sigma^2)`.
/// - When `0.0 < sampling_rate_q < 1.0`, evaluates the exact Mironov-Talwar-Zhang (2019)
///   Poisson-subsampled Gaussian mechanism (SGM) bound over binomial moments `k = 0..=alpha`
///   using `log1p`/`expm1` for small exponents and `logsumexp` for large exponents, never
///   underestimating privacy loss even at small noise multipliers.
pub fn gaussian_rdp_order(
    alpha: u32,
    sensitivity: f64,
    sigma: f64,
    sampling_rate_q: f64,
) -> PrivacyResult<f64> {
    if alpha < 2 {
        return Err(FederatedPrivacyError::InvalidParameter(format!(
            "RDP order alpha must be >= 2, got {alpha}"
        )));
    }
    if !sensitivity.is_finite() || sensitivity < 0.0 {
        return Err(FederatedPrivacyError::InvalidParameter(format!(
            "sensitivity must be finite and >= 0, got {sensitivity}"
        )));
    }
    if !sigma.is_finite() || sigma <= 0.0 {
        return Err(FederatedPrivacyError::InvalidParameter(format!(
            "sigma must be finite and > 0, got {sigma}"
        )));
    }
    if !sampling_rate_q.is_finite() || !(0.0..=1.0).contains(&sampling_rate_q) {
        return Err(FederatedPrivacyError::InvalidParameter(format!(
            "sampling_rate_q must be in [0, 1], got {sampling_rate_q}"
        )));
    }
    if sampling_rate_q == 0.0 || sensitivity == 0.0 {
        return Ok(0.0);
    }

    let a_f = alpha as f64;
    let z = sigma / sensitivity;
    let full_eps = a_f / (2.0 * z * z);
    if (sampling_rate_q - 1.0).abs() <= 1e-15 {
        return Ok(full_eps);
    }

    let log_q = sampling_rate_q.ln();
    let log_1mq = (1.0 - sampling_rate_q).ln();
    let denom_2z2 = 2.0 * z * z;
    let max_exp_arg = (a_f * (a_f - 1.0)) / denom_2z2;

    if max_exp_arg <= 20.0 {
        let mut delta_sum = 0.0_f64;
        let mut log_binom = 0.0_f64;
        for k in 1..=alpha {
            let kf = k as f64;
            log_binom += (a_f - kf + 1.0).ln() - kf.ln();
            if k >= 2 {
                let log_prob = log_binom + (a_f - kf) * log_1mq + kf * log_q;
                let exp_arg = (kf * (kf - 1.0)) / denom_2z2;
                delta_sum += log_prob.exp() * exp_arg.exp_m1();
            }
        }
        let sgm = delta_sum.ln_1p() / (a_f - 1.0);
        return Ok(sgm.clamp(0.0, full_eps));
    }

    let mut terms = Vec::with_capacity((alpha + 1) as usize);
    let mut log_binom = 0.0_f64;
    terms.push(a_f * log_1mq);
    for k in 1..=alpha {
        let kf = k as f64;
        log_binom += (a_f - kf + 1.0).ln() - kf.ln();
        let exp_arg = (kf * (kf - 1.0)) / denom_2z2;
        let t = log_binom + (a_f - kf) * log_1mq + kf * log_q + exp_arg;
        terms.push(t);
    }
    let max_t = terms.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let sum_exp: f64 = terms.iter().map(|&t| (t - max_t).exp()).sum();
    let log_sum = max_t + sum_exp.ln();
    let sgm = (log_sum / (a_f - 1.0)).max(0.0);
    Ok(sgm.min(full_eps))
}

/// Computes exact Laplace RDP at order `alpha >= 2` (`Mironov 2017, Proposition 5`).
pub fn laplace_rdp_order(alpha: u32, l1_sensitivity: f64, scale_b: f64) -> PrivacyResult<f64> {
    if alpha < 2 {
        return Err(FederatedPrivacyError::InvalidParameter(format!(
            "RDP order alpha must be >= 2, got {alpha}"
        )));
    }
    if !l1_sensitivity.is_finite() || l1_sensitivity < 0.0 {
        return Err(FederatedPrivacyError::InvalidParameter(format!(
            "l1_sensitivity must be finite and >= 0, got {l1_sensitivity}"
        )));
    }
    if !scale_b.is_finite() || scale_b <= 0.0 {
        return Err(FederatedPrivacyError::InvalidParameter(format!(
            "scale_b must be finite and > 0, got {scale_b}"
        )));
    }
    if l1_sensitivity == 0.0 {
        return Ok(0.0);
    }
    let eps_pure = l1_sensitivity / scale_b;
    let af = alpha as f64;
    let denom = 2.0 * af - 1.0;
    let t1 = (af / denom).ln() + (af - 1.0) * eps_pure;
    let t2 = ((af - 1.0) / denom).ln() - af * eps_pure;
    let max_t = t1.max(t2);
    let log_sum = max_t + ((t1 - max_t).exp() + (t2 - max_t).exp()).ln();
    let rdp = (log_sum / (af - 1.0)).clamp(0.0, eps_pure);
    Ok(rdp)
}

/// Converts accumulated RDP guarantees across `orders` into `(epsilon, target_delta)` via
/// `epsilon(delta) = min_alpha { rdp_totals[alpha] + ln(1.0 / delta) / (alpha - 1.0) }`.
pub fn convert_rdp_to_dp(
    orders: &[u32],
    rdp_totals: &[f64],
    target_delta: f64,
) -> PrivacyResult<(u32, f64)> {
    if orders.is_empty() || orders.len() != rdp_totals.len() {
        return Err(FederatedPrivacyError::InvalidParameter(
            "orders and rdp_totals must be non-empty and equal length".to_string(),
        ));
    }
    if !target_delta.is_finite() || target_delta <= 0.0 || target_delta >= 1.0 {
        return Err(FederatedPrivacyError::InvalidParameter(format!(
            "target_delta must be in (0, 1), got {target_delta}"
        )));
    }
    let log_inv_delta = (1.0_f64 / target_delta).ln();
    let mut best_alpha = orders[0];
    let mut best_eps = f64::INFINITY;
    for (&alpha, &rdp) in orders.iter().zip(rdp_totals.iter()) {
        if alpha < 2 || !rdp.is_finite() || rdp < 0.0 {
            return Err(FederatedPrivacyError::InvalidParameter(format!(
                "Invalid RDP state at alpha={alpha}: rdp={rdp}"
            )));
        }
        let candidate = rdp + log_inv_delta / ((alpha - 1) as f64);
        if candidate < best_eps {
            best_eps = candidate;
            best_alpha = alpha;
        }
    }
    Ok((best_alpha, best_eps.max(0.0)))
}

/// Rényi Differential Privacy (RDP) Moments Accountant enforcing a hard `(max_epsilon, target_delta)` ceiling.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RdpPrivacyAccountant {
    orders: Vec<u32>,
    rdp_totals: Vec<f64>,
    max_epsilon: f64,
    target_delta: f64,
    rounds_recorded: u64,
}

impl RdpPrivacyAccountant {
    /// Creates an RDP accountant tracking discrete orders `alpha in 2..=128`.
    pub fn new(max_epsilon: f64, target_delta: f64) -> PrivacyResult<Self> {
        if !max_epsilon.is_finite() || max_epsilon <= 0.0 {
            return Err(FederatedPrivacyError::InvalidParameter(format!(
                "max_epsilon must be finite and > 0, got {max_epsilon}"
            )));
        }
        if !target_delta.is_finite() || target_delta <= 0.0 || target_delta >= 1.0 {
            return Err(FederatedPrivacyError::InvalidParameter(format!(
                "target_delta must be in (0, 1), got {target_delta}"
            )));
        }
        let orders: Vec<u32> = (MIN_RDP_ORDER..=MAX_RDP_ORDER).collect();
        let rdp_totals = vec![0.0; orders.len()];
        Ok(Self {
            orders,
            rdp_totals,
            max_epsilon,
            target_delta,
            rounds_recorded: 0,
        })
    }

    pub fn orders(&self) -> &[u32] {
        &self.orders
    }

    pub fn rdp_totals(&self) -> &[f64] {
        &self.rdp_totals
    }

    pub fn max_epsilon(&self) -> f64 {
        self.max_epsilon
    }

    pub fn target_delta(&self) -> f64 {
        self.target_delta
    }

    pub fn rounds_recorded(&self) -> u64 {
        self.rounds_recorded
    }

    /// Returns `(best_alpha, current_epsilon)` at `self.target_delta`.
    pub fn current_dp_guarantee(&self) -> PrivacyResult<(u32, f64)> {
        if self.rounds_recorded == 0 || self.rdp_totals.iter().all(|&v| v == 0.0) {
            return Ok((MAX_RDP_ORDER, 0.0));
        }
        convert_rdp_to_dp(&self.orders, &self.rdp_totals, self.target_delta)
    }

    /// Returns current converted `epsilon` at `self.target_delta`.
    pub fn current_epsilon(&self) -> f64 {
        self.current_dp_guarantee()
            .map(|(_, eps)| eps)
            .unwrap_or(f64::INFINITY)
    }

    /// Returns remaining `(epsilon_headroom, target_delta)`.
    pub fn remaining_budget(&self) -> (f64, f64) {
        let spent = self.current_epsilon();
        ((self.max_epsilon - spent).max(0.0), self.target_delta)
    }

    /// Atomically checks and composes one Gaussian mechanism step across `alpha in 2..=128`.
    ///
    /// Returns `Err(PrivacyBudgetExhausted)` without mutating state if the step would push
    /// `epsilon(target_delta) > max_epsilon`.
    pub fn record_gaussian_step(
        &mut self,
        sensitivity: f64,
        sigma: f64,
        sampling_rate_q: f64,
    ) -> PrivacyResult<f64> {
        let mut projected = Vec::with_capacity(self.orders.len());
        for (&alpha, &cur) in self.orders.iter().zip(self.rdp_totals.iter()) {
            let step = gaussian_rdp_order(alpha, sensitivity, sigma, sampling_rate_q)?;
            projected.push(cur + step);
        }
        let projected_eps = if projected.iter().all(|&v| v == 0.0) {
            0.0
        } else {
            convert_rdp_to_dp(&self.orders, &projected, self.target_delta)?.1
        };
        if projected_eps > self.max_epsilon {
            return Err(FederatedPrivacyError::PrivacyBudgetExhausted {
                projected_epsilon: projected_eps,
                max_epsilon: self.max_epsilon,
                delta: self.target_delta,
            });
        }
        self.rdp_totals = projected;
        self.rounds_recorded += 1;
        Ok(projected_eps)
    }

    /// Atomically checks and composes one Laplace mechanism step across `alpha in 2..=128`.
    pub fn record_laplace_step(&mut self, l1_sensitivity: f64, scale_b: f64) -> PrivacyResult<f64> {
        let mut projected = Vec::with_capacity(self.orders.len());
        for (&alpha, &cur) in self.orders.iter().zip(self.rdp_totals.iter()) {
            let step = laplace_rdp_order(alpha, l1_sensitivity, scale_b)?;
            projected.push(cur + step);
        }
        let projected_eps = if projected.iter().all(|&v| v == 0.0) {
            0.0
        } else {
            convert_rdp_to_dp(&self.orders, &projected, self.target_delta)?.1
        };
        if projected_eps > self.max_epsilon {
            return Err(FederatedPrivacyError::PrivacyBudgetExhausted {
                projected_epsilon: projected_eps,
                max_epsilon: self.max_epsilon,
                delta: self.target_delta,
            });
        }
        self.rdp_totals = projected;
        self.rounds_recorded += 1;
        Ok(projected_eps)
    }

    /// Checks whether a Gaussian step would stay within the configured `(max_epsilon, target_delta)` ceiling.
    pub fn can_afford_gaussian(
        &self,
        sensitivity: f64,
        sigma: f64,
        sampling_rate_q: f64,
    ) -> PrivacyResult<bool> {
        let mut projected = Vec::with_capacity(self.orders.len());
        for (&alpha, &cur) in self.orders.iter().zip(self.rdp_totals.iter()) {
            let step = gaussian_rdp_order(alpha, sensitivity, sigma, sampling_rate_q)?;
            projected.push(cur + step);
        }
        let projected_eps = if projected.iter().all(|&v| v == 0.0) {
            0.0
        } else {
            convert_rdp_to_dp(&self.orders, &projected, self.target_delta)?.1
        };
        Ok(projected_eps <= self.max_epsilon)
    }
}

// ============================================================================
// Finite Field Arithmetic over GF(2^61 - 1) & Fixed-Point Tensor Encoding
// ============================================================================

/// Reduces an arbitrary `u64` modulo `MERSENNE_P`.
#[inline]
pub fn gf_reduce_u64(x: u64) -> u64 {
    let lo = x & MERSENNE_P;
    let hi = x >> 61;
    let mut sum = lo + hi;
    if sum >= MERSENNE_P {
        sum -= MERSENNE_P;
    }
    sum
}

/// Modular addition `(a + b) mod (2^61 - 1)` without overflow.
#[inline]
pub fn gf_add(a: u64, b: u64) -> u64 {
    let a = gf_reduce_u64(a);
    let b = gf_reduce_u64(b);
    let sum = a + b;
    if sum >= MERSENNE_P {
        sum - MERSENNE_P
    } else {
        sum
    }
}

/// Modular subtraction `(a - b) mod (2^61 - 1)` without underflow.
#[inline]
pub fn gf_sub(a: u64, b: u64) -> u64 {
    let a = gf_reduce_u64(a);
    let b = gf_reduce_u64(b);
    if a >= b {
        a - b
    } else {
        MERSENNE_P - b + a
    }
}

/// Additive inverse `-a mod (2^61 - 1)`.
#[inline]
pub fn gf_neg(a: u64) -> u64 {
    let a = gf_reduce_u64(a);
    if a == 0 {
        0
    } else {
        MERSENNE_P - a
    }
}

/// Constant-width overflow-free modular multiplication `(a * b) mod (2^61 - 1)` via `u128`.
#[inline]
pub fn gf_mul(a: u64, b: u64) -> u64 {
    let a = gf_reduce_u64(a) as u128;
    let b = gf_reduce_u64(b) as u128;
    let prod = a * b;
    // prod < (2^61 - 1)^2 < 2^122; split at bit 61 since 2^61 == 1 (mod 2^61 - 1).
    let lo = (prod as u64) & MERSENNE_P;
    let hi = (prod >> 61) as u64;
    let mut res = lo + hi;
    if res >= MERSENNE_P {
        res -= MERSENNE_P;
    }
    if res >= MERSENNE_P {
        res -= MERSENNE_P;
    }
    res
}

/// Modular exponentiation `base^exp mod (2^61 - 1)`.
pub fn gf_pow(mut base: u64, mut exp: u64) -> u64 {
    base = gf_reduce_u64(base);
    let mut acc = 1u64;
    while exp > 0 {
        if (exp & 1) == 1 {
            acc = gf_mul(acc, base);
        }
        exp >>= 1;
        if exp > 0 {
            base = gf_mul(base, base);
        }
    }
    acc
}

/// Multiplicative inverse `a^(-1) mod (2^61 - 1)` via Fermat's Little Theorem `a^(P - 2) mod P`.
pub fn gf_inv(a: u64) -> PrivacyResult<u64> {
    let a = gf_reduce_u64(a);
    if a == 0 {
        return Err(FederatedPrivacyError::DivisionByZero);
    }
    Ok(gf_pow(a, MERSENNE_P - 2))
}

/// Quantizes a signed `f64` into `[0, MERSENNE_P)` using fixed-point `scale`.
pub fn encode_fixed_point(val: f64, scale: f64) -> PrivacyResult<u64> {
    if !val.is_finite() {
        return Err(FederatedPrivacyError::InvalidParameter(
            "Cannot encode NaN or Inf into GF(2^61 - 1)".to_string(),
        ));
    }
    if !scale.is_finite() || scale <= 0.0 {
        return Err(FederatedPrivacyError::InvalidParameter(format!(
            "fixed_point_scale must be finite and > 0, got {scale}"
        )));
    }
    let scaled_f = (val * scale).round();
    if !scaled_f.is_finite() || scaled_f.abs() >= (GF_HALF_P as f64) {
        return Err(FederatedPrivacyError::FixedPointOverflow(format!(
            "value {val} * scale {scale} exceeds GF(2^61-1) half-range"
        )));
    }
    let scaled = scaled_f as i128;
    if scaled.unsigned_abs() > (GF_HALF_P as u128) {
        return Err(FederatedPrivacyError::FixedPointOverflow(format!(
            "scaled integer {scaled} exceeds GF(2^61-1) half-range"
        )));
    }
    if scaled >= 0 {
        Ok(scaled as u64)
    } else {
        Ok(((MERSENNE_P as i128) + scaled) as u64)
    }
}

/// Decodes a field element from `GF(2^61 - 1)` back into a signed `f64`.
#[inline]
pub fn decode_fixed_point(elem: u64, scale: f64) -> f64 {
    let x = gf_reduce_u64(elem);
    if x <= GF_HALF_P {
        (x as f64) / scale
    } else {
        -((MERSENNE_P - x) as f64) / scale
    }
}

/// Quantizes a slice of `f64` values into `GF(2^61 - 1)`.
pub fn encode_fixed_point_vec(vals: &[f64], scale: f64) -> PrivacyResult<Vec<u64>> {
    let mut out = Vec::with_capacity(vals.len());
    for &v in vals {
        out.push(encode_fixed_point(v, scale)?);
    }
    Ok(out)
}

/// Decodes a slice of `GF(2^61 - 1)` field elements back into signed `f64` values.
pub fn decode_fixed_point_vec(elems: &[u64], scale: f64) -> Vec<f64> {
    elems.iter().map(|&e| decode_fixed_point(e, scale)).collect()
}

// ============================================================================
// t-of-n Shamir Secret Sharing over GF(2^61 - 1) & Seed Expansion PRG
// ============================================================================

/// A single Shamir secret share `(x, y)` with threshold metadata over `GF(2^61 - 1)`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShamirShare {
    pub x: u64,
    pub y: u64,
    pub threshold: usize,
    pub peer_id: Option<String>,
}

/// Threshold Shamir sharing of a 32-byte seed encoded as eight `u32` chunks in `GF(2^61 - 1)`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Seed32Share {
    pub x: u64,
    pub threshold: usize,
    pub peer_id: Option<String>,
    pub y_chunks: [u64; 8],
}

/// Splits a field scalar `secret in [0, P)` into `num_peers` shares requiring `threshold` shares.
pub fn shamir_split(
    secret: u64,
    threshold: usize,
    num_peers: usize,
) -> PrivacyResult<Vec<ShamirShare>> {
    if num_peers == 0 {
        return Err(FederatedPrivacyError::InvalidParameter(
            "num_peers must be >= 1".to_string(),
        ));
    }
    if threshold == 0 || threshold > num_peers {
        return Err(FederatedPrivacyError::InvalidParameter(format!(
            "threshold must satisfy 1 <= threshold <= num_peers ({num_peers}), got {threshold}"
        )));
    }
    if secret >= MERSENNE_P {
        return Err(FederatedPrivacyError::InvalidParameter(format!(
            "secret {secret} must be < MERSENNE_P ({MERSENNE_P})"
        )));
    }

    let mut coeffs = Vec::with_capacity(threshold);
    coeffs.push(secret);
    let rand_coeffs = csprng_gf_vec(threshold - 1)?;
    coeffs.extend(rand_coeffs);

    let mut shares = Vec::with_capacity(num_peers);
    for idx in 0..num_peers {
        let x = (idx + 1) as u64;
        let mut y = 0u64;
        for &c in coeffs.iter().rev() {
            y = gf_add(gf_mul(y, x), c);
        }
        shares.push(ShamirShare {
            x,
            y,
            threshold,
            peer_id: None,
        });
    }
    Ok(shares)
}

/// Splits a scalar secret across explicit `peer_ids` (`x = 1..=peer_ids.len()`).
pub fn shamir_split_for_peers(
    secret: u64,
    threshold: usize,
    peer_ids: &[String],
) -> PrivacyResult<Vec<ShamirShare>> {
    let mut shares = shamir_split(secret, threshold, peer_ids.len())?;
    for (s, pid) in shares.iter_mut().zip(peer_ids.iter()) {
        s.peer_id = Some(pid.clone());
    }
    Ok(shares)
}

/// Evaluates raw Lagrange interpolation at `x = 0` over distinct non-zero points in `GF(2^61 - 1)`.
pub fn lagrange_interpolate_at_zero(points: &[(u64, u64)]) -> PrivacyResult<u64> {
    if points.is_empty() {
        return Err(FederatedPrivacyError::InsufficientShares {
            required: 1,
            provided: 0,
        });
    }
    let mut seen_x = BTreeSet::new();
    for &(x, y) in points {
        if x == 0 || x >= MERSENNE_P {
            return Err(FederatedPrivacyError::InvalidShare(format!(
                "Share x-coordinate {x} must be in [1, P)"
            )));
        }
        if y >= MERSENNE_P {
            return Err(FederatedPrivacyError::InvalidShare(format!(
                "Share y-coordinate {y} must be < P"
            )));
        }
        if !seen_x.insert(x) {
            return Err(FederatedPrivacyError::InvalidShare(format!(
                "Duplicate share x-coordinate {x}"
            )));
        }
    }

    let mut secret = 0u64;
    for (i, &(xi, yi)) in points.iter().enumerate() {
        let mut num = 1u64;
        let mut den = 1u64;
        for (j, &(xj, _)) in points.iter().enumerate() {
            if i == j {
                continue;
            }
            num = gf_mul(num, gf_neg(xj));
            den = gf_mul(den, gf_sub(xi, xj));
        }
        let basis = gf_mul(num, gf_inv(den)?);
        secret = gf_add(secret, gf_mul(yi, basis));
    }
    Ok(secret)
}

/// Reconstructs a `t`-of-`n` Shamir secret, failing with `Err(InsufficientShares)` when `< t`
/// shares are provided and rejecting inconsistent or duplicate shares.
pub fn shamir_reconstruct(shares: &[ShamirShare]) -> PrivacyResult<u64> {
    if shares.is_empty() {
        return Err(FederatedPrivacyError::InsufficientShares {
            required: 1,
            provided: 0,
        });
    }
    let threshold = shares[0].threshold;
    if threshold == 0 {
        return Err(FederatedPrivacyError::InvalidShare(
            "Shamir threshold cannot be 0".to_string(),
        ));
    }
    for s in shares {
        if s.threshold != threshold {
            return Err(FederatedPrivacyError::InvalidShare(format!(
                "Inconsistent share threshold: expected {threshold}, got {}",
                s.threshold
            )));
        }
    }
    if shares.len() < threshold {
        return Err(FederatedPrivacyError::InsufficientShares {
            required: threshold,
            provided: shares.len(),
        });
    }
    let points: Vec<(u64, u64)> = shares.iter().map(|s| (s.x, s.y)).collect();
    let secret = lagrange_interpolate_at_zero(&points[..threshold])?;
    if points.len() > threshold {
        // Verify consistency across any surplus shares beyond threshold.
        let full = lagrange_interpolate_at_zero(&points)?;
        if full != secret {
            return Err(FederatedPrivacyError::InvalidShare(
                "Inconsistent Shamir shares detected during surplus verification".to_string(),
            ));
        }
    }
    Ok(secret)
}

/// Splits a 32-byte seed into `t`-of-`n` Shamir shares across `peer_ids`.
pub fn shamir_split_seed32(
    seed: &[u8; 32],
    threshold: usize,
    peer_ids: &[String],
) -> PrivacyResult<Vec<Seed32Share>> {
    let n = peer_ids.len();
    if n == 0 || threshold == 0 || threshold > n {
        return Err(FederatedPrivacyError::InvalidParameter(format!(
            "Invalid threshold {threshold} for {n} peers"
        )));
    }
    let mut chunk_shares: Vec<Vec<ShamirShare>> = Vec::with_capacity(8);
    for i in 0..8 {
        let word = u32::from_le_bytes([
            seed[i * 4],
            seed[i * 4 + 1],
            seed[i * 4 + 2],
            seed[i * 4 + 3],
        ]) as u64;
        chunk_shares.push(shamir_split_for_peers(word, threshold, peer_ids)?);
    }
    let mut out = Vec::with_capacity(n);
    for (p_idx, pid) in peer_ids.iter().enumerate() {
        let mut y_chunks = [0u64; 8];
        for c in 0..8 {
            y_chunks[c] = chunk_shares[c][p_idx].y;
        }
        out.push(Seed32Share {
            x: (p_idx + 1) as u64,
            threshold,
            peer_id: Some(pid.clone()),
            y_chunks,
        });
    }
    Ok(out)
}

/// Reconstructs a 32-byte seed from `>= t` `Seed32Share` shares.
pub fn shamir_reconstruct_seed32(shares: &[Seed32Share]) -> PrivacyResult<[u8; 32]> {
    if shares.is_empty() {
        return Err(FederatedPrivacyError::InsufficientShares {
            required: 1,
            provided: 0,
        });
    }
    let mut seed = [0u8; 32];
    for c in 0..8 {
        let scalar_shares: Vec<ShamirShare> = shares
            .iter()
            .map(|s| ShamirShare {
                x: s.x,
                y: s.y_chunks[c],
                threshold: s.threshold,
                peer_id: s.peer_id.clone(),
            })
            .collect();
        let word = shamir_reconstruct(&scalar_shares)?;
        if word > u32::MAX as u64 {
            return Err(FederatedPrivacyError::InvalidShare(format!(
                "Reconstructed seed chunk {c} ({word}) exceeds u32 bounds"
            )));
        }
        let bytes = (word as u32).to_le_bytes();
        seed[c * 4..(c + 1) * 4].copy_from_slice(&bytes);
    }
    Ok(seed)
}

/// Deterministic SHA-256 counter-mode PRG expanding a 32-byte seed into `dim` uniform `GF(2^61 - 1)` elements.
///
/// Uses domain separation `HGB_SMPC_PRG_V1|{domain}|{seed}|{ctr_le64}` and 61-bit rejection
/// sampling (`< MERSENNE_P`), matching `federated_privacy.py` bit-for-bit.
pub fn expand_seed_to_field_vector(seed: &[u8; 32], domain: &str, dim: usize) -> Vec<u64> {
    let mut out = Vec::with_capacity(dim);
    let mut ctr: u64 = 0;
    while out.len() < dim {
        let mut hasher = Sha256::new();
        hasher.update(PRG_PREFIX);
        hasher.update(domain.as_bytes());
        hasher.update(b"|");
        hasher.update(seed);
        hasher.update(ctr.to_le_bytes());
        let digest: [u8; 32] = hasher.finalize().into();
        for chunk in digest.chunks_exact(8) {
            let word = u64::from_le_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            ]) & MERSENNE_P;
            if word < MERSENNE_P {
                out.push(word);
                if out.len() == dim {
                    break;
                }
            }
        }
        ctr = ctr.wrapping_add(1);
    }
    out
}

// ============================================================================
// Ed25519 Signature & Canonical Framing Helpers
// ============================================================================

fn sign_domain_bytes(
    identity: &NodeIdentity,
    domain: &[u8],
    payload: &[u8],
) -> PrivacyResult<Vec<u8>> {
    let mut h = blake3::Hasher::new();
    h.update(domain);
    h.update(payload);
    let digest = h.finalize();
    identity
        .sign(digest.as_bytes())
        .map_err(|e| FederatedPrivacyError::SignatureVerificationFailed(e.to_string()))
}

fn verify_domain_bytes(
    domain: &[u8],
    payload: &[u8],
    sender_peer_id: &str,
    sender_pubkey_proto: &[u8],
    signature: &[u8],
    pinned_key: Option<&PublicKey>,
) -> PrivacyResult<PublicKey> {
    if sender_peer_id.is_empty() || sender_pubkey_proto.is_empty() || signature.is_empty() {
        return Err(FederatedPrivacyError::SignatureVerificationFailed(
            "Missing sender_peer_id, sender_pubkey_proto, or Ed25519 signature".to_string(),
        ));
    }
    let pk = PublicKey::try_decode_protobuf(sender_pubkey_proto).map_err(|e| {
        FederatedPrivacyError::SignatureVerificationFailed(format!(
            "Invalid libp2p protobuf public key: {e}"
        ))
    })?;
    let derived_peer_id = pk.to_peer_id().to_string();
    if derived_peer_id != sender_peer_id {
        return Err(FederatedPrivacyError::SignatureVerificationFailed(format!(
            "PeerId mismatch: claimed {sender_peer_id}, derived {derived_peer_id}"
        )));
    }
    if let Some(expected) = pinned_key {
        if &pk != expected {
            return Err(FederatedPrivacyError::SignatureVerificationFailed(format!(
                "Public key mismatch against pinned identity for {sender_peer_id}"
            )));
        }
    }
    let mut h = blake3::Hasher::new();
    h.update(domain);
    h.update(payload);
    let digest = h.finalize();
    NodeIdentity::verify_signature(&pk, digest.as_bytes(), signature)
        .map_err(|e| FederatedPrivacyError::SignatureVerificationFailed(e.to_string()))?;
    Ok(pk)
}

fn write_len_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn read_u32_le(data: &[u8], cursor: &mut usize) -> PrivacyResult<u32> {
    if data.len().saturating_sub(*cursor) < 4 {
        return Err(FederatedPrivacyError::Serialization(
            "Unexpected EOF reading u32".to_string(),
        ));
    }
    let val = u32::from_le_bytes([
        data[*cursor],
        data[*cursor + 1],
        data[*cursor + 2],
        data[*cursor + 3],
    ]);
    *cursor += 4;
    Ok(val)
}

fn read_u64_le(data: &[u8], cursor: &mut usize) -> PrivacyResult<u64> {
    if data.len().saturating_sub(*cursor) < 8 {
        return Err(FederatedPrivacyError::Serialization(
            "Unexpected EOF reading u64".to_string(),
        ));
    }
    let val = u64::from_le_bytes([
        data[*cursor],
        data[*cursor + 1],
        data[*cursor + 2],
        data[*cursor + 3],
        data[*cursor + 4],
        data[*cursor + 5],
        data[*cursor + 6],
        data[*cursor + 7],
    ]);
    *cursor += 8;
    Ok(val)
}

fn read_f64_le(data: &[u8], cursor: &mut usize) -> PrivacyResult<f64> {
    Ok(f64::from_bits(read_u64_le(data, cursor)?))
}

fn read_len_bytes(data: &[u8], cursor: &mut usize) -> PrivacyResult<Vec<u8>> {
    let len = read_u32_le(data, cursor)? as usize;
    if len > data.len().saturating_sub(*cursor) {
        return Err(FederatedPrivacyError::Serialization(
            "Unexpected EOF reading byte slice".to_string(),
        ));
    }
    let out = data[*cursor..*cursor + len].to_vec();
    *cursor += len;
    Ok(out)
}

fn read_len_string(data: &[u8], cursor: &mut usize) -> PrivacyResult<String> {
    let raw = read_len_bytes(data, cursor)?;
    String::from_utf8(raw)
        .map_err(|e| FederatedPrivacyError::Serialization(format!("Invalid UTF-8: {e}")))
}

// ============================================================================
// Bonawitz SMPC Protocol Types, Participant & Coordinator
// ============================================================================

/// Configuration for a Bonawitz pairwise-masked SMPC aggregation round.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SmpcRoundConfig {
    pub round_id: String,
    pub vector_dim: usize,
    pub threshold: usize,
    /// Lexicographically sorted unique participant node IDs.
    pub participants: Vec<String>,
    pub fixed_point_scale: f64,
}

impl SmpcRoundConfig {
    /// Creates and validates a canonical `SmpcRoundConfig`, sorting participants deterministically.
    pub fn new(
        round_id: impl Into<String>,
        vector_dim: usize,
        threshold: usize,
        participants: Vec<String>,
    ) -> PrivacyResult<Self> {
        let round_id = round_id.into();
        if round_id.is_empty() {
            return Err(FederatedPrivacyError::InvalidParameter(
                "round_id must not be empty".to_string(),
            ));
        }
        if vector_dim == 0 {
            return Err(FederatedPrivacyError::InvalidParameter(
                "vector_dim must be > 0".to_string(),
            ));
        }
        if participants.is_empty() {
            return Err(FederatedPrivacyError::InvalidParameter(
                "participants must not be empty".to_string(),
            ));
        }
        let mut sorted = participants;
        sorted.sort();
        sorted.dedup();
        if threshold == 0 || threshold > sorted.len() {
            return Err(FederatedPrivacyError::InvalidParameter(format!(
                "threshold must satisfy 1 <= threshold <= {} (unique participants), got {threshold}",
                sorted.len()
            )));
        }
        Ok(Self {
            round_id,
            vector_dim,
            threshold,
            participants: sorted,
            fixed_point_scale: FIXED_POINT_SCALE,
        })
    }

    pub fn participant_index(&self, node_id: &str) -> Option<usize> {
        self.participants
            .binary_search_by(|p| p.as_str().cmp(node_id))
            .ok()
    }
}

/// Discriminator distinguishing self-mask Shamir shares from pairwise-mask recovery shares.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum SeedShareKind {
    SelfMask,
    PairwiseRecovery,
}

impl SeedShareKind {
    fn tag_byte(self) -> u8 {
        match self {
            Self::SelfMask => 1,
            Self::PairwiseRecovery => 2,
        }
    }
}

/// Point-to-point pairwise seed delivered from node `i` to node `j` (`idx(i) < idx(j)`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairwiseSeedOffer {
    pub round_id: String,
    pub from_node: String,
    pub to_node: String,
    pub seed: [u8; 32],
    pub sender_peer_id: String,
    pub sender_pubkey_proto: Vec<u8>,
    pub ed25519_signature: Vec<u8>,
}

impl PairwiseSeedOffer {
    fn canonical_signable_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(128);
        write_len_bytes(&mut buf, self.round_id.as_bytes());
        write_len_bytes(&mut buf, self.from_node.as_bytes());
        write_len_bytes(&mut buf, self.to_node.as_bytes());
        buf.extend_from_slice(&self.seed);
        write_len_bytes(&mut buf, self.sender_peer_id.as_bytes());
        write_len_bytes(&mut buf, &self.sender_pubkey_proto);
        buf
    }

    pub fn verify_signature(&self, pinned_key: Option<&PublicKey>) -> PrivacyResult<PublicKey> {
        verify_domain_bytes(
            DOMAIN_PAIRWISE_OFFER,
            &self.canonical_signable_bytes(),
            &self.sender_peer_id,
            &self.sender_pubkey_proto,
            &self.ed25519_signature,
            pinned_key,
        )
    }
}

/// Owner-signed Shamir share of either a self-mask seed or a pairwise recovery seed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeedShareEnvelope {
    pub round_id: String,
    pub owner_node: String,
    pub partner_node: Option<String>,
    pub share_kind: SeedShareKind,
    pub recipient_node: String,
    pub share: Seed32Share,
    pub owner_peer_id: String,
    pub owner_pubkey_proto: Vec<u8>,
    pub owner_signature: Vec<u8>,
}

impl SeedShareEnvelope {
    fn canonical_signable_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        write_len_bytes(&mut buf, self.round_id.as_bytes());
        write_len_bytes(&mut buf, self.owner_node.as_bytes());
        match &self.partner_node {
            Some(p) => {
                buf.push(1);
                write_len_bytes(&mut buf, p.as_bytes());
            }
            None => buf.push(0),
        }
        buf.push(self.share_kind.tag_byte());
        write_len_bytes(&mut buf, self.recipient_node.as_bytes());
        buf.extend_from_slice(&self.share.x.to_le_bytes());
        buf.extend_from_slice(&(self.share.threshold as u32).to_le_bytes());
        for &c in &self.share.y_chunks {
            buf.extend_from_slice(&c.to_le_bytes());
        }
        write_len_bytes(&mut buf, self.owner_peer_id.as_bytes());
        write_len_bytes(&mut buf, &self.owner_pubkey_proto);
        buf
    }

    pub fn verify_owner_signature(
        &self,
        pinned_key: Option<&PublicKey>,
    ) -> PrivacyResult<PublicKey> {
        verify_domain_bytes(
            DOMAIN_SEED_SHARE,
            &self.canonical_signable_bytes(),
            &self.owner_peer_id,
            &self.owner_pubkey_proto,
            &self.owner_signature,
            pinned_key,
        )
    }
}

/// Outputs emitted by a participant during Phase 1 seed & share generation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoundKeyDistribution {
    pub pairwise_offers: Vec<PairwiseSeedOffer>,
    pub self_share_envelopes: Vec<SeedShareEnvelope>,
    pub pairwise_share_envelopes: Vec<SeedShareEnvelope>,
}

/// Signed masked vector submitted by a participant in Phase 2 of Bonawitz SMPC.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MaskedSubmission {
    pub round_id: String,
    pub sender_node_id: String,
    pub sender_peer_id: String,
    pub sender_pubkey_proto: Vec<u8>,
    pub vector_dim: usize,
    pub masked_values: Vec<u64>,
    pub included_pairwise_peers: Vec<String>,
    pub dp_epsilon_spent: f64,
    pub dp_delta: f64,
    pub timestamp_ms: u64,
    pub nonce: u64,
    pub ed25519_signature: Vec<u8>,
}

impl MaskedSubmission {
    fn canonical_signable_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256 + self.masked_values.len() * 8);
        write_len_bytes(&mut buf, self.round_id.as_bytes());
        write_len_bytes(&mut buf, self.sender_node_id.as_bytes());
        write_len_bytes(&mut buf, self.sender_peer_id.as_bytes());
        write_len_bytes(&mut buf, &self.sender_pubkey_proto);
        buf.extend_from_slice(&(self.vector_dim as u32).to_le_bytes());
        for &v in &self.masked_values {
            buf.extend_from_slice(&v.to_le_bytes());
        }
        buf.extend_from_slice(&(self.included_pairwise_peers.len() as u32).to_le_bytes());
        for p in &self.included_pairwise_peers {
            write_len_bytes(&mut buf, p.as_bytes());
        }
        buf.extend_from_slice(&self.dp_epsilon_spent.to_bits().to_le_bytes());
        buf.extend_from_slice(&self.dp_delta.to_bits().to_le_bytes());
        buf.extend_from_slice(&self.timestamp_ms.to_le_bytes());
        buf.extend_from_slice(&self.nonce.to_le_bytes());
        buf
    }

    /// Verifies the Ed25519 signature, PeerId binding, and optional pinned public key.
    pub fn verify_signature(&self, pinned_key: Option<&PublicKey>) -> PrivacyResult<PublicKey> {
        verify_domain_bytes(
            DOMAIN_MASKED_SUBMISSION,
            &self.canonical_signable_bytes(),
            &self.sender_peer_id,
            &self.sender_pubkey_proto,
            &self.ed25519_signature,
            pinned_key,
        )
    }

    /// Encodes this `MaskedSubmission` into a canonical `HGBP` binary frame compatible with Python.
    pub fn to_binary(&self) -> Vec<u8> {
        let unsigned = self.canonical_signable_bytes();
        let mut out = Vec::with_capacity(6 + unsigned.len() + 4 + self.ed25519_signature.len());
        out.extend_from_slice(&HGB_PRIVACY_BINARY_MAGIC);
        out.push(HGB_PRIVACY_BINARY_VERSION);
        out.push(1);
        out.extend_from_slice(&unsigned);
        write_len_bytes(&mut out, &self.ed25519_signature);
        out
    }

    /// Decodes a canonical `HGBP` binary frame emitted by Rust or Python `federated_privacy.py`.
    pub fn from_binary(data: &[u8]) -> PrivacyResult<Self> {
        if data.len() < 6 {
            return Err(FederatedPrivacyError::Serialization(
                "HGBP frame too short".to_string(),
            ));
        }
        if data[0..4] != HGB_PRIVACY_BINARY_MAGIC {
            return Err(FederatedPrivacyError::Serialization(
                "Invalid HGBP magic header".to_string(),
            ));
        }
        if data[4] != HGB_PRIVACY_BINARY_VERSION || data[5] != 1 {
            return Err(FederatedPrivacyError::Serialization(format!(
                "Unsupported HGBP version={} type={}",
                data[4], data[5]
            )));
        }
        let mut cursor = 6usize;
        let round_id = read_len_string(data, &mut cursor)?;
        let sender_node_id = read_len_string(data, &mut cursor)?;
        let sender_peer_id = read_len_string(data, &mut cursor)?;
        let sender_pubkey_proto = read_len_bytes(data, &mut cursor)?;
        let vector_dim = read_u32_le(data, &mut cursor)? as usize;
        if vector_dim > data.len().saturating_sub(cursor) / 8 {
            return Err(FederatedPrivacyError::Serialization(
                "vector_dim exceeds remaining HGBP payload bytes".to_string(),
            ));
        }
        let mut masked_values = Vec::with_capacity(vector_dim);
        for _ in 0..vector_dim {
            masked_values.push(read_u64_le(data, &mut cursor)?);
        }
        let peer_cnt = read_u32_le(data, &mut cursor)? as usize;
        if peer_cnt > data.len().saturating_sub(cursor) / 4 {
            return Err(FederatedPrivacyError::Serialization(
                "included_pairwise_peers count exceeds remaining HGBP payload bytes".to_string(),
            ));
        }
        let mut included_pairwise_peers = Vec::with_capacity(peer_cnt);
        for _ in 0..peer_cnt {
            included_pairwise_peers.push(read_len_string(data, &mut cursor)?);
        }
        let dp_epsilon_spent = read_f64_le(data, &mut cursor)?;
        let dp_delta = read_f64_le(data, &mut cursor)?;
        let timestamp_ms = read_u64_le(data, &mut cursor)?;
        let nonce = read_u64_le(data, &mut cursor)?;
        let ed25519_signature = read_len_bytes(data, &mut cursor)?;
        if cursor != data.len() {
            return Err(FederatedPrivacyError::Serialization(
                "Trailing bytes in HGBP frame".to_string(),
            ));
        }
        Ok(Self {
            round_id,
            sender_node_id,
            sender_peer_id,
            sender_pubkey_proto,
            vector_dim,
            masked_values,
            included_pairwise_peers,
            dp_epsilon_spent,
            dp_delta,
            timestamp_ms,
            nonce,
            ed25519_signature,
        })
    }
}

/// Phase-3 Shamir share release signed by a surviving peer (`holder_node_id`) wrapping the
/// original `owner`-signed `SeedShareEnvelope`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnmaskShareRelease {
    pub round_id: String,
    pub holder_node_id: String,
    pub holder_peer_id: String,
    pub holder_pubkey_proto: Vec<u8>,
    pub envelope: SeedShareEnvelope,
    pub ed25519_signature: Vec<u8>,
}

impl UnmaskShareRelease {
    fn canonical_signable_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(320);
        write_len_bytes(&mut buf, self.round_id.as_bytes());
        write_len_bytes(&mut buf, self.holder_node_id.as_bytes());
        write_len_bytes(&mut buf, self.holder_peer_id.as_bytes());
        write_len_bytes(&mut buf, &self.holder_pubkey_proto);
        let env_bytes = self.envelope.canonical_signable_bytes();
        write_len_bytes(&mut buf, &env_bytes);
        write_len_bytes(&mut buf, &self.envelope.owner_signature);
        buf
    }

    pub fn verify_signatures(
        &self,
        pinned_holder_key: Option<&PublicKey>,
        pinned_owner_key: Option<&PublicKey>,
    ) -> PrivacyResult<(PublicKey, PublicKey)> {
        if self.round_id != self.envelope.round_id {
            return Err(FederatedPrivacyError::ProtocolViolation(
                "UnmaskShareRelease round_id mismatches inner SeedShareEnvelope".to_string(),
            ));
        }
        if self.holder_node_id != self.envelope.recipient_node {
            return Err(FederatedPrivacyError::ProtocolViolation(format!(
                "Holder {} does not match share recipient {}",
                self.holder_node_id, self.envelope.recipient_node
            )));
        }
        let holder_pk = verify_domain_bytes(
            DOMAIN_UNMASK_RELEASE,
            &self.canonical_signable_bytes(),
            &self.holder_peer_id,
            &self.holder_pubkey_proto,
            &self.ed25519_signature,
            pinned_holder_key,
        )?;
        let owner_pk = self.envelope.verify_owner_signature(pinned_owner_key)?;
        Ok((holder_pk, owner_pk))
    }
}

/// Final reconstructed SMPC aggregate returned by `SmpcRoundCoordinator`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SmpcAggregateResult {
    pub round_id: String,
    pub active_participants: Vec<String>,
    pub dropped_participants: Vec<String>,
    pub vector_dim: usize,
    pub aggregate_sum: Vec<f64>,
    pub aggregate_mean: Vec<f64>,
    pub aggregate_field_elements: Vec<u64>,
    pub reconstructed_pairwise_pairs: Vec<(String, String)>,
}

/// Local participant state machine for one Bonawitz SMPC round.
pub struct SmpcParticipantState {
    node_id: String,
    my_index: usize,
    identity: NodeIdentity,
    config: SmpcRoundConfig,
    peer_pubkeys: HashMap<String, PublicKey>,
    self_seed: Option<[u8; 32]>,
    pairwise_seeds: BTreeMap<String, [u8; 32]>,
    received_self_shares: HashMap<String, SeedShareEnvelope>,
    received_pairwise_shares: HashMap<(String, String), SeedShareEnvelope>,
    unmask_released_kind: HashMap<String, SeedShareKind>,
}

impl SmpcParticipantState {
    /// Initializes participant state for `node_id` within `config`.
    pub fn new(
        node_id: impl Into<String>,
        identity: NodeIdentity,
        config: SmpcRoundConfig,
    ) -> PrivacyResult<Self> {
        let node_id = node_id.into();
        let my_index = config.participant_index(&node_id).ok_or_else(|| {
            FederatedPrivacyError::InvalidParameter(format!(
                "Node {node_id} is not registered in round {}",
                config.round_id
            ))
        })?;
        Ok(Self {
            node_id,
            my_index,
            identity,
            config,
            peer_pubkeys: HashMap::new(),
            self_seed: None,
            pairwise_seeds: BTreeMap::new(),
            received_self_shares: HashMap::new(),
            received_pairwise_shares: HashMap::new(),
            unmask_released_kind: HashMap::new(),
        })
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    pub fn identity(&self) -> &NodeIdentity {
        &self.identity
    }

    pub fn register_peer_pubkey(&mut self, peer_node_id: impl Into<String>, pk: PublicKey) {
        self.peer_pubkeys.insert(peer_node_id.into(), pk);
    }

    /// Phase 1: Samples `self_seed` and pairwise seeds with higher-indexed peers, splits all seeds
    /// via `t`-of-`n` Shamir secret sharing, and signs every offer and share with Ed25519.
    pub fn generate_round_keys(&mut self) -> PrivacyResult<RoundKeyDistribution> {
        let self_seed = csprng_seed32()?;
        self.self_seed = Some(self_seed);

        let peer_id_str = self.identity.peer_id_string();
        let pubkey_proto = self.identity.public_key().encode_protobuf();

        // Split self_seed across all participants and store own share immediately.
        let self_shares =
            shamir_split_seed32(&self_seed, self.config.threshold, &self.config.participants)?;
        let mut self_share_envelopes = Vec::with_capacity(self_shares.len());
        for share in self_shares {
            let recipient = share.peer_id.clone().unwrap_or_default();
            let mut env = SeedShareEnvelope {
                round_id: self.config.round_id.clone(),
                owner_node: self.node_id.clone(),
                partner_node: None,
                share_kind: SeedShareKind::SelfMask,
                recipient_node: recipient.clone(),
                share,
                owner_peer_id: peer_id_str.clone(),
                owner_pubkey_proto: pubkey_proto.clone(),
                owner_signature: Vec::new(),
            };
            env.owner_signature = sign_domain_bytes(
                &self.identity,
                DOMAIN_SEED_SHARE,
                &env.canonical_signable_bytes(),
            )?;
            if recipient == self.node_id {
                self.received_self_shares
                    .insert(self.node_id.clone(), env.clone());
            }
            self_share_envelopes.push(env);
        }

        // Generate pairwise seeds for peers with index > self.my_index.
        let mut pairwise_offers = Vec::new();
        let mut pairwise_share_envelopes = Vec::new();
        for peer_idx in (self.my_index + 1)..self.config.participants.len() {
            let partner_id = self.config.participants[peer_idx].clone();
            let p_seed = csprng_seed32()?;
            self.pairwise_seeds.insert(partner_id.clone(), p_seed);

            let mut offer = PairwiseSeedOffer {
                round_id: self.config.round_id.clone(),
                from_node: self.node_id.clone(),
                to_node: partner_id.clone(),
                seed: p_seed,
                sender_peer_id: peer_id_str.clone(),
                sender_pubkey_proto: pubkey_proto.clone(),
                ed25519_signature: Vec::new(),
            };
            offer.ed25519_signature = sign_domain_bytes(
                &self.identity,
                DOMAIN_PAIRWISE_OFFER,
                &offer.canonical_signable_bytes(),
            )?;
            pairwise_offers.push(offer);

            let p_shares =
                shamir_split_seed32(&p_seed, self.config.threshold, &self.config.participants)?;
            for share in p_shares {
                let recipient = share.peer_id.clone().unwrap_or_default();
                let mut env = SeedShareEnvelope {
                    round_id: self.config.round_id.clone(),
                    owner_node: self.node_id.clone(),
                    partner_node: Some(partner_id.clone()),
                    share_kind: SeedShareKind::PairwiseRecovery,
                    recipient_node: recipient.clone(),
                    share,
                    owner_peer_id: peer_id_str.clone(),
                    owner_pubkey_proto: pubkey_proto.clone(),
                    owner_signature: Vec::new(),
                };
                env.owner_signature = sign_domain_bytes(
                    &self.identity,
                    DOMAIN_SEED_SHARE,
                    &env.canonical_signable_bytes(),
                )?;
                if recipient == self.node_id {
                    self.received_pairwise_shares
                        .insert((self.node_id.clone(), partner_id.clone()), env.clone());
                }
                pairwise_share_envelopes.push(env);
            }
        }

        Ok(RoundKeyDistribution {
            pairwise_offers,
            self_share_envelopes,
            pairwise_share_envelopes,
        })
    }

    /// Receives and verifies an authenticated pairwise seed from a lower-indexed peer.
    pub fn receive_pairwise_offer(&mut self, offer: &PairwiseSeedOffer) -> PrivacyResult<()> {
        if offer.round_id != self.config.round_id {
            return Err(FederatedPrivacyError::ProtocolViolation(format!(
                "Pairwise offer round mismatch: {} != {}",
                offer.round_id, self.config.round_id
            )));
        }
        if offer.to_node != self.node_id {
            return Err(FederatedPrivacyError::ProtocolViolation(format!(
                "Pairwise offer addressed to {}, not {}",
                offer.to_node, self.node_id
            )));
        }
        let from_idx = self.config.participant_index(&offer.from_node).ok_or_else(|| {
            FederatedPrivacyError::ProtocolViolation(format!(
                "Unknown pairwise peer {}",
                offer.from_node
            ))
        })?;
        if from_idx >= self.my_index {
            return Err(FederatedPrivacyError::ProtocolViolation(format!(
                "Invalid pairwise offer direction: {} -> {}",
                offer.from_node, self.node_id
            )));
        }
        let pinned = self.peer_pubkeys.get(&offer.from_node);
        offer.verify_signature(pinned)?;
        self.pairwise_seeds.insert(offer.from_node.clone(), offer.seed);
        Ok(())
    }

    /// Receives and verifies an owner-signed Shamir recovery share destined for this participant.
    pub fn receive_seed_share(&mut self, envelope: &SeedShareEnvelope) -> PrivacyResult<()> {
        if envelope.round_id != self.config.round_id {
            return Err(FederatedPrivacyError::ProtocolViolation(format!(
                "Seed share round mismatch: {} != {}",
                envelope.round_id, self.config.round_id
            )));
        }
        if envelope.recipient_node != self.node_id {
            return Err(FederatedPrivacyError::ProtocolViolation(format!(
                "Seed share addressed to {}, not {}",
                envelope.recipient_node, self.node_id
            )));
        }
        if envelope.share.threshold != self.config.threshold {
            return Err(FederatedPrivacyError::InvalidShare(format!(
                "Share threshold {} != round threshold {}",
                envelope.share.threshold, self.config.threshold
            )));
        }
        let expected_x = (self.my_index + 1) as u64;
        if envelope.share.x != expected_x {
            return Err(FederatedPrivacyError::InvalidShare(format!(
                "Share x={} != expected participant coordinate {}",
                envelope.share.x, expected_x
            )));
        }
        let pinned = self.peer_pubkeys.get(&envelope.owner_node);
        envelope.verify_owner_signature(pinned)?;

        match envelope.share_kind {
            SeedShareKind::SelfMask => {
                if envelope.partner_node.is_some() {
                    return Err(FederatedPrivacyError::InvalidShare(
                        "SelfMask share must not set partner_node".to_string(),
                    ));
                }
                self.received_self_shares
                    .insert(envelope.owner_node.clone(), envelope.clone());
            }
            SeedShareKind::PairwiseRecovery => {
                let partner = envelope.partner_node.as_ref().ok_or_else(|| {
                    FederatedPrivacyError::InvalidShare(
                        "PairwiseRecovery share missing partner_node".to_string(),
                    )
                })?;
                let owner_idx = self
                    .config
                    .participant_index(&envelope.owner_node)
                    .ok_or_else(|| {
                        FederatedPrivacyError::InvalidShare("Unknown owner_node".to_string())
                    })?;
                let partner_idx = self.config.participant_index(partner).ok_or_else(|| {
                    FederatedPrivacyError::InvalidShare("Unknown partner_node".to_string())
                })?;
                if owner_idx >= partner_idx {
                    return Err(FederatedPrivacyError::InvalidShare(
                        "PairwiseRecovery share owner must precede partner lexicographically"
                            .to_string(),
                    ));
                }
                self.received_pairwise_shares.insert(
                    (envelope.owner_node.clone(), partner.clone()),
                    envelope.clone(),
                );
            }
        }
        Ok(())
    }

    /// Phase 2a: Quantizes an already DP-perturbed vector into `GF(2^61 - 1)`, adds pairwise
    /// masks `+p_mask[i,j]` (`i < j`) / `-p_mask[j,i]` (`i > j`) and `+self_mask[i]`, and signs
    /// the resulting `MaskedSubmission` with Ed25519.
    pub fn submit_dp_perturbed_vector(
        &self,
        dp_vector: &[f64],
        dp_epsilon_spent: f64,
        dp_delta: f64,
        nonce: u64,
    ) -> PrivacyResult<MaskedSubmission> {
        let self_seed = self.self_seed.as_ref().ok_or_else(|| {
            FederatedPrivacyError::ProtocolViolation(
                "generate_round_keys must be called before masking".to_string(),
            )
        })?;
        if dp_vector.len() != self.config.vector_dim {
            return Err(FederatedPrivacyError::InvalidParameter(format!(
                "Vector dimension {} != configured {}",
                dp_vector.len(),
                self.config.vector_dim
            )));
        }

        let mut masked = encode_fixed_point_vec(dp_vector, self.config.fixed_point_scale)?;
        let self_domain = format!("self:{}:{}", self.config.round_id, self.node_id);
        let self_mask =
            expand_seed_to_field_vector(self_seed, &self_domain, self.config.vector_dim);
        for (acc, &m) in masked.iter_mut().zip(self_mask.iter()) {
            *acc = gf_add(*acc, m);
        }

        let mut included_pairwise_peers = Vec::with_capacity(self.pairwise_seeds.len());
        for (peer_id, p_seed) in &self.pairwise_seeds {
            let peer_idx = self.config.participant_index(peer_id).ok_or_else(|| {
                FederatedPrivacyError::ProtocolViolation(format!("Unknown peer {peer_id}"))
            })?;
            included_pairwise_peers.push(peer_id.clone());
            let (lo, hi) = if self.my_index < peer_idx {
                (&self.node_id, peer_id)
            } else {
                (peer_id, &self.node_id)
            };
            let pair_domain = format!("pair:{}:{}:{}", self.config.round_id, lo, hi);
            let p_mask =
                expand_seed_to_field_vector(p_seed, &pair_domain, self.config.vector_dim);
            if self.my_index < peer_idx {
                for (acc, &m) in masked.iter_mut().zip(p_mask.iter()) {
                    *acc = gf_add(*acc, m);
                }
            } else {
                for (acc, &m) in masked.iter_mut().zip(p_mask.iter()) {
                    *acc = gf_sub(*acc, m);
                }
            }
        }

        let mut submission = MaskedSubmission {
            round_id: self.config.round_id.clone(),
            sender_node_id: self.node_id.clone(),
            sender_peer_id: self.identity.peer_id_string(),
            sender_pubkey_proto: self.identity.public_key().encode_protobuf(),
            vector_dim: self.config.vector_dim,
            masked_values: masked,
            included_pairwise_peers,
            dp_epsilon_spent,
            dp_delta,
            timestamp_ms: now_epoch_ms(),
            nonce,
            ed25519_signature: Vec::new(),
        };
        submission.ed25519_signature = sign_domain_bytes(
            &self.identity,
            DOMAIN_MASKED_SUBMISSION,
            &submission.canonical_signable_bytes(),
        )?;
        Ok(submission)
    }

    /// Phase 2b: Atomically charges RDP budget, L2-clips + perturbs `raw_vector` with
    /// `GaussianMechanism`, then masks and signs the `MaskedSubmission`.
    pub fn clip_perturb_and_mask(
        &self,
        raw_vector: &[f64],
        mechanism: &GaussianMechanism,
        accountant: &mut RdpPrivacyAccountant,
        sampling_rate_q: f64,
        nonce: u64,
    ) -> PrivacyResult<MaskedSubmission> {
        let (dp_vec, eps_after) =
            mechanism.perturb_and_account(raw_vector, accountant, sampling_rate_q)?;
        self.submit_dp_perturbed_vector(&dp_vec, eps_after, accountant.target_delta(), nonce)
    }

    /// Phase 3: Releases Shamir shares ONLY of active peers' `self_seed` AND dropped peers'
    /// pairwise seeds against active peers, strictly enforcing Bonawitz non-equivocation.
    pub fn generate_unmask_shares(
        &mut self,
        active_submitters: &[String],
    ) -> PrivacyResult<Vec<UnmaskShareRelease>> {
        let mut active_set = BTreeSet::new();
        for a in active_submitters {
            if self.config.participant_index(a).is_none() {
                return Err(FederatedPrivacyError::ProtocolViolation(format!(
                    "Unknown active submitter {a}"
                )));
            }
            active_set.insert(a.clone());
        }
        if active_set.len() < self.config.threshold {
            return Err(FederatedPrivacyError::InsufficientShares {
                required: self.config.threshold,
                provided: active_set.len(),
            });
        }

        // Enforce non-equivocation before releasing a single share.
        for p in &self.config.participants {
            let desired = if active_set.contains(p) {
                SeedShareKind::SelfMask
            } else {
                SeedShareKind::PairwiseRecovery
            };
            if let Some(&prev) = self.unmask_released_kind.get(p) {
                if prev != desired {
                    return Err(FederatedPrivacyError::EquivocationDetected {
                        peer_id: p.clone(),
                        detail: format!(
                            "Refusing to release {desired:?} after already releasing {prev:?}"
                        ),
                    });
                }
            }
        }
        for p in &self.config.participants {
            let desired = if active_set.contains(p) {
                SeedShareKind::SelfMask
            } else {
                SeedShareKind::PairwiseRecovery
            };
            self.unmask_released_kind.insert(p.clone(), desired);
        }

        let holder_peer_id = self.identity.peer_id_string();
        let holder_pubkey_proto = self.identity.public_key().encode_protobuf();
        let mut releases = Vec::new();

        // 1. Self-mask shares ONLY for active submitters.
        for active_id in &active_set {
            if let Some(env) = self.received_self_shares.get(active_id) {
                let mut rel = UnmaskShareRelease {
                    round_id: self.config.round_id.clone(),
                    holder_node_id: self.node_id.clone(),
                    holder_peer_id: holder_peer_id.clone(),
                    holder_pubkey_proto: holder_pubkey_proto.clone(),
                    envelope: env.clone(),
                    ed25519_signature: Vec::new(),
                };
                rel.ed25519_signature = sign_domain_bytes(
                    &self.identity,
                    DOMAIN_UNMASK_RELEASE,
                    &rel.canonical_signable_bytes(),
                )?;
                releases.push(rel);
            }
        }

        // 2. Pairwise recovery shares ONLY for dropped peers paired with active submitters.
        for dropped_id in &self.config.participants {
            if active_set.contains(dropped_id) {
                continue;
            }
            let d_idx = self.config.participant_index(dropped_id).unwrap_or(0);
            for active_id in &active_set {
                let a_idx = self.config.participant_index(active_id).unwrap_or(0);
                let key = if d_idx < a_idx {
                    (dropped_id.clone(), active_id.clone())
                } else {
                    (active_id.clone(), dropped_id.clone())
                };
                if let Some(env) = self.received_pairwise_shares.get(&key) {
                    let mut rel = UnmaskShareRelease {
                        round_id: self.config.round_id.clone(),
                        holder_node_id: self.node_id.clone(),
                        holder_peer_id: holder_peer_id.clone(),
                        holder_pubkey_proto: holder_pubkey_proto.clone(),
                        envelope: env.clone(),
                        ed25519_signature: Vec::new(),
                    };
                    rel.ed25519_signature = sign_domain_bytes(
                        &self.identity,
                        DOMAIN_UNMASK_RELEASE,
                        &rel.canonical_signable_bytes(),
                    )?;
                    releases.push(rel);
                }
            }
        }

        Ok(releases)
    }
}

/// Coordinator collecting masked submissions and threshold unmasking shares across a round.
pub struct SmpcRoundCoordinator {
    config: SmpcRoundConfig,
    peer_pubkeys: HashMap<String, PublicKey>,
    submissions: BTreeMap<String, MaskedSubmission>,
    self_shares: HashMap<String, BTreeMap<u64, Seed32Share>>,
    pairwise_shares: HashMap<(String, String), BTreeMap<u64, Seed32Share>>,
    released_kind_per_peer: HashMap<String, SeedShareKind>,
}

impl SmpcRoundCoordinator {
    pub fn new(config: SmpcRoundConfig) -> Self {
        Self {
            config,
            peer_pubkeys: HashMap::new(),
            submissions: BTreeMap::new(),
            self_shares: HashMap::new(),
            pairwise_shares: HashMap::new(),
            released_kind_per_peer: HashMap::new(),
        }
    }

    pub fn config(&self) -> &SmpcRoundConfig {
        &self.config
    }

    /// Registers a pinned Ed25519 public key for a participant `node_id`.
    pub fn register_peer_pubkey(&mut self, node_id: impl Into<String>, pk: PublicKey) {
        self.peer_pubkeys.insert(node_id.into(), pk);
    }

    /// Verifies Ed25519 signature, field bounds, and uniqueness, then records a `MaskedSubmission`.
    pub fn submit_masked_vector(&mut self, submission: MaskedSubmission) -> PrivacyResult<()> {
        if submission.round_id != self.config.round_id {
            return Err(FederatedPrivacyError::ProtocolViolation(format!(
                "Submission round_id {} != {}",
                submission.round_id, self.config.round_id
            )));
        }
        if self
            .config
            .participant_index(&submission.sender_node_id)
            .is_none()
        {
            return Err(FederatedPrivacyError::ProtocolViolation(format!(
                "Sender {} is not a participant of round {}",
                submission.sender_node_id, self.config.round_id
            )));
        }
        if self.submissions.contains_key(&submission.sender_node_id) {
            return Err(FederatedPrivacyError::ProtocolViolation(format!(
                "Duplicate submission from {}",
                submission.sender_node_id
            )));
        }
        if submission.vector_dim != self.config.vector_dim
            || submission.masked_values.len() != self.config.vector_dim
        {
            return Err(FederatedPrivacyError::ProtocolViolation(format!(
                "Submission dimension mismatch: expected {}, got {}",
                self.config.vector_dim,
                submission.masked_values.len()
            )));
        }
        if submission.masked_values.iter().any(|&v| v >= MERSENNE_P) {
            return Err(FederatedPrivacyError::InvalidParameter(
                "Masked submission contains element >= MERSENNE_P".to_string(),
            ));
        }
        let pinned = self.peer_pubkeys.get(&submission.sender_node_id);
        submission.verify_signature(pinned)?;
        self.submissions
            .insert(submission.sender_node_id.clone(), submission);
        Ok(())
    }

    /// Returns the sorted list of participants that have submitted valid masked vectors so far.
    pub fn active_submitters(&self) -> Vec<String> {
        self.submissions.keys().cloned().collect()
    }

    /// Verifies and stores a batch of signed `UnmaskShareRelease` packets from surviving peers.
    pub fn submit_unmask_shares(&mut self, releases: &[UnmaskShareRelease]) -> PrivacyResult<()> {
        for rel in releases {
            if rel.round_id != self.config.round_id {
                return Err(FederatedPrivacyError::ProtocolViolation(format!(
                    "Unmask release round_id {} != {}",
                    rel.round_id, self.config.round_id
                )));
            }
            if self
                .config
                .participant_index(&rel.holder_node_id)
                .is_none()
            {
                return Err(FederatedPrivacyError::ProtocolViolation(format!(
                    "Unknown holder {}",
                    rel.holder_node_id
                )));
            }
            let pinned_holder = self.peer_pubkeys.get(&rel.holder_node_id);
            let pinned_owner = self.peer_pubkeys.get(&rel.envelope.owner_node);
            rel.verify_signatures(pinned_holder, pinned_owner)?;

            match rel.envelope.share_kind {
                SeedShareKind::SelfMask => {
                    let owner = &rel.envelope.owner_node;
                    if let Some(&prev) = self.released_kind_per_peer.get(owner) {
                        if prev != SeedShareKind::SelfMask {
                            return Err(FederatedPrivacyError::EquivocationDetected {
                                peer_id: owner.clone(),
                                detail: "Conflicting SelfMask and PairwiseRecovery releases"
                                    .to_string(),
                            });
                        }
                    }
                    self.released_kind_per_peer
                        .insert(owner.clone(), SeedShareKind::SelfMask);
                    self.self_shares
                        .entry(owner.clone())
                        .or_default()
                        .insert(rel.envelope.share.x, rel.envelope.share.clone());
                }
                SeedShareKind::PairwiseRecovery => {
                    let owner = rel.envelope.owner_node.clone();
                    let partner = rel.envelope.partner_node.clone().ok_or_else(|| {
                        FederatedPrivacyError::InvalidShare(
                            "PairwiseRecovery release missing partner_node".to_string(),
                        )
                    })?;
                    let dropped_target = if !self.submissions.contains_key(&owner) {
                        Some(owner.clone())
                    } else if !self.submissions.contains_key(&partner) {
                        Some(partner.clone())
                    } else {
                        None
                    };
                    let Some(d) = dropped_target else {
                        return Err(FederatedPrivacyError::EquivocationDetected {
                            peer_id: owner,
                            detail: format!(
                                "Refused pairwise recovery release between two active submitters ({}, {})",
                                rel.envelope.owner_node, partner
                            ),
                        });
                    };
                    if let Some(&prev) = self.released_kind_per_peer.get(&d) {
                        if prev != SeedShareKind::PairwiseRecovery {
                            return Err(FederatedPrivacyError::EquivocationDetected {
                                peer_id: d,
                                detail: "Conflicting SelfMask and PairwiseRecovery releases"
                                    .to_string(),
                            });
                        }
                    }
                    self.released_kind_per_peer
                        .insert(d, SeedShareKind::PairwiseRecovery);
                    self.pairwise_shares
                        .entry((owner, partner))
                        .or_default()
                        .insert(rel.envelope.share.x, rel.envelope.share.clone());
                }
            }
        }
        Ok(())
    }

    /// Reconstructs active self-masks + dropped-node pairwise masks and cancels them modulo `GF(2^61-1)`
    /// to recover the exact sum of active DP vectors without exposing any individual contribution.
    pub fn finalize_aggregate(&self) -> PrivacyResult<SmpcAggregateResult> {
        let active_count = self.submissions.len();
        if active_count < self.config.threshold {
            return Err(FederatedPrivacyError::InsufficientShares {
                required: self.config.threshold,
                provided: active_count,
            });
        }

        let active_set: BTreeSet<String> = self.submissions.keys().cloned().collect();
        let active_participants: Vec<String> = active_set.iter().cloned().collect();
        let dropped_participants: Vec<String> = self
            .config
            .participants
            .iter()
            .filter(|p| !active_set.contains(*p))
            .cloned()
            .collect();

        // Verify symmetric pairwise inclusion among active submitters.
        for (a, sub_a) in &self.submissions {
            let a_peers: BTreeSet<&str> = sub_a
                .included_pairwise_peers
                .iter()
                .map(|s| s.as_str())
                .collect();
            for (b, sub_b) in &self.submissions {
                if a == b {
                    continue;
                }
                let b_peers: BTreeSet<&str> = sub_b
                    .included_pairwise_peers
                    .iter()
                    .map(|s| s.as_str())
                    .collect();
                if a_peers.contains(b.as_str()) != b_peers.contains(a.as_str()) {
                    return Err(FederatedPrivacyError::ProtocolViolation(format!(
                        "Asymmetric pairwise mask inclusion between active peers {a} and {b}"
                    )));
                }
            }
        }

        let dim = self.config.vector_dim;
        let mut agg = vec![0u64; dim];
        for sub in self.submissions.values() {
            for (acc, &val) in agg.iter_mut().zip(sub.masked_values.iter()) {
                *acc = gf_add(*acc, val);
            }
        }

        // Remove self_mask[a] for every active submitter.
        for a in &active_participants {
            let share_map = self.self_shares.get(a).ok_or_else(|| {
                FederatedPrivacyError::InsufficientShares {
                    required: self.config.threshold,
                    provided: 0,
                }
            })?;
            let shares: Vec<Seed32Share> = share_map.values().cloned().collect();
            let self_seed = shamir_reconstruct_seed32(&shares)?;
            let self_domain = format!("self:{}:{}", self.config.round_id, a);
            let self_mask = expand_seed_to_field_vector(&self_seed, &self_domain, dim);
            for (acc, &m) in agg.iter_mut().zip(self_mask.iter()) {
                *acc = gf_sub(*acc, m);
            }
        }

        // Cancel uncancelled pairwise masks ONLY for dropped peers paired with active submitters.
        let mut reconstructed_pairs_cache: HashMap<(String, String), Vec<u64>> = HashMap::new();
        let mut reconstructed_pairwise_pairs = Vec::new();

        for (a, sub_a) in &self.submissions {
            let a_idx = self.config.participant_index(a).ok_or_else(|| {
                FederatedPrivacyError::ProtocolViolation(format!("Unknown active peer {a}"))
            })?;
            for partner in &sub_a.included_pairwise_peers {
                if active_set.contains(partner) {
                    // Active-active pairwise masks cancel identically without reconstruction!
                    continue;
                }
                let d_idx = self.config.participant_index(partner).ok_or_else(|| {
                    FederatedPrivacyError::ProtocolViolation(format!(
                        "Unknown dropped peer {partner}"
                    ))
                })?;
                let key = if a_idx < d_idx {
                    (a.clone(), partner.clone())
                } else {
                    (partner.clone(), a.clone())
                };
                if !reconstructed_pairs_cache.contains_key(&key) {
                    let share_map = self.pairwise_shares.get(&key).ok_or_else(|| {
                        FederatedPrivacyError::InsufficientShares {
                            required: self.config.threshold,
                            provided: 0,
                        }
                    })?;
                    let shares: Vec<Seed32Share> = share_map.values().cloned().collect();
                    let p_seed = shamir_reconstruct_seed32(&shares)?;
                    let pair_domain =
                        format!("pair:{}:{}:{}", self.config.round_id, key.0, key.1);
                    let p_mask = expand_seed_to_field_vector(&p_seed, &pair_domain, dim);
                    reconstructed_pairs_cache.insert(key.clone(), p_mask);
                    reconstructed_pairwise_pairs.push(key.clone());
                }
                let p_mask = &reconstructed_pairs_cache[&key];
                if a_idx < d_idx {
                    for (acc, &m) in agg.iter_mut().zip(p_mask.iter()) {
                        *acc = gf_sub(*acc, m);
                    }
                } else {
                    for (acc, &m) in agg.iter_mut().zip(p_mask.iter()) {
                        *acc = gf_add(*acc, m);
                    }
                }
            }
        }
        reconstructed_pairwise_pairs.sort();

        let aggregate_sum = decode_fixed_point_vec(&agg, self.config.fixed_point_scale);
        let denom = active_participants.len() as f64;
        let aggregate_mean = aggregate_sum.iter().map(|&v| v / denom).collect();

        Ok(SmpcAggregateResult {
            round_id: self.config.round_id.clone(),
            active_participants,
            dropped_participants,
            vector_dim: dim,
            aggregate_sum,
            aggregate_mean,
            aggregate_field_elements: agg,
            reconstructed_pairwise_pairs,
        })
    }
}

// ============================================================================
// Mesh Integration: GrpcRaftVectorNode / AstVectorPayload & Telemetry Summaries
// ============================================================================

/// Compact mesh telemetry & model-weight summary extracted from a cluster node.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MeshTelemetrySummary {
    pub node_id: String,
    pub peer_id: String,
    pub cpu_cores: f64,
    pub free_ram_mb: f64,
    pub thermal_c: f64,
    pub current_load: f64,
    pub active_tasks: f64,
    pub lancedb_record_count: f64,
    pub raft_commit_index: f64,
    pub events_pushed: f64,
    pub events_received: f64,
    pub speedup_ratio: f64,
    pub local_weights: Vec<f64>,
}

impl MeshTelemetrySummary {
    /// Builds a `MeshTelemetrySummary` from live `GrpcNodeStatus`, optional `NodeTelemetryState`,
    /// optional `proto::AstVectorPayload`, and extra local gradient/weight coordinates.
    pub fn from_mesh_components(
        status: &GrpcNodeStatus,
        telemetry: Option<&NodeTelemetryState>,
        ast_payload: Option<&proto::AstVectorPayload>,
        extra_weights: &[f64],
    ) -> Self {
        let mut weights = Vec::new();
        if let Some(ap) = ast_payload {
            weights.extend(ap.embedding.iter().map(|&v| v as f64));
        }
        weights.extend_from_slice(extra_weights);
        Self {
            node_id: status.node_id.clone(),
            peer_id: status.peer_id.clone(),
            cpu_cores: telemetry.map(|t| t.cpu_cores as f64).unwrap_or(0.0),
            free_ram_mb: telemetry.map(|t| t.free_ram_mb as f64).unwrap_or(0.0),
            thermal_c: telemetry.map(|t| t.thermal_c).unwrap_or(0.0),
            current_load: telemetry.map(|t| t.current_load).unwrap_or(0.0),
            active_tasks: telemetry.map(|t| t.active_tasks as f64).unwrap_or(0.0),
            lancedb_record_count: status.lancedb_record_count as f64,
            raft_commit_index: status.commit_index as f64,
            events_pushed: status.events_pushed as f64,
            events_received: status.events_received as f64,
            speedup_ratio: ast_payload.map(|ap| ap.speedup_ratio).unwrap_or(1.0),
            local_weights: weights,
        }
    }

    /// Converts scalar telemetry + weight vector into a flat numeric feature vector.
    pub fn to_feature_vector(&self) -> Vec<f64> {
        let mut v = Vec::with_capacity(10 + self.local_weights.len());
        v.push(self.cpu_cores);
        v.push(self.free_ram_mb);
        v.push(self.thermal_c);
        v.push(self.current_load);
        v.push(self.active_tasks);
        v.push(self.lancedb_record_count);
        v.push(self.raft_commit_index);
        v.push(self.events_pushed);
        v.push(self.events_received);
        v.push(self.speedup_ratio);
        v.extend_from_slice(&self.local_weights);
        v
    }
}

/// Signed DP-privatized mesh telemetry & weight bundle ready for SMPC or gRPC Raft replication.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PrivatizedMeshBundle {
    pub node_id: String,
    pub peer_id: String,
    pub pubkey_proto: Vec<u8>,
    pub clipped_l2_norm: f64,
    pub sigma: f64,
    pub epsilon_spent: f64,
    pub delta: f64,
    pub dp_vector: Vec<f64>,
    pub privatized_ast_payload: Option<PrivatizedAstVectorRecord>,
    pub timestamp_ms: u64,
    pub ed25519_signature: Vec<u8>,
}

/// JSON-serializable mirror of a DP-sanitized `proto::AstVectorPayload`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PrivatizedAstVectorRecord {
    pub path_id: String,
    pub optimization_pass: String,
    pub privatized_speedup_ratio: f64,
    pub privatized_embedding: Vec<f32>,
    pub partition: String,
    pub source_node_id: String,
    pub timestamp_ms: u64,
}

impl PrivatizedMeshBundle {
    fn canonical_signable_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256 + self.dp_vector.len() * 8);
        write_len_bytes(&mut buf, self.node_id.as_bytes());
        write_len_bytes(&mut buf, self.peer_id.as_bytes());
        write_len_bytes(&mut buf, &self.pubkey_proto);
        buf.extend_from_slice(&self.clipped_l2_norm.to_bits().to_le_bytes());
        buf.extend_from_slice(&self.sigma.to_bits().to_le_bytes());
        buf.extend_from_slice(&self.epsilon_spent.to_bits().to_le_bytes());
        buf.extend_from_slice(&self.delta.to_bits().to_le_bytes());
        buf.extend_from_slice(&(self.dp_vector.len() as u32).to_le_bytes());
        for &v in &self.dp_vector {
            buf.extend_from_slice(&v.to_bits().to_le_bytes());
        }
        buf.extend_from_slice(&self.timestamp_ms.to_le_bytes());
        buf
    }

    pub fn verify_signature(&self, pinned_key: Option<&PublicKey>) -> PrivacyResult<PublicKey> {
        verify_domain_bytes(
            DOMAIN_TELEMETRY_BUNDLE,
            &self.canonical_signable_bytes(),
            &self.peer_id,
            &self.pubkey_proto,
            &self.ed25519_signature,
            pinned_key,
        )
    }

    /// Converts the DP-sanitized AST payload (if present) into an `AstOptimizationProposal`
    /// for Raft consensus replication across `GrpcRaftVectorNode`.
    pub fn into_ast_proposal(&self) -> Option<AstOptimizationProposal> {
        self.privatized_ast_payload
            .as_ref()
            .map(|ap| AstOptimizationProposal {
                path_id: ap.path_id.clone(),
                ast_pattern: format!("dp_sanitized:{}", ap.optimization_pass),
                optimization_pass: ap.optimization_pass.clone(),
                speedup_ratio: ap.privatized_speedup_ratio,
                embedding: Some(ap.privatized_embedding.clone()),
                partition: ap.partition.clone(),
                source_node_id: Some(ap.source_node_id.clone()),
                timestamp_ms: Some(ap.timestamp_ms),
            })
    }
}

/// Synchronously clips, perturbs, accounts RDP budget, and Ed25519-signs a `MeshTelemetrySummary`
/// and optional `proto::AstVectorPayload`.
pub fn privatize_telemetry_summary_with_identity(
    identity: &NodeIdentity,
    summary: &MeshTelemetrySummary,
    ast_payload: Option<&proto::AstVectorPayload>,
    mechanism: &GaussianMechanism,
    accountant: &mut RdpPrivacyAccountant,
    sampling_rate_q: f64,
) -> Result<PrivatizedMeshBundle> {
    let raw_vec = summary.to_feature_vector();
    let clipped = try_l2_clip_vector(&raw_vec, mechanism.max_l2_norm)?;
    let clipped_norm = l2_norm(&clipped);
    let (dp_vector, epsilon_spent) =
        mechanism.perturb_and_account(&raw_vec, accountant, sampling_rate_q)?;

    let privatized_ast_payload = ast_payload.map(|ap| {
        let emb_len = ap.embedding.len();
        let dp_emb: Vec<f32> = dp_vector[10..10 + emb_len]
            .iter()
            .map(|&v| v as f32)
            .collect();
        PrivatizedAstVectorRecord {
            path_id: format!("dp-{}", ap.path_id),
            optimization_pass: ap.optimization_pass.clone(),
            privatized_speedup_ratio: dp_vector[9],
            privatized_embedding: dp_emb,
            partition: ap.partition.clone(),
            source_node_id: summary.node_id.clone(),
            timestamp_ms: now_epoch_ms(),
        }
    });

    let mut bundle = PrivatizedMeshBundle {
        node_id: summary.node_id.clone(),
        peer_id: identity.peer_id_string(),
        pubkey_proto: identity.public_key().encode_protobuf(),
        clipped_l2_norm: clipped_norm,
        sigma: mechanism.sigma,
        epsilon_spent,
        delta: accountant.target_delta(),
        dp_vector,
        privatized_ast_payload,
        timestamp_ms: now_epoch_ms(),
        ed25519_signature: Vec::new(),
    };
    bundle.ed25519_signature = sign_domain_bytes(
        identity,
        DOMAIN_TELEMETRY_BUNDLE,
        &bundle.canonical_signable_bytes(),
    )?;
    Ok(bundle)
}

/// Async integration helper reading live state from a `GrpcRaftVectorNode`, combining optional
/// `NodeTelemetryState`, `proto::AstVectorPayload`, and extra weights, enforcing RDP budget,
/// applying L2 clipping + Gaussian perturbation, and signing the resulting `PrivatizedMeshBundle`.
pub async fn privatize_telemetry_and_weights_for_mesh(
    node: &GrpcRaftVectorNode,
    telemetry: Option<&NodeTelemetryState>,
    ast_payload: Option<&proto::AstVectorPayload>,
    extra_weights: &[f64],
    mechanism: &GaussianMechanism,
    accountant: &mut RdpPrivacyAccountant,
    sampling_rate_q: f64,
) -> Result<PrivatizedMeshBundle> {
    let status = node.status().await;
    let summary =
        MeshTelemetrySummary::from_mesh_components(&status, telemetry, ast_payload, extra_weights);
    privatize_telemetry_summary_with_identity(
        node.identity(),
        &summary,
        ast_payload,
        mechanism,
        accountant,
        sampling_rate_q,
    )
}
