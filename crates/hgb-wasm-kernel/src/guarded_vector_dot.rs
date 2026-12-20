//! Capability-Token & Linear-Memory Bounds Guard for High-Speed Wasm Vector Kernels.
//!
//! Enforces explicit BLAKE3-verified capability tokens and overflow-checked linear memory
//! bounds assertions prior to any vector dot-product or SIMD read/write inside Wasm guests.

use std::time::{SystemTime, UNIX_EPOCH};

/// Explicit least-privilege capability token authorizing bounded Wasm linear-memory access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmCapabilityToken {
    pub tenant_id: String,
    pub allowed_mem_start: usize,
    pub allowed_mem_end: usize,
    pub max_elements: usize,
    pub allow_read: bool,
    pub allow_write: bool,
    pub expires_at_unix_s: u64,
    pub signature_hex: String,
}

impl WasmCapabilityToken {
    /// Mints a BLAKE3-authenticated capability token bound to `[allowed_mem_start, allowed_mem_end)`.
    pub fn issue(
        secret: &[u8],
        tenant_id: impl Into<String>,
        allowed_mem_start: usize,
        allowed_mem_end: usize,
        max_elements: usize,
        allow_read: bool,
        allow_write: bool,
        ttl_secs: u64,
    ) -> Result<Self, String> {
        if allowed_mem_end <= allowed_mem_start {
            return Err("Invalid capability range: end must exceed start".to_string());
        }
        let tenant_id = tenant_id.into();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let expires_at_unix_s = now.saturating_add(ttl_secs.max(1));
        let sig = Self::compute_mac(
            secret,
            &tenant_id,
            allowed_mem_start,
            allowed_mem_end,
            max_elements,
            allow_read,
            allow_write,
            expires_at_unix_s,
        );
        Ok(Self {
            tenant_id,
            allowed_mem_start,
            allowed_mem_end,
            max_elements,
            allow_read,
            allow_write,
            expires_at_unix_s,
            signature_hex: sig,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn compute_mac(
        secret: &[u8],
        tenant_id: &str,
        start: usize,
        end: usize,
        max_elements: usize,
        allow_read: bool,
        allow_write: bool,
        expires_at_unix_s: u64,
    ) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(secret);
        hasher.update(b"|hgb-wasm-cap-v1|");
        hasher.update(tenant_id.as_bytes());
        hasher.update(&start.to_le_bytes());
        hasher.update(&end.to_le_bytes());
        hasher.update(&max_elements.to_le_bytes());
        hasher.update(&[allow_read as u8, allow_write as u8]);
        hasher.update(&expires_at_unix_s.to_le_bytes());
        hasher.finalize().to_hex().to_string()
    }

    /// Constant-time MAC verification + expiry check.
    pub fn verify(&self, secret: &[u8], now_unix_s: u64) -> Result<(), String> {
        if now_unix_s > self.expires_at_unix_s {
            return Err("Wasm capability token expired".to_string());
        }
        let expected = Self::compute_mac(
            secret,
            &self.tenant_id,
            self.allowed_mem_start,
            self.allowed_mem_end,
            self.max_elements,
            self.allow_read,
            self.allow_write,
            self.expires_at_unix_s,
        );
        if expected.len() != self.signature_hex.len() {
            return Err("Invalid Wasm capability signature length".to_string());
        }
        let mut diff = 0u8;
        for (a, b) in expected.bytes().zip(self.signature_hex.bytes()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err("Wasm capability token signature mismatch".to_string());
        }
        Ok(())
    }
}

/// Verifies alignment, overflow safety, capability bounds, and linear-memory limits for an `f32` slice.
pub fn checked_f32_slice_bounds(
    mem_len: usize,
    token: &WasmCapabilityToken,
    secret: &[u8],
    offset: usize,
    elem_count: usize,
    require_write: bool,
) -> Result<(usize, usize), String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    token.verify(secret, now)?;
    if require_write && !token.allow_write {
        return Err("Capability denied: write access required".to_string());
    }
    if !require_write && !token.allow_read {
        return Err("Capability denied: read access required".to_string());
    }
    if elem_count == 0 || elem_count > token.max_elements {
        return Err(format!(
            "Element count {elem_count} out of capability bounds [1, {}]",
            token.max_elements
        ));
    }
    if offset & 3 != 0 {
        return Err(format!("Unaligned f32 linear memory offset: {offset}"));
    }
    let byte_len = elem_count
        .checked_mul(4)
        .ok_or_else(|| "Byte length overflow".to_string())?;
    let end = offset
        .checked_add(byte_len)
        .ok_or_else(|| "Linear memory range overflow".to_string())?;
    if end > mem_len {
        return Err(format!(
            "Out-of-bounds linear memory access: [{offset}, {end}) > mem_len={mem_len}"
        ));
    }
    if offset < token.allowed_mem_start || end > token.allowed_mem_end {
        return Err(format!(
            "Capability range violation: [{offset}, {end}) outside [{}, {})",
            token.allowed_mem_start, token.allowed_mem_end
        ));
    }
    Ok((offset, end))
}

/// Computes a capability-guarded, bounds-checked `f32` vector dot product inside Wasm linear memory.
pub fn checked_vector_dot_product(
    linear_mem: &[u8],
    token: &WasmCapabilityToken,
    secret: &[u8],
    offset_a: usize,
    offset_b: usize,
    elem_count: usize,
) -> Result<f32, String> {
    let (start_a, end_a) =
        checked_f32_slice_bounds(linear_mem.len(), token, secret, offset_a, elem_count, false)?;
    let (start_b, end_b) =
        checked_f32_slice_bounds(linear_mem.len(), token, secret, offset_b, elem_count, false)?;

    let slice_a = &linear_mem[start_a..end_a];
    let slice_b = &linear_mem[start_b..end_b];
    let mut acc: f64 = 0.0;
    for i in 0..elem_count {
        let off = i * 4;
        let a = f32::from_le_bytes(slice_a[off..off + 4].try_into().unwrap());
        let b = f32::from_le_bytes(slice_b[off..off + 4].try_into().unwrap());
        if !a.is_finite() || !b.is_finite() {
            return Err(format!("Non-finite vector component detected at index {i}"));
        }
        acc += (a as f64) * (b as f64);
    }
    let out = acc as f32;
    if !out.is_finite() {
        return Err("Vector dot product overflowed to non-finite value".to_string());
    }
    Ok(out)
}

/// Immutable, reference-counted zero-copy memory view shared safely across Wasm/Host borders.
#[derive(Debug, Clone)]
pub struct GuardedZeroCopyView {
    backing: std::sync::Arc<[u8]>,
    offset: usize,
    len: usize,
    alignment: usize,
}

impl GuardedZeroCopyView {
    /// Seals raw bytes into an immutable `Arc<[u8]>` view validated against capability bounds.
    pub fn seal_from_slice(
        data: &[u8],
        token: &WasmCapabilityToken,
        secret: &[u8],
        offset: usize,
        len: usize,
        alignment: usize,
    ) -> Result<Self, String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        token.verify(secret, now)?;
        if !token.allow_read {
            return Err("Capability token denies read access for zero-copy view".to_string());
        }
        if alignment == 0 || !alignment.is_power_of_two() || (offset & (alignment - 1)) != 0 {
            return Err(format!("Invalid offset {offset} for required alignment {alignment}"));
        }
        let end = offset
            .checked_add(len)
            .ok_or_else(|| "Zero-copy view offset + len overflow".to_string())?;
        if end > data.len() {
            return Err(format!("Zero-copy view [{offset}..{end}) exceeds backing length {}", data.len()));
        }
        if offset < token.allowed_mem_start || end > token.allowed_mem_end {
            return Err("Zero-copy view outside capability-authorized bounds".to_string());
        }
        Ok(Self {
            backing: std::sync::Arc::from(data),
            offset,
            len,
            alignment,
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.backing[self.offset..self.offset + self.len]
    }

    pub fn ref_count(&self) -> usize {
        std::sync::Arc::strong_count(&self.backing)
    }

    pub fn alignment(&self) -> usize {
        self.alignment
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_f32s(vals: &[f32]) -> Vec<u8> {
        let mut out = Vec::with_capacity(vals.len() * 4);
        for v in vals {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out
    }

    #[test]
    fn test_capability_guarded_vector_dot_and_oob_rejection() {
        let secret = b"hagibis-wasm-cap-test-secret";
        let mut mem = vec![0u8; 256];
        let a = encode_f32s(&[1.0, 2.0, 3.0, 4.0]);
        let b = encode_f32s(&[5.0, 6.0, 7.0, 8.0]);
        mem[16..32].copy_from_slice(&a);
        mem[64..80].copy_from_slice(&b);

        let tok = WasmCapabilityToken::issue(secret, "tenant-a", 16, 128, 16, true, false, 60).unwrap();
        let dot = checked_vector_dot_product(&mem, &tok, secret, 16, 64, 4).unwrap();
        assert!((dot - 70.0).abs() < 1e-5);

        // Out-of-capability-range read rejected
        assert!(checked_vector_dot_product(&mem, &tok, secret, 16, 120, 4).is_err());
        // Unaligned offset rejected
        assert!(checked_vector_dot_product(&mem, &tok, secret, 18, 64, 4).is_err());
        // Tampered secret rejected
        assert!(checked_vector_dot_product(&mem, &tok, b"wrong-secret", 16, 64, 4).is_err());
        // Write capability denied for read-only token
        assert!(checked_f32_slice_bounds(mem.len(), &tok, secret, 16, 4, true).is_err());
        // Non-finite vector component rejected
        mem[16..20].copy_from_slice(&f32::NAN.to_le_bytes());
        assert!(checked_vector_dot_product(&mem, &tok, secret, 16, 64, 4).is_err());
    }
}
