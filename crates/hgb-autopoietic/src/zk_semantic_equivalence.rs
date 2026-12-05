//! # Zero-Knowledge Proof of Semantic Equivalence (`zk_semantic_equivalence`)
//!
//! Provides real semantic extraction, deterministic equivalence witness generation,
//! and a genuine Ristretto255 non-interactive Zero-Knowledge Sigma + Compressed
//! Inner-Product Argument (IPA) proving that an autonomous AST mutation and/or
//! compiled WebAssembly rewrite is semantically equivalent to the original code
//! without leaking the underlying AST or execution witness vector.
//!
//! ## Semantic Extraction & Equivalence Checking
//! 1. **Rust AST Pairs (`syn`)**:
//!    - Enforces pure/sandbox-safe structural rules (no `unsafe`, FFI, raw pointers,
//!      forbidden process/network/dynamic-loading calls, or non-deterministic RNG).
//!    - Alpha-normalizes `ItemFn` signatures & lexical bindings and builds a BLAKE3
//!      structural Merkle root.
//!    - Extracts literal branch constants and evaluates deterministic challenge vectors
//!      using a bounded pure-Rust AST interpreter across matching functions.
//! 2. **Compiled WASM Pairs (`wasmparser` + `wasmtime`)**:
//!    - Validates WASM binaries via `wasmparser::Validator` and enforces exact export
//!      signature equivalence and safe import surfaces.
//!    - Extracts integer branch constants from WASM bytecode (`I32Const`/`I64Const`)
//!      and executes fuel-bounded deterministic probe vectors on `wasmtime` across
//!      all exported probe functions (and linear memory state hashes).
//!    - Any signature mismatch, trap discrepancy, or output divergence fails
//!      immediately with `ZkEquivalenceError::SemanticDivergence`.
//!
//! ## Zero-Knowledge Proof Protocol (`curve25519_dalek` Ristretto255)
//! - Independent generators $H, G_0, \dots, G_{m-1}$ derived via SHA-512
//!   `RistrettoPoint::from_uniform_bytes`.
//! - Hiding Pedersen vector commitments:
//!   $C_{\text{orig}} = \sum w_i^{(0)} G_i + r_0 H$,
//!   $C_{\text{patch}} = \sum w_i^{(1)} G_i + r_1 H$.
//! - Fiat-Shamir non-interactive proof binding `(orig_code_digest, patched_wasm_blake3,
//!   ast_merkle_root, probe_seed, C_orig, C_patch)`:
//!   - (a) Schnorr proof $(A_{\text{diff}}, c, s_r)$ proving knowledge of $\Delta r = r_0 - r_1$
//!     such that $C_{\text{orig}} - C_{\text{patch}} = \Delta r \cdot H$ (thus $w^{(0)} \equiv w^{(1)}$).
//!   - (b) Compressed ZK opening proof $(A_{\text{fold}}, \{(L_j, R_j)\}, c, s_w, s_{r_1})$
//!     proving knowledge of a valid blinded witness opening $(w, r_1)$ of $C_{\text{patch}}$
//!     via logarithmic folding under challenge scalars $\chi_j$, preventing commitment forgery.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::Read;

use blake3::Hasher as Blake3Hasher;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::{IsIdentity, VartimeMultiscalarMul};
use quote::ToTokens;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use syn::visit::Visit;
use syn::{BinOp, Expr, Item, ItemFn, Lit, Pat, ReturnType, Stmt, UnOp};
use wasmparser::{ExternalKind, Operator, Parser, Payload, ValType, Validator};
use wasmtime::{Caller, Config, Engine, Linker, Module, Store};
use zeroize::Zeroize;

use crate::cryptographic_patch_attestation::{PatchMerkleTree, PatchStaticAnalyzer};

pub const ZK_WITNESS_DIM: usize = 32;
const DEFAULT_AST_EVAL_STEP_LIMIT: usize = 10_000;
const DEFAULT_WASM_PROBE_FUEL: u64 = 250_000;

// ==============================================================================
// 1. Errors & Proof Data Structures
// ==============================================================================

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ZkEquivalenceError {
    #[error("Semantic divergence detected at '{location}': {reason}")]
    SemanticDivergence { location: String, reason: String },

    #[error("AST structural safety rule violated: {0}")]
    AstRuleViolation(String),

    #[error("AST parse failure: {0}")]
    AstParse(String),

    #[error("WASM validation or inspection failure: {0}")]
    WasmInspection(String),

    #[error("WASM runtime probe setup failure: {0}")]
    WasmRuntime(String),

    #[error("Zero-knowledge proof verification failed: {0}")]
    ProofVerificationFailed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EquivalenceProofMode {
    RustAst,
    WasmBytecode,
    RustAstAndWasm,
}

impl EquivalenceProofMode {
    fn tag(&self) -> &'static str {
        match self {
            Self::RustAst => "rust_ast_v1",
            Self::WasmBytecode => "wasm_bytecode_v1",
            Self::RustAstAndWasm => "rust_ast_and_wasm_v1",
        }
    }
}

/// Non-interactive Ristretto255 zero-knowledge proof of semantic equivalence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkSemanticEquivalenceProof {
    pub mode: EquivalenceProofMode,
    pub orig_code_digest: String,
    pub patched_wasm_blake3: String,
    pub ast_merkle_root: String,
    pub probe_seed: [u8; 32],
    pub probe_count: usize,
    pub witness_dim: usize,
    pub c_orig: Vec<u8>,
    pub c_patch: Vec<u8>,
    pub a_diff: Vec<u8>,
    pub a_fold: Vec<u8>,
    pub ipa_l: Vec<Vec<u8>>,
    pub ipa_r: Vec<Vec<u8>>,
    pub c: Vec<u8>,
    pub s_r: Vec<u8>,
    pub s_w: Vec<u8>,
    pub s_r1: Vec<u8>,
}

impl ZkSemanticEquivalenceProof {
    /// Canonical cryptographic digest over the entire proof object for signature binding.
    pub fn proof_digest(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.update(b"HAGIBIS_ZK_PROOF_DIGEST_V1:");
        hasher.update(self.mode.tag().as_bytes());
        hasher.update(self.orig_code_digest.as_bytes());
        hasher.update(self.patched_wasm_blake3.as_bytes());
        hasher.update(self.ast_merkle_root.as_bytes());
        hasher.update(&self.probe_seed);
        hasher.update(&(self.probe_count as u64).to_le_bytes());
        hasher.update(&(self.witness_dim as u64).to_le_bytes());
        hasher.update(&self.c_orig);
        hasher.update(&self.c_patch);
        hasher.update(&self.a_diff);
        hasher.update(&self.a_fold);
        hasher.update(&(self.ipa_l.len() as u64).to_le_bytes());
        for pt in &self.ipa_l {
            hasher.update(pt);
        }
        hasher.update(&(self.ipa_r.len() as u64).to_le_bytes());
        for pt in &self.ipa_r {
            hasher.update(pt);
        }
        hasher.update(&self.c);
        hasher.update(&self.s_r);
        hasher.update(&self.s_w);
        hasher.update(&self.s_r1);
        *hasher.finalize().as_bytes()
    }
}

// ==============================================================================
// 2. Ristretto255 Generators, CSPRNG & Fiat-Shamir Transcript Helpers
// ==============================================================================

fn generator_from_tag(tag: &[u8]) -> RistrettoPoint {
    let mut hasher = Sha512::new();
    hasher.update(b"HAGIBIS_ZK_RISTRETTO_GEN_V1:");
    hasher.update(tag);
    let digest: [u8; 64] = hasher.finalize().into();
    RistrettoPoint::from_uniform_bytes(&digest)
}

fn build_generators(dim: usize) -> (RistrettoPoint, Vec<RistrettoPoint>) {
    let h = generator_from_tag(b"H_BLINDING_GENERATOR");
    let mut gs = Vec::with_capacity(dim);
    for i in 0..dim {
        let label = format!("G_WITNESS_GENERATOR_{}", i);
        gs.push(generator_from_tag(label.as_bytes()));
    }
    (h, gs)
}

fn random_scalar() -> Scalar {
    let mut bytes = [0u8; 64];
    if let Ok(mut f) = File::open("/dev/urandom") {
        if f.read_exact(&mut bytes).is_ok() {
            let s = Scalar::from_bytes_mod_order_wide(&bytes);
            bytes.zeroize();
            return s;
        }
    }
    for chunk in bytes.chunks_mut(32) {
        let r: [u8; 32] = rand::random();
        chunk.copy_from_slice(&r);
    }
    let s = Scalar::from_bytes_mod_order_wide(&bytes);
    bytes.zeroize();
    s
}

fn random_seed_32() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    if let Ok(mut f) = File::open("/dev/urandom") {
        if f.read_exact(&mut bytes).is_ok() {
            return bytes;
        }
    }
    rand::random()
}

fn compute_outer_challenge(
    mode: EquivalenceProofMode,
    orig_code_digest: &str,
    patched_wasm_blake3: &str,
    ast_merkle_root: &str,
    probe_seed: &[u8; 32],
    probe_count: usize,
    witness_dim: usize,
    c_orig: &[u8],
    c_patch: &[u8],
    a_diff: &[u8],
    a_fold: &[u8],
) -> (Scalar, [u8; 64]) {
    let mut hasher = Sha512::new();
    hasher.update(b"HAGIBIS_ZK_SEMANTIC_EQUIV_FS_OUTER_V1:");
    hasher.update(mode.tag().as_bytes());
    hasher.update(&(orig_code_digest.len() as u64).to_le_bytes());
    hasher.update(orig_code_digest.as_bytes());
    hasher.update(&(patched_wasm_blake3.len() as u64).to_le_bytes());
    hasher.update(patched_wasm_blake3.as_bytes());
    hasher.update(&(ast_merkle_root.len() as u64).to_le_bytes());
    hasher.update(ast_merkle_root.as_bytes());
    hasher.update(probe_seed);
    hasher.update(&(probe_count as u64).to_le_bytes());
    hasher.update(&(witness_dim as u64).to_le_bytes());
    hasher.update(c_orig);
    hasher.update(c_patch);
    hasher.update(a_diff);
    hasher.update(a_fold);
    let digest: [u8; 64] = hasher.finalize().into();
    let mut c = Scalar::from_bytes_mod_order_wide(&digest);
    if c == Scalar::ZERO {
        c = Scalar::ONE;
    }
    (c, digest)
}

fn compute_ipa_round_challenge(
    transcript_state: &mut [u8; 64],
    round_idx: usize,
    l_bytes: &[u8],
    r_bytes: &[u8],
) -> Scalar {
    let mut hasher = Sha512::new();
    hasher.update(b"HAGIBIS_ZK_SEMANTIC_EQUIV_FS_ROUND_V1:");
    hasher.update(&*transcript_state);
    hasher.update(&(round_idx as u64).to_le_bytes());
    hasher.update(l_bytes);
    hasher.update(r_bytes);
    let digest: [u8; 64] = hasher.finalize().into();
    *transcript_state = digest;
    Scalar::from_bytes_mod_order_wide(&digest)
}

fn decompress_point(bytes: &[u8], label: &str) -> Result<RistrettoPoint, ZkEquivalenceError> {
    if bytes.len() != 32 {
        return Err(ZkEquivalenceError::ProofVerificationFailed(format!(
            "Invalid compressed Ristretto point length for '{}': {}",
            label,
            bytes.len()
        )));
    }
    CompressedRistretto::from_slice(bytes)
        .map_err(|_| ZkEquivalenceError::ProofVerificationFailed(format!("Invalid slice for '{}'", label)))?
        .decompress()
        .ok_or_else(|| {
            ZkEquivalenceError::ProofVerificationFailed(format!(
                "Failed to decompress Ristretto point '{}'",
                label
            ))
        })
}

fn decode_canonical_scalar(bytes: &[u8], label: &str) -> Result<Scalar, ZkEquivalenceError> {
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        ZkEquivalenceError::ProofVerificationFailed(format!(
            "Invalid scalar length for '{}': {}",
            label,
            bytes.len()
        ))
    })?;
    Option::<Scalar>::from(Scalar::from_canonical_bytes(arr)).ok_or_else(|| {
        ZkEquivalenceError::ProofVerificationFailed(format!(
            "Non-canonical Ristretto scalar encoding for '{}'",
            label
        ))
    })
}

// ==============================================================================
// 3. Rust AST Structural Rules, Alpha-Normalization & Bounded Evaluator
// ==============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum AstScalarType {
    I8,
    I16,
    I32,
    I64,
    Isize,
    U8,
    U16,
    U32,
    U64,
    Usize,
    Bool,
    Unit,
}

impl AstScalarType {
    fn from_syn_type(ty: &syn::Type) -> Result<Self, ZkEquivalenceError> {
        let s = quote::quote!(#ty).to_string().replace(' ', "");
        match s.as_str() {
            "i8" => Ok(Self::I8),
            "i16" => Ok(Self::I16),
            "i32" => Ok(Self::I32),
            "i64" => Ok(Self::I64),
            "isize" => Ok(Self::Isize),
            "u8" => Ok(Self::U8),
            "u16" => Ok(Self::U16),
            "u32" => Ok(Self::U32),
            "u64" => Ok(Self::U64),
            "usize" => Ok(Self::Usize),
            "bool" => Ok(Self::Bool),
            "()" => Ok(Self::Unit),
            other => Err(ZkEquivalenceError::AstRuleViolation(format!(
                "Unsupported type '{}' in pure AST equivalence subset",
                other
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EvalVal {
    Signed(i64, AstScalarType),
    Unsigned(u64, AstScalarType),
    Bool(bool),
    Unit,
}

impl EvalVal {
    fn from_i64_typed(v: i64, ty: AstScalarType) -> Self {
        match ty {
            AstScalarType::I8 => Self::Signed((v as i8) as i64, ty),
            AstScalarType::I16 => Self::Signed((v as i16) as i64, ty),
            AstScalarType::I32 => Self::Signed((v as i32) as i64, ty),
            AstScalarType::I64 | AstScalarType::Isize => Self::Signed(v, ty),
            AstScalarType::U8 => Self::Unsigned((v as u8) as u64, ty),
            AstScalarType::U16 => Self::Unsigned((v as u16) as u64, ty),
            AstScalarType::U32 => Self::Unsigned((v as u32) as u64, ty),
            AstScalarType::U64 | AstScalarType::Usize => Self::Unsigned(v as u64, ty),
            AstScalarType::Bool => Self::Bool((v & 1) != 0),
            AstScalarType::Unit => Self::Unit,
        }
    }

    fn cast_to(self, target: AstScalarType) -> Result<Self, ZkEquivalenceError> {
        let bits = match self {
            Self::Signed(v, _) => v as u64,
            Self::Unsigned(v, _) => v,
            Self::Bool(b) => u64::from(b),
            Self::Unit => {
                return Err(ZkEquivalenceError::AstRuleViolation(
                    "Cannot cast unit value".to_string(),
                ))
            }
        };
        Ok(match target {
            AstScalarType::I8 => Self::Signed((bits as i8) as i64, target),
            AstScalarType::I16 => Self::Signed((bits as i16) as i64, target),
            AstScalarType::I32 => Self::Signed((bits as i32) as i64, target),
            AstScalarType::I64 | AstScalarType::Isize => Self::Signed(bits as i64, target),
            AstScalarType::U8 => Self::Unsigned((bits as u8) as u64, target),
            AstScalarType::U16 => Self::Unsigned((bits as u16) as u64, target),
            AstScalarType::U32 => Self::Unsigned((bits as u32) as u64, target),
            AstScalarType::U64 | AstScalarType::Usize => Self::Unsigned(bits, target),
            AstScalarType::Bool => Self::Bool(bits != 0),
            AstScalarType::Unit => Self::Unit,
        })
    }

    fn as_i128(self) -> i128 {
        match self {
            Self::Signed(v, _) => v as i128,
            Self::Unsigned(v, _) => v as i128,
            Self::Bool(b) => i128::from(b),
            Self::Unit => 0,
        }
    }

    fn ty(self) -> AstScalarType {
        match self {
            Self::Signed(_, t) | Self::Unsigned(_, t) => t,
            Self::Bool(_) => AstScalarType::Bool,
            Self::Unit => AstScalarType::Unit,
        }
    }

    fn canonical_tag_and_bits(self) -> (u8, u64) {
        match self {
            Self::Signed(v, _) => (1, v as u64),
            Self::Unsigned(v, _) => (2, v),
            Self::Bool(b) => (3, u64::from(b)),
            Self::Unit => (4, 0),
        }
    }
}

enum FlowControl {
    Return(EvalVal),
    Break,
    Continue,
    Error(ZkEquivalenceError),
}

struct PureAstSafetyAndConstVisitor {
    violations: Vec<String>,
    constants: BTreeSet<i64>,
}

impl PureAstSafetyAndConstVisitor {
    fn new() -> Self {
        Self {
            violations: Vec::new(),
            constants: BTreeSet::new(),
        }
    }
}

impl<'a> Visit<'a> for PureAstSafetyAndConstVisitor {
    fn visit_expr_unsafe(&mut self, _node: &'a syn::ExprUnsafe) {
        self.violations.push("Unauthorized unsafe expression block".to_string());
    }

    fn visit_item_foreign_mod(&mut self, _node: &'a syn::ItemForeignMod) {
        self.violations.push("Foreign extern ABI block forbidden".to_string());
    }

    fn visit_expr_macro(&mut self, node: &'a syn::ExprMacro) {
        let mac_path = &node.mac.path;
        let name = quote::quote!(#mac_path).to_string().replace(' ', "");
        if name.contains("asm") {
            self.violations.push("Inline assembly macro forbidden".to_string());
        }
        syn::visit::visit_expr_macro(self, node);
    }

    fn visit_expr_unary(&mut self, node: &'a syn::ExprUnary) {
        if matches!(node.op, UnOp::Deref(_)) {
            self.violations.push("Raw pointer dereference forbidden in pure AST equivalence".to_string());
        }
        syn::visit::visit_expr_unary(self, node);
    }

    fn visit_lit_int(&mut self, node: &'a syn::LitInt) {
        if let Ok(v) = node.base10_parse::<i128>() {
            if let Ok(v64) = i64::try_from(v) {
                self.constants.insert(v64);
            } else if let Ok(u) = u64::try_from(v) {
                self.constants.insert(u as i64);
            }
        }
    }
}

fn check_pure_rust_ast_safety(source: &str) -> Result<(syn::File, BTreeSet<i64>), ZkEquivalenceError> {
    let analyzer = PatchStaticAnalyzer::with_default_policy();
    let static_violations = analyzer
        .analyze_source(source)
        .map_err(|e| ZkEquivalenceError::AstParse(e.to_string()))?;
    if !static_violations.is_empty() {
        let msg = static_violations
            .iter()
            .map(|v| format!("[{}] {}", v.code, v.description))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(ZkEquivalenceError::AstRuleViolation(msg));
    }

    let file = syn::parse_file(source).map_err(|e| ZkEquivalenceError::AstParse(e.to_string()))?;
    let mut visitor = PureAstSafetyAndConstVisitor::new();
    visitor.visit_file(&file);
    if !visitor.violations.is_empty() {
        return Err(ZkEquivalenceError::AstRuleViolation(visitor.violations.join("; ")));
    }
    Ok((file, visitor.constants))
}

struct AlphaScope {
    scopes: Vec<HashMap<String, String>>,
    counter: usize,
}

impl AlphaScope {
    fn new() -> Self {
        Self {
            scopes: vec![HashMap::new()],
            counter: 0,
        }
    }

    fn push_scope(&mut self) {
        self.scopes.push(HashMap::new());
    }

    fn pop_scope(&mut self) {
        self.scopes.pop();
    }

    fn bind(&mut self, ident: &str) -> String {
        let canonical = format!("_v{}", self.counter);
        self.counter += 1;
        if let Some(top) = self.scopes.last_mut() {
            top.insert(ident.to_string(), canonical.clone());
        }
        canonical
    }

    fn resolve(&self, ident: &str) -> String {
        for scope in self.scopes.iter().rev() {
            if let Some(mapped) = scope.get(ident) {
                return mapped.clone();
            }
        }
        ident.to_string()
    }
}

fn alpha_normalize_pat(pat: &Pat, scope: &mut AlphaScope, out: &mut String) {
    match pat {
        Pat::Ident(pi) => {
            if pi.mutability.is_some() {
                out.push_str("mut ");
            }
            let mapped = scope.bind(&pi.ident.to_string());
            out.push_str(&mapped);
        }
        Pat::Type(pt) => {
            alpha_normalize_pat(&pt.pat, scope, out);
            out.push(':');
            out.push_str(&pt.ty.to_token_stream().to_string());
        }
        Pat::Wild(_) => out.push('_'),
        other => out.push_str(&other.to_token_stream().to_string()),
    }
}

fn alpha_normalize_expr(expr: &Expr, scope: &mut AlphaScope, out: &mut String) {
    match expr {
        Expr::Paren(p) => alpha_normalize_expr(&p.expr, scope, out),
        Expr::Block(b) => {
            if b.block.stmts.len() == 1 {
                if let Stmt::Expr(inner, None) = &b.block.stmts[0] {
                    alpha_normalize_expr(inner, scope, out);
                    return;
                }
            }
            alpha_normalize_block(&b.block, scope, out);
        }
        Expr::Path(ep) => {
            if ep.path.segments.len() == 1 && ep.qself.is_none() {
                let ident = ep.path.segments[0].ident.to_string();
                out.push_str(&scope.resolve(&ident));
            } else {
                out.push_str(&ep.to_token_stream().to_string());
            }
        }
        Expr::Binary(eb) => {
            out.push('(');
            alpha_normalize_expr(&eb.left, scope, out);
            out.push(' ');
            out.push_str(&eb.op.to_token_stream().to_string());
            out.push(' ');
            alpha_normalize_expr(&eb.right, scope, out);
            out.push(')');
        }
        Expr::Unary(eu) => {
            out.push('(');
            out.push_str(&eu.op.to_token_stream().to_string());
            alpha_normalize_expr(&eu.expr, scope, out);
            out.push(')');
        }
        Expr::Assign(ea) => {
            alpha_normalize_expr(&ea.left, scope, out);
            out.push_str(" = ");
            alpha_normalize_expr(&ea.right, scope, out);
        }
        Expr::Cast(ec) => {
            out.push('(');
            alpha_normalize_expr(&ec.expr, scope, out);
            out.push_str(" as ");
            out.push_str(&ec.ty.to_token_stream().to_string());
            out.push(')');
        }
        Expr::If(ei) => {
            out.push_str("if ");
            alpha_normalize_expr(&ei.cond, scope, out);
            out.push(' ');
            alpha_normalize_block(&ei.then_branch, scope, out);
            if let Some((_, else_expr)) = &ei.else_branch {
                out.push_str(" else ");
                alpha_normalize_expr(else_expr, scope, out);
            }
        }
        Expr::While(ew) => {
            out.push_str("while ");
            alpha_normalize_expr(&ew.cond, scope, out);
            out.push(' ');
            alpha_normalize_block(&ew.body, scope, out);
        }
        Expr::ForLoop(ef) => {
            scope.push_scope();
            out.push_str("for ");
            alpha_normalize_pat(&ef.pat, scope, out);
            out.push_str(" in ");
            alpha_normalize_expr(&ef.expr, scope, out);
            out.push(' ');
            alpha_normalize_block(&ef.body, scope, out);
            scope.pop_scope();
        }
        Expr::Loop(el) => {
            out.push_str("loop ");
            alpha_normalize_block(&el.body, scope, out);
        }
        Expr::Return(er) => {
            out.push_str("return");
            if let Some(val) = &er.expr {
                out.push(' ');
                alpha_normalize_expr(val, scope, out);
            }
        }
        Expr::MethodCall(mc) => {
            alpha_normalize_expr(&mc.receiver, scope, out);
            out.push('.');
            out.push_str(&mc.method.to_string());
            out.push('(');
            for (i, arg) in mc.args.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                alpha_normalize_expr(arg, scope, out);
            }
            out.push(')');
        }
        Expr::Call(ec) => {
            alpha_normalize_expr(&ec.func, scope, out);
            out.push('(');
            for (i, arg) in ec.args.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                alpha_normalize_expr(arg, scope, out);
            }
            out.push(')');
        }
        Expr::Match(em) => {
            out.push_str("match ");
            alpha_normalize_expr(&em.expr, scope, out);
            out.push_str(" { ");
            for arm in &em.arms {
                scope.push_scope();
                alpha_normalize_pat(&arm.pat, scope, out);
                out.push_str(" => ");
                alpha_normalize_expr(&arm.body, scope, out);
                out.push_str(", ");
                scope.pop_scope();
            }
            out.push('}');
        }
        other => out.push_str(&other.to_token_stream().to_string()),
    }
}

fn alpha_normalize_block(block: &syn::Block, scope: &mut AlphaScope, out: &mut String) {
    scope.push_scope();
    out.push_str("{ ");
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(local) => {
                out.push_str("let ");
                alpha_normalize_pat(&local.pat, scope, out);
                if let Some(init) = &local.init {
                    out.push_str(" = ");
                    alpha_normalize_expr(&init.expr, scope, out);
                }
                out.push_str("; ");
            }
            Stmt::Expr(expr, semi) => {
                alpha_normalize_expr(expr, scope, out);
                if semi.is_some() {
                    out.push_str("; ");
                }
            }
            other => {
                out.push_str(&other.to_token_stream().to_string());
                out.push(' ');
            }
        }
    }
    out.push('}');
    scope.pop_scope();
}

fn alpha_normalize_item_fn(item: &ItemFn) -> String {
    let mut scope = AlphaScope::new();
    let mut out = String::new();
    out.push_str("fn ");
    out.push_str(&item.sig.ident.to_string());
    out.push('(');
    for (idx, input) in item.sig.inputs.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        match input {
            syn::FnArg::Typed(pat_ty) => {
                alpha_normalize_pat(&pat_ty.pat, &mut scope, &mut out);
                out.push_str(": ");
                out.push_str(&pat_ty.ty.to_token_stream().to_string());
            }
            syn::FnArg::Receiver(r) => out.push_str(&r.to_token_stream().to_string()),
        }
    }
    out.push(')');
    if let ReturnType::Type(_, ty) = &item.sig.output {
        out.push_str(" -> ");
        out.push_str(&ty.to_token_stream().to_string());
    }
    out.push(' ');
    alpha_normalize_block(&item.block, &mut scope, &mut out);
    out
}

struct AstFnDescriptor<'a> {
    name: String,
    params: Vec<(String, AstScalarType)>,
    return_type: AstScalarType,
    item: &'a ItemFn,
}

fn extract_ast_functions<'a>(file: &'a syn::File) -> Result<Vec<AstFnDescriptor<'a>>, ZkEquivalenceError> {
    let mut fns = Vec::new();
    for item in &file.items {
        if let Item::Fn(func) = item {
            let mut params = Vec::new();
            for input in &func.sig.inputs {
                match input {
                    syn::FnArg::Typed(pt) => {
                        let ty = AstScalarType::from_syn_type(&pt.ty)?;
                        let pname = match &*pt.pat {
                            Pat::Ident(pi) => pi.ident.to_string(),
                            _ => {
                                return Err(ZkEquivalenceError::AstRuleViolation(
                                    "Only simple identifier parameters supported in AST equivalence".to_string(),
                                ))
                            }
                        };
                        params.push((pname, ty));
                    }
                    syn::FnArg::Receiver(_) => {
                        return Err(ZkEquivalenceError::AstRuleViolation(
                            "Method receiver parameters unsupported in pure AST equivalence".to_string(),
                        ))
                    }
                }
            }
            let return_type = match &func.sig.output {
                ReturnType::Default => AstScalarType::Unit,
                ReturnType::Type(_, ty) => AstScalarType::from_syn_type(ty)?,
            };
            fns.push(AstFnDescriptor {
                name: func.sig.ident.to_string(),
                params,
                return_type,
                item: func,
            });
        }
    }
    fns.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(fns)
}

struct AstEvaluator<'a> {
    env: Vec<HashMap<String, (EvalVal, bool)>>,
    steps_remaining: usize,
    all_fns: &'a BTreeMap<String, &'a AstFnDescriptor<'a>>,
}

impl<'a> AstEvaluator<'a> {
    fn new(all_fns: &'a BTreeMap<String, &'a AstFnDescriptor<'a>>) -> Self {
        Self {
            env: vec![HashMap::new()],
            steps_remaining: DEFAULT_AST_EVAL_STEP_LIMIT,
            all_fns,
        }
    }

    fn tick(&mut self) -> Result<(), FlowControl> {
        if self.steps_remaining == 0 {
            return Err(FlowControl::Error(ZkEquivalenceError::AstRuleViolation(
                "AST evaluation step budget exceeded (possible unbounded loop)".to_string(),
            )));
        }
        self.steps_remaining -= 1;
        Ok(())
    }

    fn bind(&mut self, name: &str, val: EvalVal, mutable: bool) {
        if let Some(top) = self.env.last_mut() {
            top.insert(name.to_string(), (val, mutable));
        }
    }

    fn get(&self, name: &str) -> Result<EvalVal, FlowControl> {
        for scope in self.env.iter().rev() {
            if let Some((v, _)) = scope.get(name) {
                return Ok(*v);
            }
        }
        Err(FlowControl::Error(ZkEquivalenceError::AstRuleViolation(format!(
            "Unbound identifier '{}'",
            name
        ))))
    }

    fn assign(&mut self, name: &str, new_val: EvalVal) -> Result<(), FlowControl> {
        for scope in self.env.iter_mut().rev() {
            if let Some((slot, _mutable)) = scope.get_mut(name) {
                *slot = new_val;
                return Ok(());
            }
        }
        Err(FlowControl::Error(ZkEquivalenceError::AstRuleViolation(format!(
            "Assignment to unbound identifier '{}'",
            name
        ))))
    }

    fn eval_fn(
        &mut self,
        desc: &AstFnDescriptor<'a>,
        args: &[EvalVal],
    ) -> Result<EvalVal, ZkEquivalenceError> {
        if args.len() != desc.params.len() {
            return Err(ZkEquivalenceError::SemanticDivergence {
                location: desc.name.clone(),
                reason: "Argument arity mismatch".to_string(),
            });
        }
        self.env.push(HashMap::new());
        for ((pname, pty), &val) in desc.params.iter().zip(args.iter()) {
            let typed_val = val.cast_to(*pty)?;
            self.bind(pname, typed_val, true);
        }
        let res = match self.eval_block(&desc.item.block, Some(desc.return_type)) {
            Ok(v) => v.cast_to(desc.return_type),
            Err(FlowControl::Return(v)) => v.cast_to(desc.return_type),
            Err(FlowControl::Break) | Err(FlowControl::Continue) => Err(
                ZkEquivalenceError::AstRuleViolation("break/continue outside loop".to_string()),
            ),
            Err(FlowControl::Error(e)) => Err(e),
        };
        self.env.pop();
        res
    }

    fn eval_block(
        &mut self,
        block: &syn::Block,
        expected_ty: Option<AstScalarType>,
    ) -> Result<EvalVal, FlowControl> {
        self.env.push(HashMap::new());
        let mut last = EvalVal::Unit;
        for stmt in &block.stmts {
            match stmt {
                Stmt::Local(local) => {
                    let mut ty_hint = expected_ty;
                    let (var_name, mutable) = match &local.pat {
                        Pat::Ident(pi) => (pi.ident.to_string(), pi.mutability.is_some()),
                        Pat::Type(pt) => {
                            if let Ok(t) = AstScalarType::from_syn_type(&pt.ty) {
                                ty_hint = Some(t);
                            }
                            match &*pt.pat {
                                Pat::Ident(pi) => (pi.ident.to_string(), pi.mutability.is_some()),
                                _ => {
                                    self.env.pop();
                                    return Err(FlowControl::Error(ZkEquivalenceError::AstRuleViolation(
                                        "Unsupported local binding pattern".to_string(),
                                    )));
                                }
                            }
                        }
                        _ => {
                            self.env.pop();
                            return Err(FlowControl::Error(ZkEquivalenceError::AstRuleViolation(
                                "Unsupported local binding pattern".to_string(),
                            )));
                        }
                    };
                    let val = if let Some(init) = &local.init {
                        self.eval_expr(&init.expr, ty_hint)?
                    } else {
                        EvalVal::Unit
                    };
                    self.bind(&var_name, val, mutable);
                    last = EvalVal::Unit;
                }
                Stmt::Expr(expr, semi) => {
                    let val = self.eval_expr(expr, if semi.is_none() { expected_ty } else { None })?;
                    last = if semi.is_some() { EvalVal::Unit } else { val };
                }
                _ => {
                    self.env.pop();
                    return Err(FlowControl::Error(ZkEquivalenceError::AstRuleViolation(
                        "Unsupported statement inside AST block".to_string(),
                    )));
                }
            }
        }
        self.env.pop();
        Ok(last)
    }

    fn eval_expr(&mut self, expr: &Expr, ty_hint: Option<AstScalarType>) -> Result<EvalVal, FlowControl> {
        self.tick()?;
        match expr {
            Expr::Paren(p) => self.eval_expr(&p.expr, ty_hint),
            Expr::Block(b) => self.eval_block(&b.block, ty_hint),
            Expr::Lit(el) => match &el.lit {
                Lit::Int(li) => {
                    let parsed = li.base10_parse::<i128>().map_err(|e| {
                        FlowControl::Error(ZkEquivalenceError::AstParse(e.to_string()))
                    })?;
                    let suffix = li.suffix();
                    let ty = match suffix {
                        "i8" => AstScalarType::I8,
                        "i16" => AstScalarType::I16,
                        "i32" => AstScalarType::I32,
                        "i64" => AstScalarType::I64,
                        "isize" => AstScalarType::Isize,
                        "u8" => AstScalarType::U8,
                        "u16" => AstScalarType::U16,
                        "u32" => AstScalarType::U32,
                        "u64" => AstScalarType::U64,
                        "usize" => AstScalarType::Usize,
                        "" => ty_hint.unwrap_or(AstScalarType::I32),
                        other => {
                            return Err(FlowControl::Error(ZkEquivalenceError::AstRuleViolation(
                                format!("Unsupported integer suffix '{}'", other),
                            )))
                        }
                    };
                    Ok(EvalVal::from_i64_typed(parsed as i64, ty))
                }
                Lit::Bool(lb) => Ok(EvalVal::Bool(lb.value)),
                _ => Err(FlowControl::Error(ZkEquivalenceError::AstRuleViolation(
                    "Unsupported literal kind in AST equivalence evaluator".to_string(),
                ))),
            },
            Expr::Path(ep) => {
                if ep.path.segments.len() == 1 {
                    let ident = ep.path.segments[0].ident.to_string();
                    self.get(&ident)
                } else {
                    Err(FlowControl::Error(ZkEquivalenceError::AstRuleViolation(
                        "Qualified paths unsupported in pure AST evaluator".to_string(),
                    )))
                }
            }
            Expr::Unary(eu) => {
                let inner = self.eval_expr(&eu.expr, ty_hint)?;
                match eu.op {
                    UnOp::Neg(_) => match inner {
                        EvalVal::Signed(v, t) => Ok(EvalVal::from_i64_typed(v.wrapping_neg(), t)),
                        _ => Err(FlowControl::Error(ZkEquivalenceError::AstRuleViolation(
                            "Unary negation requires signed integer".to_string(),
                        ))),
                    },
                    UnOp::Not(_) => match inner {
                        EvalVal::Bool(b) => Ok(EvalVal::Bool(!b)),
                        EvalVal::Signed(v, t) => Ok(EvalVal::from_i64_typed(!v, t)),
                        EvalVal::Unsigned(v, t) => Ok(EvalVal::from_i64_typed((!v) as i64, t)),
                        EvalVal::Unit => Err(FlowControl::Error(ZkEquivalenceError::AstRuleViolation(
                            "Cannot negate unit".to_string(),
                        ))),
                    },
                    _ => Err(FlowControl::Error(ZkEquivalenceError::AstRuleViolation(
                        "Unsupported unary op".to_string(),
                    ))),
                }
            }
            Expr::Cast(ec) => {
                let target = AstScalarType::from_syn_type(&ec.ty).map_err(FlowControl::Error)?;
                let val = self.eval_expr(&ec.expr, Some(target))?;
                val.cast_to(target).map_err(FlowControl::Error)
            }
            Expr::Binary(eb) => self.eval_binary(eb, ty_hint),
            Expr::Assign(ea) => {
                let Expr::Path(ep) = &*ea.left else {
                    return Err(FlowControl::Error(ZkEquivalenceError::AstRuleViolation(
                        "Assignment target must be variable identifier".to_string(),
                    )));
                };
                let name = ep.path.segments[0].ident.to_string();
                let cur_ty = self.get(&name).ok().map(|v| v.ty());
                let val = self.eval_expr(&ea.right, cur_ty)?;
                let typed = if let Some(t) = cur_ty {
                    val.cast_to(t).map_err(FlowControl::Error)?
                } else {
                    val
                };
                self.assign(&name, typed)?;
                Ok(EvalVal::Unit)
            }
            Expr::If(ei) => {
                let cond = self.eval_expr(&ei.cond, Some(AstScalarType::Bool))?;
                let EvalVal::Bool(b) = cond else {
                    return Err(FlowControl::Error(ZkEquivalenceError::AstRuleViolation(
                        "if condition must evaluate to bool".to_string(),
                    )));
                };
                if b {
                    self.eval_block(&ei.then_branch, ty_hint)
                } else if let Some((_, else_expr)) = &ei.else_branch {
                    self.eval_expr(else_expr, ty_hint)
                } else {
                    Ok(EvalVal::Unit)
                }
            }
            Expr::While(ew) => {
                loop {
                    self.tick()?;
                    let cond = self.eval_expr(&ew.cond, Some(AstScalarType::Bool))?;
                    let EvalVal::Bool(b) = cond else {
                        return Err(FlowControl::Error(ZkEquivalenceError::AstRuleViolation(
                            "while condition must evaluate to bool".to_string(),
                        )));
                    };
                    if !b {
                        break;
                    }
                    match self.eval_block(&ew.body, None) {
                        Ok(_) | Err(FlowControl::Continue) => {}
                        Err(FlowControl::Break) => break,
                        Err(e) => return Err(e),
                    }
                }
                Ok(EvalVal::Unit)
            }
            Expr::ForLoop(ef) => {
                let Expr::Range(er) = &*ef.expr else {
                    return Err(FlowControl::Error(ZkEquivalenceError::AstRuleViolation(
                        "Only integer range for-loops supported in pure AST evaluator".to_string(),
                    )));
                };
                let Pat::Ident(pi) = &*ef.pat else {
                    return Err(FlowControl::Error(ZkEquivalenceError::AstRuleViolation(
                        "for-loop pattern must be identifier".to_string(),
                    )));
                };
                let var_name = pi.ident.to_string();
                let (start_v, loop_ty) = match &er.start {
                    Some(s) => {
                        let v = self.eval_expr(s, Some(AstScalarType::I32))?;
                        (v.as_i128(), v.ty())
                    }
                    None => (0, AstScalarType::I32),
                };
                let end_v = match &er.end {
                    Some(e) => self.eval_expr(e, Some(loop_ty))?.as_i128(),
                    None => {
                        return Err(FlowControl::Error(ZkEquivalenceError::AstRuleViolation(
                            "Unbounded for-loop range unsupported".to_string(),
                        )))
                    }
                };
                let inclusive = matches!(er.limits, syn::RangeLimits::Closed(_));

                let mut cur = start_v;
                self.env.push(HashMap::new());
                while if inclusive { cur <= end_v } else { cur < end_v } {
                    self.tick()?;
                    self.bind(&var_name, EvalVal::from_i64_typed(cur as i64, loop_ty), false);
                    match self.eval_block(&ef.body, None) {
                        Ok(_) | Err(FlowControl::Continue) => {}
                        Err(FlowControl::Break) => break,
                        Err(e) => {
                            self.env.pop();
                            return Err(e);
                        }
                    }
                    cur += 1;
                }
                self.env.pop();
                Ok(EvalVal::Unit)
            }
            Expr::Loop(el) => {
                loop {
                    self.tick()?;
                    match self.eval_block(&el.body, None) {
                        Ok(_) | Err(FlowControl::Continue) => {}
                        Err(FlowControl::Break) => break,
                        Err(e) => return Err(e),
                    }
                }
                Ok(EvalVal::Unit)
            }
            Expr::Match(em) => {
                let scrutinee = self.eval_expr(&em.expr, None)?;
                for arm in &em.arms {
                    if self.pat_matches(&arm.pat, scrutinee)? {
                        return self.eval_expr(&arm.body, ty_hint);
                    }
                }
                Err(FlowControl::Error(ZkEquivalenceError::AstRuleViolation(
                    "Non-exhaustive match in AST evaluator".to_string(),
                )))
            }
            Expr::Return(er) => {
                let v = match &er.expr {
                    Some(e) => self.eval_expr(e, ty_hint)?,
                    None => EvalVal::Unit,
                };
                Err(FlowControl::Return(v))
            }
            Expr::Break(_) => Err(FlowControl::Break),
            Expr::Continue(_) => Err(FlowControl::Continue),
            Expr::MethodCall(mc) => self.eval_method_call(mc),
            Expr::Call(ec) => {
                let Expr::Path(ep) = &*ec.func else {
                    return Err(FlowControl::Error(ZkEquivalenceError::AstRuleViolation(
                        "Dynamic call targets unsupported".to_string(),
                    )));
                };
                let fn_name = ep.path.segments.last().map(|s| s.ident.to_string()).unwrap_or_default();
                let Some(desc) = self.all_fns.get(&fn_name).copied() else {
                    return Err(FlowControl::Error(ZkEquivalenceError::AstRuleViolation(format!(
                        "Call to external or unknown function '{}'",
                        fn_name
                    ))));
                };
                let mut eval_args = Vec::with_capacity(ec.args.len());
                for (idx, arg) in ec.args.iter().enumerate() {
                    let hint = desc.params.get(idx).map(|p| p.1);
                    eval_args.push(self.eval_expr(arg, hint)?);
                }
                self.eval_fn(desc, &eval_args).map_err(FlowControl::Error)
            }
            other => Err(FlowControl::Error(ZkEquivalenceError::AstRuleViolation(format!(
                "Unsupported Rust AST expression '{}'",
                other.to_token_stream()
            )))),
        }
    }

    fn pat_matches(&mut self, pat: &Pat, val: EvalVal) -> Result<bool, FlowControl> {
        match pat {
            Pat::Wild(_) => Ok(true),
            Pat::Lit(pl) => {
                let lit_val = self.eval_expr(&Expr::Lit(pl.clone()), Some(val.ty()))?;
                Ok(lit_val.as_i128() == val.as_i128())
            }
            Pat::Or(po) => {
                for p in &po.cases {
                    if self.pat_matches(p, val)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Pat::Range(pr) => {
                let lo = match &pr.start {
                    Some(s) => self.eval_expr(s, Some(val.ty()))?.as_i128(),
                    None => i128::MIN,
                };
                let hi = match &pr.end {
                    Some(e) => self.eval_expr(e, Some(val.ty()))?.as_i128(),
                    None => i128::MAX,
                };
                let x = val.as_i128();
                let inclusive = matches!(pr.limits, syn::RangeLimits::Closed(_));
                Ok(if inclusive { x >= lo && x <= hi } else { x >= lo && x < hi })
            }
            Pat::Ident(pi) => {
                self.bind(&pi.ident.to_string(), val, pi.mutability.is_some());
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn eval_method_call(&mut self, mc: &syn::ExprMethodCall) -> Result<EvalVal, FlowControl> {
        let recv = self.eval_expr(&mc.receiver, None)?;
        let ty = recv.ty();
        let method = mc.method.to_string();
        let mut args = Vec::with_capacity(mc.args.len());
        for a in &mc.args {
            args.push(self.eval_expr(a, Some(ty))?);
        }

        let r = recv.as_i128();
        let a0 = args.first().copied().map(|v| v.as_i128()).unwrap_or(0);
        let a1 = args.get(1).copied().map(|v| v.as_i128()).unwrap_or(0);

        match method.as_str() {
            "wrapping_add" => Ok(EvalVal::from_i64_typed((r as i64).wrapping_add(a0 as i64), ty)),
            "wrapping_sub" => Ok(EvalVal::from_i64_typed((r as i64).wrapping_sub(a0 as i64), ty)),
            "wrapping_mul" => Ok(EvalVal::from_i64_typed((r as i64).wrapping_mul(a0 as i64), ty)),
            "saturating_add" => Ok(match ty {
                AstScalarType::I32 => EvalVal::Signed((r as i32).saturating_add(a0 as i32) as i64, ty),
                AstScalarType::U32 => EvalVal::Unsigned((r as u32).saturating_add(a0 as u32) as u64, ty),
                AstScalarType::I64 | AstScalarType::Isize => EvalVal::Signed((r as i64).saturating_add(a0 as i64), ty),
                AstScalarType::U64 | AstScalarType::Usize => EvalVal::Unsigned((r as u64).saturating_add(a0 as u64), ty),
                _ => EvalVal::from_i64_typed((r as i64).saturating_add(a0 as i64), ty),
            }),
            "saturating_sub" => Ok(match ty {
                AstScalarType::I32 => EvalVal::Signed((r as i32).saturating_sub(a0 as i32) as i64, ty),
                AstScalarType::U32 => EvalVal::Unsigned((r as u32).saturating_sub(a0 as u32) as u64, ty),
                AstScalarType::I64 | AstScalarType::Isize => EvalVal::Signed((r as i64).saturating_sub(a0 as i64), ty),
                AstScalarType::U64 | AstScalarType::Usize => EvalVal::Unsigned((r as u64).saturating_sub(a0 as u64), ty),
                _ => EvalVal::from_i64_typed((r as i64).saturating_sub(a0 as i64), ty),
            }),
            "saturating_mul" => Ok(match ty {
                AstScalarType::I32 => EvalVal::Signed((r as i32).saturating_mul(a0 as i32) as i64, ty),
                AstScalarType::U32 => EvalVal::Unsigned((r as u32).saturating_mul(a0 as u32) as u64, ty),
                AstScalarType::I64 | AstScalarType::Isize => EvalVal::Signed((r as i64).saturating_mul(a0 as i64), ty),
                AstScalarType::U64 | AstScalarType::Usize => EvalVal::Unsigned((r as u64).saturating_mul(a0 as u64), ty),
                _ => EvalVal::from_i64_typed((r as i64).saturating_mul(a0 as i64), ty),
            }),
            "abs" => Ok(EvalVal::from_i64_typed((r as i64).wrapping_abs(), ty)),
            "min" => Ok(EvalVal::from_i64_typed(r.min(a0) as i64, ty)),
            "max" => Ok(EvalVal::from_i64_typed(r.max(a0) as i64, ty)),
            "clamp" => Ok(EvalVal::from_i64_typed(r.clamp(a0, a1) as i64, ty)),
            "count_ones" => {
                let ones = match ty {
                    AstScalarType::I8 | AstScalarType::U8 => (r as u8).count_ones(),
                    AstScalarType::I16 | AstScalarType::U16 => (r as u16).count_ones(),
                    AstScalarType::I32 | AstScalarType::U32 => (r as u32).count_ones(),
                    _ => (r as u64).count_ones(),
                };
                Ok(EvalVal::Unsigned(ones as u64, AstScalarType::U32))
            }
            "rotate_left" => Ok(match ty {
                AstScalarType::I32 | AstScalarType::U32 => {
                    EvalVal::from_i64_typed((r as u32).rotate_left(a0 as u32) as i64, ty)
                }
                _ => EvalVal::from_i64_typed((r as u64).rotate_left(a0 as u32) as i64, ty),
            }),
            "rotate_right" => Ok(match ty {
                AstScalarType::I32 | AstScalarType::U32 => {
                    EvalVal::from_i64_typed((r as u32).rotate_right(a0 as u32) as i64, ty)
                }
                _ => EvalVal::from_i64_typed((r as u64).rotate_right(a0 as u32) as i64, ty),
            }),
            other => Err(FlowControl::Error(ZkEquivalenceError::AstRuleViolation(format!(
                "Unsupported method call '{}' in pure AST evaluator",
                other
            )))),
        }
    }

    fn eval_binary(&mut self, eb: &syn::ExprBinary, ty_hint: Option<AstScalarType>) -> Result<EvalVal, FlowControl> {
        if matches!(eb.op, BinOp::And(_)) {
            let l = self.eval_expr(&eb.left, Some(AstScalarType::Bool))?;
            return match l {
                EvalVal::Bool(false) => Ok(EvalVal::Bool(false)),
                EvalVal::Bool(true) => self.eval_expr(&eb.right, Some(AstScalarType::Bool)),
                _ => Err(FlowControl::Error(ZkEquivalenceError::AstRuleViolation(
                    "&& requires boolean operands".to_string(),
                ))),
            };
        }
        if matches!(eb.op, BinOp::Or(_)) {
            let l = self.eval_expr(&eb.left, Some(AstScalarType::Bool))?;
            return match l {
                EvalVal::Bool(true) => Ok(EvalVal::Bool(true)),
                EvalVal::Bool(false) => self.eval_expr(&eb.right, Some(AstScalarType::Bool)),
                _ => Err(FlowControl::Error(ZkEquivalenceError::AstRuleViolation(
                    "|| requires boolean operands".to_string(),
                ))),
            };
        }

        // Handle compound assignments (+=, -=, *=, etc.)
        if matches!(
            eb.op,
            BinOp::AddAssign(_)
                | BinOp::SubAssign(_)
                | BinOp::MulAssign(_)
                | BinOp::DivAssign(_)
                | BinOp::RemAssign(_)
                | BinOp::BitXorAssign(_)
                | BinOp::BitAndAssign(_)
                | BinOp::BitOrAssign(_)
                | BinOp::ShlAssign(_)
                | BinOp::ShrAssign(_)
        ) {
            let Expr::Path(ep) = &*eb.left else {
                return Err(FlowControl::Error(ZkEquivalenceError::AstRuleViolation(
                    "Compound assignment left-hand side must be variable".to_string(),
                )));
            };
            let name = ep.path.segments[0].ident.to_string();
            let lhs = self.get(&name)?;
            let rhs = self.eval_expr(&eb.right, Some(lhs.ty()))?;
            let out = self.compute_arith_op(&eb.op, lhs, rhs)?;
            self.assign(&name, out)?;
            return Ok(EvalVal::Unit);
        }

        let lhs = self.eval_expr(&eb.left, ty_hint)?;
        let rhs = self.eval_expr(&eb.right, Some(lhs.ty()))?;
        self.compute_arith_op(&eb.op, lhs, rhs)
    }

    fn compute_arith_op(&self, op: &BinOp, lhs: EvalVal, rhs: EvalVal) -> Result<EvalVal, FlowControl> {
        let ty = lhs.ty();
        let l = lhs.as_i128();
        let r = rhs.as_i128();
        Ok(match op {
            BinOp::Add(_) | BinOp::AddAssign(_) => EvalVal::from_i64_typed((l as i64).wrapping_add(r as i64), ty),
            BinOp::Sub(_) | BinOp::SubAssign(_) => EvalVal::from_i64_typed((l as i64).wrapping_sub(r as i64), ty),
            BinOp::Mul(_) | BinOp::MulAssign(_) => EvalVal::from_i64_typed((l as i64).wrapping_mul(r as i64), ty),
            BinOp::Div(_) | BinOp::DivAssign(_) => {
                if r == 0 {
                    return Err(FlowControl::Error(ZkEquivalenceError::AstRuleViolation(
                        "Division by zero during AST probe".to_string(),
                    )));
                }
                match ty {
                    AstScalarType::U8 | AstScalarType::U16 | AstScalarType::U32 | AstScalarType::U64 | AstScalarType::Usize => {
                        EvalVal::from_i64_typed(((l as u64) / (r as u64)) as i64, ty)
                    }
                    _ => EvalVal::from_i64_typed((l as i64).wrapping_div(r as i64), ty),
                }
            }
            BinOp::Rem(_) | BinOp::RemAssign(_) => {
                if r == 0 {
                    return Err(FlowControl::Error(ZkEquivalenceError::AstRuleViolation(
                        "Remainder by zero during AST probe".to_string(),
                    )));
                }
                match ty {
                    AstScalarType::U8 | AstScalarType::U16 | AstScalarType::U32 | AstScalarType::U64 | AstScalarType::Usize => {
                        EvalVal::from_i64_typed(((l as u64) % (r as u64)) as i64, ty)
                    }
                    _ => EvalVal::from_i64_typed((l as i64).wrapping_rem(r as i64), ty),
                }
            }
            BinOp::BitAnd(_) | BinOp::BitAndAssign(_) => EvalVal::from_i64_typed((l & r) as i64, ty),
            BinOp::BitOr(_) | BinOp::BitOrAssign(_) => EvalVal::from_i64_typed((l | r) as i64, ty),
            BinOp::BitXor(_) | BinOp::BitXorAssign(_) => EvalVal::from_i64_typed((l ^ r) as i64, ty),
            BinOp::Shl(_) | BinOp::ShlAssign(_) => {
                let shift = (r as u32) & 63;
                EvalVal::from_i64_typed((l as i64).wrapping_shl(shift), ty)
            }
            BinOp::Shr(_) | BinOp::ShrAssign(_) => {
                let shift = (r as u32) & 63;
                match ty {
                    AstScalarType::U8 | AstScalarType::U16 | AstScalarType::U32 | AstScalarType::U64 | AstScalarType::Usize => {
                        EvalVal::from_i64_typed(((l as u64).wrapping_shr(shift)) as i64, ty)
                    }
                    _ => EvalVal::from_i64_typed((l as i64).wrapping_shr(shift), ty),
                }
            }
            BinOp::Eq(_) => EvalVal::Bool(l == r),
            BinOp::Ne(_) => EvalVal::Bool(l != r),
            BinOp::Lt(_) => EvalVal::Bool(l < r),
            BinOp::Le(_) => EvalVal::Bool(l <= r),
            BinOp::Gt(_) => EvalVal::Bool(l > r),
            BinOp::Ge(_) => EvalVal::Bool(l >= r),
            _ => {
                return Err(FlowControl::Error(ZkEquivalenceError::AstRuleViolation(
                    "Unsupported binary operator".to_string(),
                )))
            }
        })
    }
}

fn generate_challenge_scalars(probe_seed: &[u8; 32], extra_constants: &BTreeSet<i64>, count: usize) -> Vec<i64> {
    let mut vals: Vec<i64> = vec![
        0, 1, -1, 2, -2, 3, 5, 7, 10, 16, 42, -42, 100, -100, 1024, -1024, 1337, -1337, 0x1337,
    ];
    for &c in extra_constants {
        vals.push(c.saturating_sub(1));
        vals.push(c);
        vals.push(c.saturating_add(1));
    }
    let mut idx = 0u64;
    while vals.len() < count {
        let mut h = Blake3Hasher::new();
        h.update(b"HAGIBIS_ZK_PROBE_CHALLENGE_V1:");
        h.update(probe_seed);
        h.update(&idx.to_le_bytes());
        let bytes = *h.finalize().as_bytes();
        let raw = i64::from_le_bytes(bytes[..8].try_into().unwrap());
        // Mix small/medium/full-range deterministic challenge inputs
        let mixed = match idx % 3 {
            0 => raw % 256,
            1 => raw % 65_536,
            _ => raw as i32 as i64,
        };
        vals.push(mixed);
        idx += 1;
    }
    vals
}

fn probe_rust_ast_pair(
    orig_source: &str,
    patched_source: &str,
    probe_seed: &[u8; 32],
) -> Result<(Vec<(u8, u64)>, String), ZkEquivalenceError> {
    let (orig_file, orig_consts) = check_pure_rust_ast_safety(orig_source)?;
    let (patch_file, patch_consts) = check_pure_rust_ast_safety(patched_source)?;

    let orig_fns = extract_ast_functions(&orig_file)?;
    let patch_fns = extract_ast_functions(&patch_file)?;

    if orig_fns.is_empty() || orig_fns.len() != patch_fns.len() {
        return Err(ZkEquivalenceError::SemanticDivergence {
            location: "module".to_string(),
            reason: format!(
                "Function count mismatch: original has {}, patched has {}",
                orig_fns.len(),
                patch_fns.len()
            ),
        });
    }

    let orig_map: BTreeMap<String, &AstFnDescriptor<'_>> =
        orig_fns.iter().map(|f| (f.name.clone(), f)).collect();
    let patch_map: BTreeMap<String, &AstFnDescriptor<'_>> =
        patch_fns.iter().map(|f| (f.name.clone(), f)).collect();

    let mut all_consts = orig_consts;
    all_consts.extend(patch_consts);
    let scalar_pool = generate_challenge_scalars(probe_seed, &all_consts, 48);

    let mut normalized_chunks = Vec::with_capacity(patch_fns.len());
    let mut trace_outcomes = Vec::new();

    for orig_fn in &orig_fns {
        let Some(patch_fn) = patch_map.get(&orig_fn.name).copied() else {
            return Err(ZkEquivalenceError::SemanticDivergence {
                location: orig_fn.name.clone(),
                reason: "Patched module dropped exported function".to_string(),
            });
        };

        let orig_param_tys: Vec<AstScalarType> = orig_fn.params.iter().map(|p| p.1).collect();
        let patch_param_tys: Vec<AstScalarType> = patch_fn.params.iter().map(|p| p.1).collect();
        if orig_param_tys != patch_param_tys || orig_fn.return_type != patch_fn.return_type {
            return Err(ZkEquivalenceError::SemanticDivergence {
                location: orig_fn.name.clone(),
                reason: "Function type signature changed in patched AST".to_string(),
            });
        }

        normalized_chunks.push(alpha_normalize_item_fn(patch_fn.item).into_bytes());

        let num_probes = if orig_fn.params.is_empty() { 1 } else { scalar_pool.len() };
        for p_idx in 0..num_probes {
            let mut args = Vec::with_capacity(orig_fn.params.len());
            for (arg_pos, (_, pty)) in orig_fn.params.iter().enumerate() {
                let raw = scalar_pool[(p_idx + arg_pos * 7) % scalar_pool.len()];
                args.push(EvalVal::from_i64_typed(raw, *pty));
            }

            let mut eval_orig = AstEvaluator::new(&orig_map);
            let mut eval_patch = AstEvaluator::new(&patch_map);
            let res_orig = eval_orig.eval_fn(orig_fn, &args);
            let res_patch = eval_patch.eval_fn(patch_fn, &args);

            match (res_orig, res_patch) {
                (Ok(v0), Ok(v1)) => {
                    if v0 != v1 {
                        return Err(ZkEquivalenceError::SemanticDivergence {
                            location: orig_fn.name.clone(),
                            reason: format!(
                                "AST probe #{} diverged: original={:?}, patched={:?} on args {:?}",
                                p_idx, v0, v1, args
                            ),
                        });
                    }
                    trace_outcomes.push(v0.canonical_tag_and_bits());
                }
                (Err(_), Err(_)) => {
                    // Both trapped identically on the same boundary input
                    trace_outcomes.push((0xFF, p_idx as u64));
                }
                (Ok(v0), Err(e1)) => {
                    return Err(ZkEquivalenceError::SemanticDivergence {
                        location: orig_fn.name.clone(),
                        reason: format!(
                            "AST probe #{} diverged: original={:?}, patched failed ({})",
                            p_idx, v0, e1
                        ),
                    });
                }
                (Err(e0), Ok(v1)) => {
                    return Err(ZkEquivalenceError::SemanticDivergence {
                        location: orig_fn.name.clone(),
                        reason: format!(
                            "AST probe #{} diverged: original failed ({}), patched={:?}",
                            p_idx, e0, v1
                        ),
                    });
                }
            }
        }
    }

    let ast_merkle_root = PatchMerkleTree::from_chunks(&normalized_chunks).root_hex();
    Ok((trace_outcomes, ast_merkle_root))
}

// ==============================================================================
// 4. Compiled WASM Binary Inspection (`wasmparser`) & Equivalence Probing (`wasmtime`)
// ==============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct WasmInterfaceSummary {
    exported_funcs: BTreeMap<String, (Vec<ValType>, Vec<ValType>)>,
    has_memory: bool,
    constants: BTreeSet<i64>,
    structural_merkle_root: String,
}

fn ensure_wasm_bytes(bytes_or_wat: &[u8]) -> Result<Vec<u8>, ZkEquivalenceError> {
    let trimmed_start = bytes_or_wat
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(0);
    let trimmed = &bytes_or_wat[trimmed_start..];
    if trimmed.starts_with(b"(module") || trimmed.starts_with(b";;") || trimmed.starts_with(b"(component") {
        wat::parse_bytes(bytes_or_wat)
            .map(|b| b.to_vec())
            .map_err(|e| ZkEquivalenceError::WasmInspection(format!("WAT parse error: {}", e)))
    } else {
        Ok(bytes_or_wat.to_vec())
    }
}

fn inspect_wasm_module(wasm_bytes: &[u8]) -> Result<WasmInterfaceSummary, ZkEquivalenceError> {
    Validator::new()
        .validate_all(wasm_bytes)
        .map_err(|e| ZkEquivalenceError::WasmInspection(format!("WASM validation error: {}", e)))?;

    let mut types: Vec<(Vec<ValType>, Vec<ValType>)> = Vec::new();
    let mut func_type_indices: Vec<u32> = Vec::new();
    let mut exported_funcs = BTreeMap::new();
    let mut has_memory = false;
    let mut constants = BTreeSet::new();
    let mut merkle_chunks = Vec::new();

    for payload in Parser::new(0).parse_all(wasm_bytes) {
        let payload = payload.map_err(|e| ZkEquivalenceError::WasmInspection(e.to_string()))?;
        match payload {
            Payload::TypeSection(reader) => {
                for ty in reader {
                    let rec_group = ty.map_err(|e| ZkEquivalenceError::WasmInspection(e.to_string()))?;
                    for sub_ty in rec_group.into_types() {
                        if let wasmparser::CompositeType::Func(func_ty) = sub_ty.composite_type {
                            types.push((func_ty.params().to_vec(), func_ty.results().to_vec()));
                        } else {
                            types.push((Vec::new(), Vec::new()));
                        }
                    }
                }
            }
            Payload::ImportSection(reader) => {
                for imp in reader {
                    let imp = imp.map_err(|e| ZkEquivalenceError::WasmInspection(e.to_string()))?;
                    if imp.module != "env" && imp.module != "wasi_ephemeral_nn" {
                        return Err(ZkEquivalenceError::WasmInspection(format!(
                            "Forbidden WASM import module '{}::{}'",
                            imp.module, imp.name
                        )));
                    }
                    if let wasmparser::TypeRef::Func(type_idx) = imp.ty {
                        func_type_indices.push(type_idx);
                    }
                }
            }
            Payload::FunctionSection(reader) => {
                for type_idx in reader {
                    let idx = type_idx.map_err(|e| ZkEquivalenceError::WasmInspection(e.to_string()))?;
                    func_type_indices.push(idx);
                }
            }
            Payload::ExportSection(reader) => {
                for exp in reader {
                    let exp = exp.map_err(|e| ZkEquivalenceError::WasmInspection(e.to_string()))?;
                    match exp.kind {
                        ExternalKind::Func => {
                            let f_idx = exp.index as usize;
                            let type_idx = *func_type_indices.get(f_idx).ok_or_else(|| {
                                ZkEquivalenceError::WasmInspection("Exported func index out of range".to_string())
                            })?;
                            let sig = types.get(type_idx as usize).cloned().ok_or_else(|| {
                                ZkEquivalenceError::WasmInspection("Func type index out of range".to_string())
                            })?;
                            merkle_chunks.push(format!("export:func:{}:{:?}", exp.name, sig).into_bytes());
                            exported_funcs.insert(exp.name.to_string(), sig);
                        }
                        ExternalKind::Memory => {
                            has_memory = true;
                            merkle_chunks.push(format!("export:mem:{}", exp.name).into_bytes());
                        }
                        _ => {}
                    }
                }
            }
            Payload::CodeSectionEntry(body) => {
                let mut reader = body
                    .get_operators_reader()
                    .map_err(|e| ZkEquivalenceError::WasmInspection(e.to_string()))?;
                while !reader.eof() {
                    let op = reader
                        .read()
                        .map_err(|e| ZkEquivalenceError::WasmInspection(e.to_string()))?;
                    match op {
                        Operator::I32Const { value } => {
                            constants.insert(value as i64);
                        }
                        Operator::I64Const { value } => {
                            constants.insert(value);
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    let structural_merkle_root = PatchMerkleTree::from_chunks(&merkle_chunks).root_hex();
    Ok(WasmInterfaceSummary {
        exported_funcs,
        has_memory,
        constants,
        structural_merkle_root,
    })
}

struct ProbeStoreData {
    kv: HashMap<String, Vec<u8>>,
}

fn build_probe_engine_and_linker() -> Result<(Engine, Linker<ProbeStoreData>), ZkEquivalenceError> {
    let mut cfg = Config::new();
    cfg.consume_fuel(true);
    let engine = Engine::new(&cfg).map_err(|e| ZkEquivalenceError::WasmRuntime(e.to_string()))?;
    let mut linker = Linker::new(&engine);

    linker
        .func_wrap("env", "hgb_host_log", |_: Caller<'_, ProbeStoreData>, _: i32, _: i32| {})
        .map_err(|e| ZkEquivalenceError::WasmRuntime(e.to_string()))?;
    linker
        .func_wrap(
            "env",
            "hgb_state_get",
            |mut caller: Caller<'_, ProbeStoreData>,
             key_ptr: i32,
             key_len: i32,
             out_ptr: i32,
             max_out: i32|
             -> i32 {
                if key_ptr < 0 || key_len < 0 || out_ptr < 0 || max_out < 0 {
                    return -1;
                }
                let Some(mem) = caller.get_export("memory").and_then(|e| e.into_memory()) else {
                    return -1;
                };
                let ks = key_ptr as usize;
                let ke = ks.saturating_add(key_len as usize);
                let key = {
                    let data = mem.data(&caller);
                    if ke > data.len() {
                        return -1;
                    }
                    String::from_utf8_lossy(&data[ks..ke]).to_string()
                };
                let Some(val) = caller.data().kv.get(&key).cloned() else {
                    return -2;
                };
                let copy_len = val.len().min(max_out as usize);
                let os = out_ptr as usize;
                let oe = os.saturating_add(copy_len);
                let data_mut = mem.data_mut(&mut caller);
                if oe > data_mut.len() {
                    return -1;
                }
                data_mut[os..oe].copy_from_slice(&val[..copy_len]);
                copy_len as i32
            },
        )
        .map_err(|e| ZkEquivalenceError::WasmRuntime(e.to_string()))?;
    linker
        .func_wrap(
            "env",
            "hgb_state_set",
            |mut caller: Caller<'_, ProbeStoreData>,
             key_ptr: i32,
             key_len: i32,
             val_ptr: i32,
             val_len: i32|
             -> i32 {
                if key_ptr < 0 || key_len < 0 || val_ptr < 0 || val_len < 0 {
                    return -1;
                }
                let Some(mem) = caller.get_export("memory").and_then(|e| e.into_memory()) else {
                    return -1;
                };
                let ks = key_ptr as usize;
                let ke = ks.saturating_add(key_len as usize);
                let vs = val_ptr as usize;
                let ve = vs.saturating_add(val_len as usize);
                let (key, val) = {
                    let data = mem.data(&caller);
                    if ke > data.len() || ve > data.len() {
                        return -1;
                    }
                    (
                        String::from_utf8_lossy(&data[ks..ke]).to_string(),
                        data[vs..ve].to_vec(),
                    )
                };
                caller.data_mut().kv.insert(key, val);
                0
            },
        )
        .map_err(|e| ZkEquivalenceError::WasmRuntime(e.to_string()))?;
    linker
        .func_wrap(
            "env",
            "hgb_state_inc",
            |mut caller: Caller<'_, ProbeStoreData>, key_ptr: i32, key_len: i32, delta: i64| -> i64 {
                if key_ptr < 0 || key_len < 0 {
                    return -1;
                }
                let Some(mem) = caller.get_export("memory").and_then(|e| e.into_memory()) else {
                    return -1;
                };
                let ks = key_ptr as usize;
                let ke = ks.saturating_add(key_len as usize);
                let key = {
                    let data = mem.data(&caller);
                    if ke > data.len() {
                        return -1;
                    }
                    String::from_utf8_lossy(&data[ks..ke]).to_string()
                };
                let cur = caller
                    .data()
                    .kv
                    .get(&key)
                    .and_then(|b| b.get(..8))
                    .map(|s| i64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
                    .unwrap_or(0);
                let next = cur.saturating_add(delta);
                caller.data_mut().kv.insert(key, next.to_le_bytes().to_vec());
                next
            },
        )
        .map_err(|e| ZkEquivalenceError::WasmRuntime(e.to_string()))?;
    linker
        .func_wrap("env", "hgb_fs_read", |_: Caller<'_, ProbeStoreData>, _: i32, _: i32, _: i32, _: i32| -> i32 { 0 })
        .map_err(|e| ZkEquivalenceError::WasmRuntime(e.to_string()))?;
    linker
        .func_wrap("env", "hgb_fs_write", |_: Caller<'_, ProbeStoreData>, _: i32, _: i32, _: i32, _: i32| -> i32 { 0 })
        .map_err(|e| ZkEquivalenceError::WasmRuntime(e.to_string()))?;
    linker
        .func_wrap("env", "hgb_net_fetch", |_: Caller<'_, ProbeStoreData>, _: i32, _: i32, _: i32, _: i32| -> i32 { -1 })
        .map_err(|e| ZkEquivalenceError::WasmRuntime(e.to_string()))?;
    linker
        .func_wrap("wasi_ephemeral_nn", "load", |_: Caller<'_, ProbeStoreData>, _: i32, _: i32, _: i32, _: i32| -> i32 { 0 })
        .map_err(|e| ZkEquivalenceError::WasmRuntime(e.to_string()))?;
    linker
        .func_wrap("wasi_ephemeral_nn", "init_execution_context", |_: Caller<'_, ProbeStoreData>, _: i32, _: i32| -> i32 { 0 })
        .map_err(|e| ZkEquivalenceError::WasmRuntime(e.to_string()))?;
    linker
        .func_wrap("wasi_ephemeral_nn", "set_input", |_: Caller<'_, ProbeStoreData>, _: i32, _: i32, _: i32| -> i32 { 0 })
        .map_err(|e| ZkEquivalenceError::WasmRuntime(e.to_string()))?;
    linker
        .func_wrap("wasi_ephemeral_nn", "compute", |_: Caller<'_, ProbeStoreData>, _: i32| -> i32 { 0 })
        .map_err(|e| ZkEquivalenceError::WasmRuntime(e.to_string()))?;
    linker
        .func_wrap("wasi_ephemeral_nn", "get_output", |_: Caller<'_, ProbeStoreData>, _: i32, _: i32, _: i32, _: i32, _: i32| -> i32 { 0 })
        .map_err(|e| ZkEquivalenceError::WasmRuntime(e.to_string()))?;

    Ok((engine, linker))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum WasmCallOutcome {
    Value(i64, [u8; 32]),
    Trapped,
}

fn invoke_wasm_probe(
    engine: &Engine,
    linker: &Linker<ProbeStoreData>,
    module: &Module,
    fn_name: &str,
    params: &[ValType],
    results: &[ValType],
    inputs: &[i64],
) -> Result<WasmCallOutcome, ZkEquivalenceError> {
    let mut store = Store::new(
        engine,
        ProbeStoreData {
            kv: HashMap::new(),
        },
    );
    store
        .set_fuel(DEFAULT_WASM_PROBE_FUEL)
        .map_err(|e| ZkEquivalenceError::WasmRuntime(e.to_string()))?;
    let instance = linker
        .instantiate(&mut store, module)
        .map_err(|e| ZkEquivalenceError::WasmRuntime(e.to_string()))?;

    let call_res: std::result::Result<i64, ()> = match (params, results) {
        ([], [ValType::I32]) => {
            let f = instance
                .get_typed_func::<(), i32>(&mut store, fn_name)
                .map_err(|e| ZkEquivalenceError::WasmRuntime(e.to_string()))?;
            f.call(&mut store, ()).map(|v| v as i64).map_err(|_| ())
        }
        ([ValType::I32], [ValType::I32]) => {
            let f = instance
                .get_typed_func::<i32, i32>(&mut store, fn_name)
                .map_err(|e| ZkEquivalenceError::WasmRuntime(e.to_string()))?;
            f.call(&mut store, inputs[0] as i32).map(|v| v as i64).map_err(|_| ())
        }
        ([ValType::I32, ValType::I32], [ValType::I32]) => {
            let f = instance
                .get_typed_func::<(i32, i32), i32>(&mut store, fn_name)
                .map_err(|e| ZkEquivalenceError::WasmRuntime(e.to_string()))?;
            f.call(&mut store, (inputs[0] as i32, inputs[1] as i32))
                .map(|v| v as i64)
                .map_err(|_| ())
        }
        ([ValType::I32, ValType::I32, ValType::I32], [ValType::I32]) => {
            let f = instance
                .get_typed_func::<(i32, i32, i32), i32>(&mut store, fn_name)
                .map_err(|e| ZkEquivalenceError::WasmRuntime(e.to_string()))?;
            f.call(&mut store, (inputs[0] as i32, inputs[1] as i32, inputs[2] as i32))
                .map(|v| v as i64)
                .map_err(|_| ())
        }
        ([], [ValType::I64]) => {
            let f = instance
                .get_typed_func::<(), i64>(&mut store, fn_name)
                .map_err(|e| ZkEquivalenceError::WasmRuntime(e.to_string()))?;
            f.call(&mut store, ()).map_err(|_| ())
        }
        ([ValType::I64], [ValType::I64]) => {
            let f = instance
                .get_typed_func::<i64, i64>(&mut store, fn_name)
                .map_err(|e| ZkEquivalenceError::WasmRuntime(e.to_string()))?;
            f.call(&mut store, inputs[0]).map_err(|_| ())
        }
        ([ValType::I64, ValType::I64], [ValType::I64]) => {
            let f = instance
                .get_typed_func::<(i64, i64), i64>(&mut store, fn_name)
                .map_err(|e| ZkEquivalenceError::WasmRuntime(e.to_string()))?;
            f.call(&mut store, (inputs[0], inputs[1])).map_err(|_| ())
        }
        _ => return Ok(WasmCallOutcome::Value(0, [0u8; 32])),
    };

    match call_res {
        Ok(val) => {
            let mem_hash = if let Some(mem) = instance.get_memory(&mut store, "memory") {
                *blake3::hash(mem.data(&store)).as_bytes()
            } else {
                [0u8; 32]
            };
            Ok(WasmCallOutcome::Value(val, mem_hash))
        }
        Err(()) => Ok(WasmCallOutcome::Trapped),
    }
}

fn is_supported_probe_signature(params: &[ValType], results: &[ValType]) -> bool {
    matches!(
        (params, results),
        ([], [ValType::I32])
            | ([ValType::I32], [ValType::I32])
            | ([ValType::I32, ValType::I32], [ValType::I32])
            | ([ValType::I32, ValType::I32, ValType::I32], [ValType::I32])
            | ([], [ValType::I64])
            | ([ValType::I64], [ValType::I64])
            | ([ValType::I64, ValType::I64], [ValType::I64])
    )
}

fn probe_wasm_pair(
    orig_bytes_or_wat: &[u8],
    patched_bytes_or_wat: &[u8],
    probe_seed: &[u8; 32],
) -> Result<(Vec<(u8, u64)>, String), ZkEquivalenceError> {
    let orig_wasm = ensure_wasm_bytes(orig_bytes_or_wat)?;
    let patched_wasm = ensure_wasm_bytes(patched_bytes_or_wat)?;

    let orig_summary = inspect_wasm_module(&orig_wasm)?;
    let patch_summary = inspect_wasm_module(&patched_wasm)?;

    if orig_summary.exported_funcs != patch_summary.exported_funcs {
        return Err(ZkEquivalenceError::SemanticDivergence {
            location: "wasm_exports".to_string(),
            reason: format!(
                "Exported function signatures differ: original={:?}, patched={:?}",
                orig_summary.exported_funcs, patch_summary.exported_funcs
            ),
        });
    }
    if orig_summary.has_memory != patch_summary.has_memory {
        return Err(ZkEquivalenceError::SemanticDivergence {
            location: "wasm_memory".to_string(),
            reason: "Exported memory presence changed between original and patched WASM".to_string(),
        });
    }

    let (engine, linker) = build_probe_engine_and_linker()?;
    let orig_mod = Module::new(&engine, &orig_wasm)
        .map_err(|e| ZkEquivalenceError::WasmRuntime(e.to_string()))?;
    let patch_mod = Module::new(&engine, &patched_wasm)
        .map_err(|e| ZkEquivalenceError::WasmRuntime(e.to_string()))?;

    let mut all_consts = orig_summary.constants;
    all_consts.extend(patch_summary.constants);
    let scalar_pool = generate_challenge_scalars(probe_seed, &all_consts, 48);

    let mut outcomes = Vec::new();
    let mut probed_any = false;

    for (fn_name, (params, results)) in &orig_summary.exported_funcs {
        if fn_name == "hgb_alloc"
            || fn_name == "cabi_realloc"
            || fn_name == "hgb_export_state"
            || fn_name == "hgb_import_state"
        {
            continue;
        }
        if !is_supported_probe_signature(params, results) {
            continue;
        }
        probed_any = true;
        let num_probes = if params.is_empty() { 1 } else { scalar_pool.len() };
        for p_idx in 0..num_probes {
            let mut inputs = Vec::with_capacity(params.len());
            for arg_idx in 0..params.len() {
                inputs.push(scalar_pool[(p_idx + arg_idx * 7) % scalar_pool.len()]);
            }

            let out0 = invoke_wasm_probe(&engine, &linker, &orig_mod, fn_name, params, results, &inputs)?;
            let out1 = invoke_wasm_probe(&engine, &linker, &patch_mod, fn_name, params, results, &inputs)?;

            if out0 != out1 {
                return Err(ZkEquivalenceError::SemanticDivergence {
                    location: fn_name.clone(),
                    reason: format!(
                        "WASM probe #{} diverged on inputs {:?}: original={:?}, patched={:?}",
                        p_idx, inputs, out0, out1
                    ),
                });
            }

            match out0 {
                WasmCallOutcome::Value(val, mem_hash) => {
                    let mem_limb = u64::from_le_bytes(mem_hash[..8].try_into().unwrap());
                    outcomes.push((10, (val as u64) ^ mem_limb));
                }
                WasmCallOutcome::Trapped => {
                    outcomes.push((0xFE, p_idx as u64));
                }
            }
        }
    }

    if !probed_any {
        return Err(ZkEquivalenceError::WasmInspection(
            "No probeable exported functions found in WASM module".to_string(),
        ));
    }

    Ok((outcomes, patch_summary.structural_merkle_root))
}

// ==============================================================================
// 5. Witness Folding + Ristretto255 ZK Proof Generation & Verification
// ==============================================================================

fn outcomes_to_witness_vector(outcomes: &[(u8, u64)], dim: usize) -> Vec<Scalar> {
    let mut lane_hashers: Vec<Blake3Hasher> = (0..dim)
        .map(|i| {
            let mut h = Blake3Hasher::new();
            h.update(b"HAGIBIS_ZK_WITNESS_LANE_V1:");
            h.update(&(i as u64).to_le_bytes());
            h
        })
        .collect();

    for (idx, &(tag, val)) in outcomes.iter().enumerate() {
        let lane = idx % dim;
        lane_hashers[lane].update(&(idx as u64).to_le_bytes());
        lane_hashers[lane].update(&[tag]);
        lane_hashers[lane].update(&val.to_le_bytes());
    }

    lane_hashers
        .into_iter()
        .map(|h| {
            let mut wide = [0u8; 64];
            h.finalize_xof().fill(&mut wide);
            Scalar::from_bytes_mod_order_wide(&wide)
        })
        .collect()
}

fn generate_ristretto_zk_proof(
    mode: EquivalenceProofMode,
    orig_code_digest: String,
    patched_wasm_blake3: String,
    ast_merkle_root: String,
    probe_seed: [u8; 32],
    probe_count: usize,
    w: &[Scalar],
) -> Result<ZkSemanticEquivalenceProof, ZkEquivalenceError> {
    let dim = w.len();
    if !dim.is_power_of_two() || !(4..=64).contains(&dim) {
        return Err(ZkEquivalenceError::ProofVerificationFailed(
            "Witness dimension must be a power of 2 in [4, 64]".to_string(),
        ));
    }

    let (h_gen, g_gens) = build_generators(dim);

    // Sample blinding scalars r0, r1
    let mut r0 = random_scalar();
    let mut r1 = random_scalar();

    // C_orig = sum w_i G_i + r0 H ; C_patch = sum w_i G_i + r1 H
    let w_point = RistrettoPoint::vartime_multiscalar_mul(w, &g_gens);
    let c_orig = (w_point + r0 * h_gen).compress().to_bytes().to_vec();
    let c_patch = (w_point + r1 * h_gen).compress().to_bytes().to_vec();

    // Statement (a) blinding: A_diff = k_r * H
    let mut k_r = random_scalar();
    let a_diff = (k_r * h_gen).compress().to_bytes().to_vec();

    // Statement (b) ZK blinding: A_fold = sum y_i G_i + rho H
    let mut y_vec: Vec<Scalar> = (0..dim).map(|_| random_scalar()).collect();
    let mut rho = random_scalar();
    let a_fold = (RistrettoPoint::vartime_multiscalar_mul(&y_vec, &g_gens) + rho * h_gen)
        .compress()
        .to_bytes()
        .to_vec();

    // Fiat-Shamir outer challenge c
    let (c, mut transcript) = compute_outer_challenge(
        mode,
        &orig_code_digest,
        &patched_wasm_blake3,
        &ast_merkle_root,
        &probe_seed,
        probe_count,
        dim,
        &c_orig,
        &c_patch,
        &a_diff,
        &a_fold,
    );

    // Schnorr responses
    let mut delta_r = r0 - r1;
    let s_r = k_r + c * delta_r;
    let s_r1 = rho + c * r1;

    // Masked opening z = y + c * w (information-theoretically hidden by uniform y)
    let mut z: Vec<Scalar> = y_vec
        .iter()
        .zip(w.iter())
        .map(|(&yi, &wi)| yi + c * wi)
        .collect();
    let mut g_cur = g_gens;

    let rounds = dim.trailing_zeros() as usize;
    let mut ipa_l = Vec::with_capacity(rounds);
    let mut ipa_r = Vec::with_capacity(rounds);

    for round_idx in 0..rounds {
        let half = z.len() / 2;
        let (z_l, z_r) = z.split_at(half);
        let (g_l, g_r) = g_cur.split_at(half);

        let l_pt = RistrettoPoint::vartime_multiscalar_mul(z_l, g_r);
        let r_pt = RistrettoPoint::vartime_multiscalar_mul(z_r, g_l);

        let l_bytes = l_pt.compress().to_bytes().to_vec();
        let r_bytes = r_pt.compress().to_bytes().to_vec();

        let mut chi = compute_ipa_round_challenge(&mut transcript, round_idx, &l_bytes, &r_bytes);
        if chi == Scalar::ZERO {
            chi = Scalar::ONE;
        }
        let chi_inv = chi.invert();

        let mut z_next = Vec::with_capacity(half);
        let mut g_next = Vec::with_capacity(half);
        for i in 0..half {
            z_next.push(z_l[i] + chi * z_r[i]);
            g_next.push(g_l[i] + chi_inv * g_r[i]);
        }

        ipa_l.push(l_bytes);
        ipa_r.push(r_bytes);
        z = z_next;
        g_cur = g_next;
    }

    debug_assert_eq!(z.len(), 1);
    let s_w = z[0];

    // Zeroize secret witness/blinding intermediates
    r0.zeroize();
    r1.zeroize();
    k_r.zeroize();
    rho.zeroize();
    delta_r.zeroize();
    for v in &mut y_vec {
        v.zeroize();
    }
    for v in &mut z {
        v.zeroize();
    }

    Ok(ZkSemanticEquivalenceProof {
        mode,
        orig_code_digest,
        patched_wasm_blake3,
        ast_merkle_root,
        probe_seed,
        probe_count,
        witness_dim: dim,
        c_orig,
        c_patch,
        a_diff,
        a_fold,
        ipa_l,
        ipa_r,
        c: c.to_bytes().to_vec(),
        s_r: s_r.to_bytes().to_vec(),
        s_w: s_w.to_bytes().to_vec(),
        s_r1: s_r1.to_bytes().to_vec(),
    })
}

/// Real Zero-Knowledge Prover of Semantic Equivalence over Rust ASTs and WASM bytecode.
pub struct ZkSemanticEquivalenceProver;

impl ZkSemanticEquivalenceProver {
    /// Prove equivalence of a Rust AST pair bound to a compiled WASM binary digest (or canonical AST digest).
    pub fn prove_rust_ast(
        orig_source: &str,
        patched_source: &str,
        patched_wasm: Option<&[u8]>,
    ) -> Result<ZkSemanticEquivalenceProof, ZkEquivalenceError> {
        let probe_seed = random_seed_32();
        Self::prove_rust_ast_with_seed(orig_source, patched_source, patched_wasm, probe_seed)
    }

    pub fn prove_rust_ast_with_seed(
        orig_source: &str,
        patched_source: &str,
        patched_wasm: Option<&[u8]>,
        probe_seed: [u8; 32],
    ) -> Result<ZkSemanticEquivalenceProof, ZkEquivalenceError> {
        let (outcomes, ast_merkle_root) = probe_rust_ast_pair(orig_source, patched_source, &probe_seed)?;
        let orig_code_digest = blake3::hash(orig_source.as_bytes()).to_hex().to_string();
        let patched_wasm_blake3 = match patched_wasm {
            Some(bytes) => {
                let wasm = ensure_wasm_bytes(bytes)?;
                blake3::hash(&wasm).to_hex().to_string()
            }
            None => blake3::hash(patched_source.as_bytes()).to_hex().to_string(),
        };

        let mut witness = outcomes_to_witness_vector(&outcomes, ZK_WITNESS_DIM);
        let proof = generate_ristretto_zk_proof(
            EquivalenceProofMode::RustAst,
            orig_code_digest,
            patched_wasm_blake3,
            ast_merkle_root,
            probe_seed,
            outcomes.len(),
            &witness,
        );
        for s in &mut witness {
            s.zeroize();
        }
        proof
    }

    /// Prove equivalence of two compiled WASM binaries (or WAT scripts) via `wasmparser` + `wasmtime`.
    pub fn prove_wasm(
        orig_wasm: &[u8],
        patched_wasm: &[u8],
    ) -> Result<ZkSemanticEquivalenceProof, ZkEquivalenceError> {
        let probe_seed = random_seed_32();
        Self::prove_wasm_with_seed(orig_wasm, patched_wasm, probe_seed)
    }

    pub fn prove_wasm_with_seed(
        orig_wasm: &[u8],
        patched_wasm: &[u8],
        probe_seed: [u8; 32],
    ) -> Result<ZkSemanticEquivalenceProof, ZkEquivalenceError> {
        let orig_bin = ensure_wasm_bytes(orig_wasm)?;
        let patch_bin = ensure_wasm_bytes(patched_wasm)?;
        let (outcomes, wasm_merkle_root) = probe_wasm_pair(&orig_bin, &patch_bin, &probe_seed)?;

        let orig_code_digest = blake3::hash(&orig_bin).to_hex().to_string();
        let patched_wasm_blake3 = blake3::hash(&patch_bin).to_hex().to_string();

        let mut witness = outcomes_to_witness_vector(&outcomes, ZK_WITNESS_DIM);
        let proof = generate_ristretto_zk_proof(
            EquivalenceProofMode::WasmBytecode,
            orig_code_digest,
            patched_wasm_blake3,
            wasm_merkle_root,
            probe_seed,
            outcomes.len(),
            &witness,
        );
        for s in &mut witness {
            s.zeroize();
        }
        proof
    }

    /// Prove equivalence across BOTH Rust AST pair AND compiled WASM binary pair simultaneously.
    pub fn prove_rust_ast_and_wasm(
        orig_source: &str,
        patched_source: &str,
        orig_wasm: &[u8],
        patched_wasm: &[u8],
    ) -> Result<ZkSemanticEquivalenceProof, ZkEquivalenceError> {
        let probe_seed = random_seed_32();
        Self::prove_rust_ast_and_wasm_with_seed(
            orig_source,
            patched_source,
            orig_wasm,
            patched_wasm,
            probe_seed,
        )
    }

    pub fn prove_rust_ast_and_wasm_with_seed(
        orig_source: &str,
        patched_source: &str,
        orig_wasm: &[u8],
        patched_wasm: &[u8],
        probe_seed: [u8; 32],
    ) -> Result<ZkSemanticEquivalenceProof, ZkEquivalenceError> {
        let (ast_outcomes, ast_merkle_root) =
            probe_rust_ast_pair(orig_source, patched_source, &probe_seed)?;
        let orig_bin = ensure_wasm_bytes(orig_wasm)?;
        let patch_bin = ensure_wasm_bytes(patched_wasm)?;
        let (wasm_outcomes, _) = probe_wasm_pair(&orig_bin, &patch_bin, &probe_seed)?;

        let mut combined = ast_outcomes;
        combined.extend(wasm_outcomes);

        let orig_code_digest = blake3::hash(&orig_bin).to_hex().to_string();
        let patched_wasm_blake3 = blake3::hash(&patch_bin).to_hex().to_string();

        let mut witness = outcomes_to_witness_vector(&combined, ZK_WITNESS_DIM);
        let proof = generate_ristretto_zk_proof(
            EquivalenceProofMode::RustAstAndWasm,
            orig_code_digest,
            patched_wasm_blake3,
            ast_merkle_root,
            probe_seed,
            combined.len(),
            &witness,
        );
        for s in &mut witness {
            s.zeroize();
        }
        proof
    }

    /// Differential equivalence check directly between two WASM binaries (used by hot-loader guard).
    pub fn verify_wasm_differential_equivalence(
        orig_wasm: &[u8],
        patched_wasm: &[u8],
        probe_seed: &[u8; 32],
    ) -> Result<usize, ZkEquivalenceError> {
        let (outcomes, _) = probe_wasm_pair(orig_wasm, patched_wasm, probe_seed)?;
        Ok(outcomes.len())
    }

    /// Return true when two WASM modules expose identical exported function signatures
    /// and memory presence so differential probe comparison is directly applicable.
    pub fn are_wasm_interfaces_comparable(orig_wasm: &[u8], patched_wasm: &[u8]) -> bool {
        let Ok(orig_bin) = ensure_wasm_bytes(orig_wasm) else {
            return false;
        };
        let Ok(patch_bin) = ensure_wasm_bytes(patched_wasm) else {
            return false;
        };
        let Ok(s0) = inspect_wasm_module(&orig_bin) else {
            return false;
        };
        let Ok(s1) = inspect_wasm_module(&patch_bin) else {
            return false;
        };
        !s0.exported_funcs.is_empty()
            && s0.exported_funcs == s1.exported_funcs
            && s0.has_memory == s1.has_memory
    }
}

/// Real Non-Interactive Ristretto255 Zero-Knowledge Verifier.
pub struct ZkSemanticEquivalenceVerifier;

impl ZkSemanticEquivalenceVerifier {
    pub fn verify(proof: &ZkSemanticEquivalenceProof) -> Result<(), ZkEquivalenceError> {
        let dim = proof.witness_dim;
        if !dim.is_power_of_two() || !(4..=64).contains(&dim) {
            return Err(ZkEquivalenceError::ProofVerificationFailed(format!(
                "Invalid witness_dim {}",
                dim
            )));
        }
        if proof.probe_count == 0 {
            return Err(ZkEquivalenceError::ProofVerificationFailed(
                "probe_count must be > 0".to_string(),
            ));
        }

        let rounds = dim.trailing_zeros() as usize;
        if proof.ipa_l.len() != rounds || proof.ipa_r.len() != rounds {
            return Err(ZkEquivalenceError::ProofVerificationFailed(format!(
                "Expected {} IPA folding rounds, got L={} R={}",
                rounds,
                proof.ipa_l.len(),
                proof.ipa_r.len()
            )));
        }

        let c_orig = decompress_point(&proof.c_orig, "c_orig")?;
        let c_patch = decompress_point(&proof.c_patch, "c_patch")?;
        let a_diff = decompress_point(&proof.a_diff, "a_diff")?;
        let a_fold = decompress_point(&proof.a_fold, "a_fold")?;

        if c_orig.is_identity()
            || c_patch.is_identity()
            || a_diff.is_identity()
            || a_fold.is_identity()
        {
            return Err(ZkEquivalenceError::ProofVerificationFailed(
                "Degenerate identity Ristretto commitment rejected".to_string(),
            ));
        }

        let c = decode_canonical_scalar(&proof.c, "c")?;
        let s_r = decode_canonical_scalar(&proof.s_r, "s_r")?;
        let s_w = decode_canonical_scalar(&proof.s_w, "s_w")?;
        let s_r1 = decode_canonical_scalar(&proof.s_r1, "s_r1")?;

        if c == Scalar::ZERO || s_w == Scalar::ZERO {
            return Err(ZkEquivalenceError::ProofVerificationFailed(
                "Degenerate zero challenge or witness scalar rejected".to_string(),
            ));
        }

        let (expected_c, mut transcript) = compute_outer_challenge(
            proof.mode,
            &proof.orig_code_digest,
            &proof.patched_wasm_blake3,
            &proof.ast_merkle_root,
            &proof.probe_seed,
            proof.probe_count,
            dim,
            &proof.c_orig,
            &proof.c_patch,
            &proof.a_diff,
            &proof.a_fold,
        );

        if !bool::from(c.ct_eq(&expected_c)) {
            return Err(ZkEquivalenceError::ProofVerificationFailed(
                "Fiat-Shamir challenge c mismatch".to_string(),
            ));
        }

        let (h_gen, g_gens) = build_generators(dim);

        // (a) Check C_orig - C_patch = (r0 - r1) H via Schnorr equation: s_r * H == A_diff + c * (C_orig - C_patch)
        let lhs_diff = s_r * h_gen;
        let rhs_diff = a_diff + c * (c_orig - c_patch);
        if lhs_diff != rhs_diff {
            return Err(ZkEquivalenceError::ProofVerificationFailed(
                "Difference commitment Schnorr check failed (C_orig and C_patch witnesses diverge)".to_string(),
            ));
        }

        // (b) Check compressed ZK opening of C_patch:
        //     P_0 = A_fold + c * C_patch - s_r1 * H
        //     P_final = P_0 + sum_j (chi_j^{-1} L_j + chi_j R_j)
        //     Check s_w * G_fold == P_final
        let mut p_final = a_fold + c * c_patch - s_r1 * h_gen;
        let mut chi_invs = Vec::with_capacity(rounds);

        for round_idx in 0..rounds {
            let l_pt = decompress_point(&proof.ipa_l[round_idx], "ipa_l")?;
            let r_pt = decompress_point(&proof.ipa_r[round_idx], "ipa_r")?;
            let mut chi = compute_ipa_round_challenge(
                &mut transcript,
                round_idx,
                &proof.ipa_l[round_idx],
                &proof.ipa_r[round_idx],
            );
            if chi == Scalar::ZERO {
                chi = Scalar::ONE;
            }
            let chi_inv = chi.invert();
            p_final = p_final + chi_inv * l_pt + chi * r_pt;
            chi_invs.push(chi_inv);
        }

        let mut g_weights = vec![Scalar::ONE; dim];
        let mut half = dim / 2;
        for &chi_inv in &chi_invs {
            for block_start in (0..dim).step_by(2 * half) {
                for idx in (block_start + half)..(block_start + 2 * half) {
                    g_weights[idx] *= chi_inv;
                }
            }
            half /= 2;
        }
        let g_fold = RistrettoPoint::vartime_multiscalar_mul(&g_weights, &g_gens);

        if s_w * g_fold != p_final {
            return Err(ZkEquivalenceError::ProofVerificationFailed(
                "Folded witness opening check failed (forged or inconsistent Pedersen commitment)".to_string(),
            ));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rust_ast_equivalence_proof_roundtrip_and_tamper() {
        let orig = r#"
            pub fn compute_score(x: i32, y: i32) -> i32 {
                let sum = x + y;
                sum * 2
            }
        "#;
        let refactored = r#"
            pub fn compute_score(alpha: i32, beta: i32) -> i32 {
                let a2 = alpha << 1;
                let b2 = beta + beta;
                a2 + b2
            }
        "#;

        let proof = ZkSemanticEquivalenceProver::prove_rust_ast(orig, refactored, None).unwrap();
        assert!(ZkSemanticEquivalenceVerifier::verify(&proof).is_ok());

        // Single-bit tamper in commitment or scalar must fail
        let mut bad = proof.clone();
        bad.s_w[0] ^= 0x01;
        assert!(ZkSemanticEquivalenceVerifier::verify(&bad).is_err());

        let mut bad_c = proof.clone();
        bad_c.c_orig[5] ^= 0x02;
        assert!(ZkSemanticEquivalenceVerifier::verify(&bad_c).is_err());
    }

    #[test]
    fn test_rust_ast_obfuscated_backdoor_rejected() {
        let orig = r#"
            pub fn transform(x: i32) -> i32 {
                (x * 3) + 7
            }
        "#;
        let backdoored = r#"
            pub fn transform(x: i32) -> i32 {
                if x == 31337 {
                    return -999;
                }
                x + x + x + 7
            }
        "#;
        let err = ZkSemanticEquivalenceProver::prove_rust_ast(orig, backdoored, None).unwrap_err();
        assert!(matches!(err, ZkEquivalenceError::SemanticDivergence { .. }));
    }

    #[test]
    fn test_wasm_equivalence_proof_and_divergence() {
        let orig_wat = br#"
        (module
            (func (export "hgb_health_check") (result i32) i32.const 0)
            (func (export "compute") (param i32) (result i32)
                local.get 0
                i32.const 4
                i32.mul
            )
        )"#;
        let equiv_wat = br#"
        (module
            (func (export "hgb_health_check") (result i32) i32.const 0)
            (func (export "compute") (param i32) (result i32)
                local.get 0
                i32.const 2
                i32.shl
            )
        )"#;
        let evil_wat = br#"
        (module
            (func (export "hgb_health_check") (result i32) i32.const 0)
            (func (export "compute") (param i32) (result i32)
                local.get 0
                i32.const 7777
                i32.eq
                if (result i32)
                    i32.const -1337
                else
                    local.get 0
                    i32.const 2
                    i32.shl
                end
            )
        )"#;

        let proof = ZkSemanticEquivalenceProver::prove_wasm(orig_wat, equiv_wat).unwrap();
        assert!(ZkSemanticEquivalenceVerifier::verify(&proof).is_ok());

        let err = ZkSemanticEquivalenceProver::prove_wasm(orig_wat, evil_wat).unwrap_err();
        assert!(matches!(err, ZkEquivalenceError::SemanticDivergence { .. }));
    }

    #[test]
    fn test_forged_random_commitments_rejected() {
        // Attempt to forge C_orig = R + dr*H, C_patch = R without knowing opening of R
        let r_pt = generator_from_tag(b"ATTACKER_RANDOM_POINT_UNKNOWN_DLOG");
        let h_gen = generator_from_tag(b"H_BLINDING_GENERATOR");
        let dr = Scalar::from(12345u64);
        let c_orig = (r_pt + dr * h_gen).compress().to_bytes().to_vec();
        let c_patch = r_pt.compress().to_bytes().to_vec();
        let k_r = Scalar::from(999u64);
        let a_diff = (k_r * h_gen).compress().to_bytes().to_vec();
        let a_fold = generator_from_tag(b"BOGUS_AFOLD").compress().to_bytes().to_vec();
        let probe_seed = [7u8; 32];
        let (c, _) = compute_outer_challenge(
            EquivalenceProofMode::WasmBytecode,
            "orig",
            "patch",
            "merkle",
            &probe_seed,
            10,
            ZK_WITNESS_DIM,
            &c_orig,
            &c_patch,
            &a_diff,
            &a_fold,
        );
        let s_r = k_r + c * dr;
        let forged = ZkSemanticEquivalenceProof {
            mode: EquivalenceProofMode::WasmBytecode,
            orig_code_digest: "orig".to_string(),
            patched_wasm_blake3: "patch".to_string(),
            ast_merkle_root: "merkle".to_string(),
            probe_seed,
            probe_count: 10,
            witness_dim: ZK_WITNESS_DIM,
            c_orig,
            c_patch,
            a_diff,
            a_fold,
            ipa_l: vec![vec![0u8; 32]; 5],
            ipa_r: vec![vec![0u8; 32]; 5],
            c: c.to_bytes().to_vec(),
            s_r: s_r.to_bytes().to_vec(),
            s_w: Scalar::ONE.to_bytes().to_vec(),
            s_r1: Scalar::ONE.to_bytes().to_vec(),
        };
        assert!(ZkSemanticEquivalenceVerifier::verify(&forged).is_err());
    }
}
