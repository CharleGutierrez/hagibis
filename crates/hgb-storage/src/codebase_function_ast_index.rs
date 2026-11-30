//! # LanceDB Codebase Function AST Index (`codebase_function_ast_index`)
//!
//! Autonomous AST Vector Storage & Semantic Search Engine for Hagibis:
//! - Persists function AST semantic vectors into LanceDB table / partition `codebase_function_asts`.
//! - Stores rich structural metadata (cyclomatic complexity, AST depth, token entropy,
//!   signatures, docstrings, optimization tags, and raw source code).
//! - Executes SIMD-accelerated zero-copy nearest-neighbor search for semantically similar,
//!   pre-optimized AST patterns across the entire codebase.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use hgb_core::error::{HgbError, Result};
use crate::lancedb_vector_engine::{
    DistanceMetric, LanceDbVectorEngine, SearchQuery, SearchResult, VectorRecord,
};

/// Partition / table name for codebase function AST vectors
pub const FUNCTION_AST_TABLE_NAME: &str = "codebase_function_asts";

/// Default dimensionality for AST vector embeddings
pub const FUNCTION_AST_VECTOR_DIM: usize = 128;

// ==============================================================================
// 1. Data Structures
// ==============================================================================

/// Detailed metadata describing an indexed Rust function AST
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FunctionAstMetadata {
    /// Identifier in format `<crate>::<file>::<function_name>`
    pub id: String,
    pub crate_name: String,
    pub file_path: String,
    pub function_name: String,
    pub signature: String,
    pub docstring: Option<String>,
    pub cyclomatic_complexity: u32,
    pub ast_depth: u32,
    pub token_entropy: f64,
    pub is_async: bool,
    pub is_unsafe: bool,
    pub has_simd: bool,
    pub optimization_tags: Vec<String>,
    pub source_code: String,
    pub blake3_hash: String,
}

impl FunctionAstMetadata {
    pub fn new(
        crate_name: impl Into<String>,
        file_path: impl Into<String>,
        function_name: impl Into<String>,
        signature: impl Into<String>,
        source_code: impl Into<String>,
    ) -> Self {
        let cn = crate_name.into();
        let fp = file_path.into();
        let fn_name = function_name.into();
        let src = source_code.into();
        let id = format!("{}::{}::{}", cn, fp, fn_name);

        let hash = blake3::hash(src.as_bytes()).to_hex().to_string();

        Self {
            id,
            crate_name: cn,
            file_path: fp,
            function_name: fn_name,
            signature: signature.into(),
            docstring: None,
            cyclomatic_complexity: 1,
            ast_depth: 1,
            token_entropy: 0.0,
            is_async: false,
            is_unsafe: false,
            has_simd: false,
            optimization_tags: Vec::new(),
            source_code: src,
            blake3_hash: hash,
        }
    }

    /// Searchable text representation combining symbol, signature, docstring, tags, and source snippet
    pub fn to_searchable_text(&self) -> String {
        let mut text = String::with_capacity(self.source_code.len() + 256);
        text.push_str(&self.function_name);
        text.push(' ');
        text.push_str(&self.signature);
        text.push(' ');
        text.push_str(&self.crate_name);
        text.push(' ');
        text.push_str(&self.file_path);
        text.push(' ');
        if let Some(ref doc) = self.docstring {
            text.push_str(doc);
            text.push(' ');
        }
        for tag in &self.optimization_tags {
            text.push_str(tag);
            text.push(' ');
        }
        text.push_str(&self.source_code);
        text
    }
}

// ==============================================================================
// 2. LanceDB Codebase Function AST Store
// ==============================================================================

/// High-throughput LanceDB store managing the `codebase_function_asts` table
#[derive(Clone)]
pub struct CodebaseFunctionAstStore {
    engine: LanceDbVectorEngine,
    dataset_path: PathBuf,
}

impl CodebaseFunctionAstStore {
    /// Opens or creates the LanceDB vector dataset at `db_dir`
    pub fn open_or_create(db_dir: impl AsRef<Path>) -> Result<Self> {
        let path = db_dir.as_ref().to_path_buf();
        fs::create_dir_all(&path)?;

        let engine = LanceDbVectorEngine::open_or_create(
            &path,
            FUNCTION_AST_VECTOR_DIM,
            DistanceMetric::Cosine,
        )?;

        Ok(Self {
            engine,
            dataset_path: path,
        })
    }

    pub fn dataset_path(&self) -> &Path {
        &self.dataset_path
    }

    /// Index a single function AST record into `codebase_function_asts`
    pub fn index_function(
        &self,
        meta: &FunctionAstMetadata,
        vector: &[f32],
    ) -> Result<()> {
        if vector.len() != FUNCTION_AST_VECTOR_DIM {
            return Err(HgbError::InvalidInput(format!(
                "Vector dimensionality mismatch: expected {}, got {}",
                FUNCTION_AST_VECTOR_DIM,
                vector.len()
            )));
        }

        let metadata_val = serde_json::to_value(meta)
            .map_err(|e| HgbError::Serialization(e.to_string()))?;

        let record = VectorRecord::new(meta.id.clone(), vector.to_vec())
            .with_partition(FUNCTION_AST_TABLE_NAME)
            .with_text(meta.to_searchable_text())
            .with_metadata(metadata_val);

        self.engine.upsert(vec![record])?;
        Ok(())
    }

    /// Batch index multiple function AST records
    pub fn index_functions_batch(
        &self,
        functions: &[(FunctionAstMetadata, Vec<f32>)],
    ) -> Result<usize> {
        let mut records = Vec::with_capacity(functions.len());

        for (meta, vector) in functions {
            if vector.len() != FUNCTION_AST_VECTOR_DIM {
                return Err(HgbError::InvalidInput(format!(
                    "Vector dimensionality mismatch for {}: expected {}, got {}",
                    meta.id,
                    FUNCTION_AST_VECTOR_DIM,
                    vector.len()
                )));
            }

            let metadata_val = serde_json::to_value(meta)
                .map_err(|e| HgbError::Serialization(e.to_string()))?;

            let record = VectorRecord::new(meta.id.clone(), vector.clone())
                .with_partition(FUNCTION_AST_TABLE_NAME)
                .with_text(meta.to_searchable_text())
                .with_metadata(metadata_val);

            records.push(record);
        }

        let count = self.engine.upsert(records)?;
        Ok(count)
    }

    /// Searches for semantically similar, pre-optimized AST patterns in `codebase_function_asts`
    pub fn search_similar_optimized_functions(
        &self,
        query_vec: &[f32],
        tag_filter: Option<&str>,
        top_k: usize,
    ) -> Result<Vec<(FunctionAstMetadata, f32)>> {
        if query_vec.len() != FUNCTION_AST_VECTOR_DIM {
            return Err(HgbError::InvalidInput(format!(
                "Query dimensionality mismatch: expected {}, got {}",
                FUNCTION_AST_VECTOR_DIM,
                query_vec.len()
            )));
        }

        // We fetch a larger candidate pool to evaluate post-filtering on optimization tags
        let search_k = if tag_filter.is_some() { top_k * 4 } else { top_k };

        let query = SearchQuery::new(query_vec.to_vec(), search_k)
            .with_partition(FUNCTION_AST_TABLE_NAME)
            .with_metric(DistanceMetric::Cosine);

        let results = self.engine.query(&query)?;

        let mut matches = Vec::new();
        for r in results {
            if let Ok(meta) = serde_json::from_value::<FunctionAstMetadata>(r.metadata) {
                if let Some(tag) = tag_filter {
                    let has_tag = meta.optimization_tags.iter().any(|t| t.eq_ignore_ascii_case(tag));
                    if !has_tag {
                        continue;
                    }
                }
                matches.push((meta, r.score));
                if matches.len() >= top_k {
                    break;
                }
            }
        }

        Ok(matches)
    }

    /// Returns the total number of indexed function records
    pub fn count(&self) -> usize {
        let manifest = self.engine.manifest();
        manifest.total_records
    }
}

// ==============================================================================
// 3. Unit Tests
// ==============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_vector(seed: f32) -> Vec<f32> {
        let mut v = vec![0.0f32; FUNCTION_AST_VECTOR_DIM];
        for i in 0..FUNCTION_AST_VECTOR_DIM {
            v[i] = ((i as f32 * seed).sin() + 1.0) / 2.0;
        }
        // Normalize L2
        let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
        if norm > 0.0 {
            for x in &mut v {
                *x /= norm;
            }
        }
        v
    }

    #[test]
    fn test_store_open_create_and_indexing() {
        let temp = tempdir().unwrap();
        let store = CodebaseFunctionAstStore::open_or_create(temp.path()).unwrap();

        let mut meta = FunctionAstMetadata::new(
            "hgb-compiler",
            "crates/hgb-compiler/src/simd_vectorizer.rs",
            "vector_dot_product_f32",
            "pub fn vector_dot_product_f32(a: &[f32], b: &[f32]) -> f32",
            "pub fn vector_dot_product_f32(a: &[f32], b: &[f32]) -> f32 { a.iter().zip(b).map(|(x, y)| x * y).sum() }",
        );
        meta.cyclomatic_complexity = 2;
        meta.ast_depth = 3;
        meta.token_entropy = 4.2;
        meta.has_simd = true;
        meta.optimization_tags = vec!["pre_optimized".to_string(), "simd_vectorized".to_string()];

        let vec = sample_vector(0.42);
        store.index_function(&meta, &vec).unwrap();

        assert_eq!(store.count(), 1);

        // Search similar functions
        let results = store.search_similar_optimized_functions(&vec, Some("pre_optimized"), 5).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].0.function_name, "vector_dot_product_f32");
        assert!(results[0].1 > 0.99, "Exact vector should match with high similarity");
    }

    #[test]
    fn test_batch_indexing_and_tag_filtering() {
        let temp = tempdir().unwrap();
        let store = CodebaseFunctionAstStore::open_or_create(temp.path()).unwrap();

        let mut meta1 = FunctionAstMetadata::new(
            "hgb-storage",
            "src/simd.rs",
            "simd_cosine",
            "pub fn simd_cosine(a: &[f32], b: &[f32]) -> f32",
            "fn simd_cosine() {}",
        );
        meta1.optimization_tags = vec!["pre_optimized".to_string(), "simd_vectorized".to_string()];

        let mut meta2 = FunctionAstMetadata::new(
            "hgb-core",
            "src/breaker.rs",
            "circuit_breaker_guard",
            "pub fn circuit_breaker_guard()",
            "fn circuit_breaker_guard() {}",
        );
        meta2.optimization_tags = vec!["circuit_breaker_guarded".to_string()];

        let v1 = sample_vector(0.1);
        let v2 = sample_vector(0.9);

        let count = store.index_functions_batch(&[
            (meta1, v1.clone()),
            (meta2, v2.clone()),
        ]).unwrap();
        assert_eq!(count, 2);

        // Query with tag filter "simd_vectorized"
        let res_simd = store.search_similar_optimized_functions(&v1, Some("simd_vectorized"), 10).unwrap();
        assert_eq!(res_simd.len(), 1);
        assert_eq!(res_simd[0].0.function_name, "simd_cosine");

        // Query with tag filter "circuit_breaker_guarded"
        let res_cb = store.search_similar_optimized_functions(&v2, Some("circuit_breaker_guarded"), 10).unwrap();
        assert_eq!(res_cb.len(), 1);
        assert_eq!(res_cb[0].0.function_name, "circuit_breaker_guard");
    }
}
